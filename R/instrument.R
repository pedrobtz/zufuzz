# Selecting, planning, transforming and replacing -- the public face.
#
# Everything before this file decided what would happen; this is where it
# happens. The order matters and is enforced: instrumentation must be complete
# before an engine attaches, because attaching freezes the counter region and
# a site id handed out beforehand must still mean the same counter after.

# Campaign state. An environment rather than options() because it is state,
# not preference, and because it must not survive into a child process by
# accident.
state <- new.env(parent = emptyenv())

reset_state <- function() {
  state$targets <- list()
  state$skipped <- list()
  state$plan <- NULL
  state$replaced <- list()
  state$jit <- NA_integer_
}
reset_state()

# ZUFUZZ_NO_INSTRUMENT=1 makes every entry point a no-op. replay() sets it, so
# that an artifact is re-run against the code as it actually ships rather than
# against a rewritten copy of it.
instrumentation_disabled <- function() {
  nzchar(Sys.getenv("ZUFUZZ_NO_INSTRUMENT"))
}

#' Instrument selected functions for coverage feedback
#'
#' Rewrites the body of each selected closure so that reaching a branch
#' records a hit, then replaces the binding it came from. The rewrite
#' preserves value, visibility, laziness, evaluation order, error propagation,
#' `return()`/`break`/`next`, and `on.exit()`.
#'
#' Instrumentation must be complete before a campaign starts: attaching an
#' engine freezes the counter region, and a later call is an error rather than
#' a silent no-op.
#'
#' All of these are no-ops when `ZUFUZZ_NO_INSTRUMENT` is set, which is how an
#' artifact is re-run against uninstrumented code.
#'
#' @param ... Selections, as strings: `"pkg::fn"`, `"pkg:::internal"`, or the
#'   name of a function in the calling environment.
#' @param compare Trace comparisons: `==`, `!=`, `identical()`, `%in%`,
#'   `startsWith()`, `endsWith()` and fixed `grepl()`/`regexpr()` in an `if`
#'   or `while` condition, and a `switch()` with named alternatives. Each
#'   still evaluates its call once, as written; under the `zufuzz.libfuzzer`
#'   engine, literal and variable operands are also handed to libFuzzer, so
#'   it can find a magic value it would not reach by coverage alone. Other
#'   engines ignore them. `FALSE` leaves comparisons as written.
#' @return The [instrumentation_report()], invisibly.
#' @export
#' @examples
#' f <- function(x) if (x > 0) "positive" else "negative"
#' instrument("f")
#' f(1)
#' instrumentation_report()
instrument <- function(..., compare = TRUE) {
  specs <- c(...)
  if (instrumentation_disabled() || !length(specs)) {
    return(invisible(instrumentation_report()))
  }
  check_flag(compare, "compare")
  envir <- parent.frame()
  selections <- lapply(specs, resolve_selection, envir = envir)
  apply_instrumentation(with_compare(selections, compare))
}

# Each selection remembers whether its comparisons are traced.
with_compare <- function(selections, compare) {
  lapply(selections, function(s) {
    s$compare <- compare
    s
  })
}

#' @rdname instrument
#' @param pkg Package name.
#' @param exclude Function names to leave alone, bare or qualified.
#' @param recursive Also instrument the packages `pkg` imports or depends
#'   on, and theirs in turn, except base and recommended packages. Only
#'   loaded namespaces are instrumented. This is the analogue of Atheris's
#'   `instrument_imports()`.
#' @export
instrument_package <- function(
  pkg,
  exclude = character(),
  recursive = FALSE,
  compare = TRUE
) {
  if (instrumentation_disabled()) {
    return(invisible(instrumentation_report()))
  }
  check_flag(compare, "compare")
  apply_instrumentation(with_compare(
    select_packages(pkg, exclude = exclude, recursive = recursive),
    compare
  ))
}

#' @rdname instrument
#' @param include_base Also instrument base and recommended packages. Off by
#'   default: the noise and the cost are rarely worth it.
#' @export
instrument_all <- function(
  exclude = character(),
  include_base = FALSE,
  compare = TRUE
) {
  if (instrumentation_disabled()) {
    return(invisible(instrumentation_report()))
  }
  check_flag(compare, "compare")
  apply_instrumentation(with_compare(
    select_all(exclude = exclude, include_base = include_base),
    compare
  ))
}

apply_instrumentation <- function(selections) {
  if (counter_frozen()) {
    stop(
      "zufuzz: the counter region is frozen; instrumentation must be ",
      "complete before a campaign starts",
      call. = FALSE
    )
  }

  # Everything is built in locals and committed only once every binding is
  # in place. A failure anywhere -- planning, transforming, replacing --
  # leaves the bindings, the counter region and `state` exactly as they were
  # before the call (#45). Committing as it went used to clear the undo record
  # first, so a transform that failed at function k left k+1..n instrumented
  # and unrecorded, and kept the failing target for every later call.
  #
  # Targets are remembered with the closure as it was *before* any
  # rewriting, so a selection that resolves to this session's instrumented
  # copy keeps the recorded original rather than instrumenting it again.
  # Anything else the binding holds now is new code -- the user reassigned
  # it, or the namespace was loaded again -- and is what gets instrumented
  # (#153). The latest `compare` wins either way.
  targets <- state$targets
  skipped <- state$skipped
  for (s in selections) {
    if (!identical(s$status, "ok")) {
      skipped[[s$name]] <- s
      next
    }
    known <- targets[[s$name]]
    if (!is.null(known) && is_recorded_closure(s, known)) {
      known$compare <- s$compare
      targets[[s$name]] <- known
    } else {
      targets[[s$name]] <- s
    }
  }

  # Everything is re-planned and re-transformed from the originals on every
  # call, so ids stay dense and stable no matter how many times instrument()
  # is called before the campaign starts.
  plan <- plan_selections(targets)
  built <- lapply(plan$functions, function(fn_plan) {
    target <- targets[[fn_plan$name]]
    first_id <- if (nrow(fn_plan$sites)) fn_plan$sites$id[[1L]] else 0L
    list(
      fn_plan = fn_plan,
      target = target,
      instrumented = transform_function(target$fn, fn_plan, first_id)
    )
  })

  previous_sites <- counter_size()
  swapped <- list()
  committed <- FALSE
  on.exit(
    if (!committed) {
      for (w in rev(swapped)) {
        tryCatch(
          if (w$had) {
            replace_binding(w$env, w$binding, w$before)
          } else {
            rm(list = w$binding, envir = w$env)
          },
          error = function(e) NULL
        )
      }
      counter_alloc(previous_sites)
    },
    add = TRUE
  )
  counter_alloc(plan$n_sites)

  replaced <- list()
  s3_index <- new.env(parent = emptyenv())
  for (b in built) {
    target <- b$target
    had <- exists(target$binding, envir = target$env, inherits = FALSE)
    before <- if (had) get(target$binding, envir = target$env, inherits = FALSE)
    # The copies are read before the namespace binding changes: reading an
    # S3 entry forces its promise, which must give the closure as it was,
    # so a rollback puts it back rather than leaving it instrumented.
    copies <- read_copies(namespace_copies(target, s3_index))
    replace_binding(target$env, target$binding, b$instrumented)
    swapped[[length(swapped) + 1L]] <- list(
      env = target$env,
      binding = target$binding,
      had = had,
      before = before
    )
    # A copy is rebound only while it is still the closure being replaced,
    # the original or the previous call's instrumented copy, as trace() and
    # assignInNamespace() do. One the user reassigned is left alone, and
    # find_aliases() reports it.
    rebound <- 0L
    for (copy in copies) {
      if (
        !identical(copy$value, target$fn) &&
          !(had && identical(copy$value, before))
      ) {
        next
      }
      replace_binding(copy$env, copy$binding, b$instrumented)
      swapped[[length(swapped) + 1L]] <- list(
        env = copy$env,
        binding = copy$binding,
        had = TRUE,
        before = copy$value
      )
      rebound <- rebound + 1L
    }
    replaced[[b$fn_plan$name]] <- list(
      name = b$fn_plan$name,
      binding = target$binding,
      env = target$env,
      source = target$source,
      original = target$fn,
      instrumented = b$instrumented,
      attached = any(vapply(copies, function(x) x$kind == "attached", NA)),
      copies = rebound,
      sites = nrow(b$fn_plan$sites)
    )
  }

  state$targets <- targets
  state$skipped <- skipped
  state$plan <- plan
  state$replaced <- replaced
  committed <- TRUE

  # Recorded rather than changed: R recompiles a closure whose body was
  # reassigned on its own, and the level explains a performance difference
  # between two otherwise identical campaigns.
  state$jit <- jit_level()

  invisible(instrumentation_report())
}

# Whether a selection resolved to the closure already recorded for its name:
# the original, or the instrumented copy this session put in its place, in
# the same environment.
is_recorded_closure <- function(selection, known) {
  if (!identical(selection$env, known$env)) {
    return(FALSE)
  }
  replaced <- state$replaced[[known$name]]
  identical(selection$fn, known$fn) ||
    (!is.null(replaced) && identical(selection$fn, replaced$instrumented))
}

# A locked binding is the normal case in a namespace, so unlocking is part of
# the job rather than an error. The lock is restored even if assignment fails,
# so a half-instrumented package is never left writable.
replace_binding <- function(env, name, value) {
  locked <- environmentIsLocked(env) && bindingIsLocked(name, env)
  if (locked) {
    unlockBinding(name, env)
    on.exit(
      tryCatch(lockBinding(name, env), error = function(e) NULL),
      add = TRUE
    )
  }
  assign(name, value, envir = env)
  invisible(NULL)
}

# The other places a namespace closure is bound, which replacing the
# namespace binding does not reach: the export library() copied into
# package:<name> (#135), and each S3 method the namespace registered on
# another package's generic, in that generic's table (#138). Methods for the
# namespace's own generics are in its own table, which select_package()
# instruments as targets of their own. Base is skipped: package:base and
# its namespace share their bindings.
namespace_copies <- function(target, s3_index) {
  ns <- target$env
  if (
    !identical(target$source, "namespace") ||
      !isNamespace(ns) ||
      isBaseNamespace(ns)
  ) {
    return(list())
  }
  name <- getNamespaceName(ns)
  out <- list()
  pe <- attached_package_env(name)
  if (!is.null(pe) && exists(target$binding, envir = pe, inherits = FALSE)) {
    out[[1L]] <- list(
      kind = "attached",
      env = pe,
      binding = target$binding
    )
  }
  if (is.null(s3_index[[name]])) {
    s3_index[[name]] <- s3_registrations(ns)
  }
  for (reg in s3_index[[name]][[target$binding]]) {
    out[[length(out) + 1L]] <- list(
      kind = "s3",
      env = reg$table,
      binding = reg$entry
    )
  }
  out
}

attached_package_env <- function(name) {
  pos <- match(paste0("package:", name), search())
  if (is.na(pos)) {
    return(NULL)
  }
  env <- as.environment(pos)
  if (identical(env, baseenv())) NULL else env
}

# Each copy's current value; one that cannot be read is dropped.
read_copies <- function(copies) {
  out <- list()
  for (copy in copies) {
    value <- tryCatch(
      get(copy$binding, envir = copy$env, inherits = FALSE),
      error = function(e) NULL
    )
    if (is.function(value)) {
      copy$value <- value
      out[[length(out) + 1L]] <- copy
    }
  }
  out
}

# The S3 tables outside the namespace that hold its methods, by the name of
# the namespace binding each entry came from. The generic's home is found as
# registerS3methods() finds it when the namespace loads, which is what
# assignInNamespace() relies on too.
s3_registrations <- function(ns) {
  info <- tryCatch(
    getNamespaceInfo(ns, "S3methods"),
    error = function(e) NULL
  )
  if (!is.matrix(info) || !nrow(info)) {
    return(list())
  }
  own <- get0(".__S3MethodsTable__.", envir = ns, inherits = FALSE)
  out <- list()
  for (i in seq_len(nrow(info))) {
    generic <- info[i, 1L]
    entry <- paste(generic, info[i, 2L], sep = ".")
    fun <- if (is.na(info[i, 3L])) entry else info[i, 3L]
    delayed <- if (ncol(info) >= 4L) info[i, 4L] else NA_character_
    home <- tryCatch(
      s3_generic_home(generic, delayed, ns),
      error = function(e) NULL
    )
    if (!is.environment(home)) {
      next
    }
    table <- get0(".__S3MethodsTable__.", envir = home, inherits = FALSE)
    if (
      !is.environment(table) ||
        identical(table, own) ||
        !exists(entry, envir = table, inherits = FALSE)
    ) {
      next
    }
    out[[fun]] <- c(out[[fun]], list(list(table = table, entry = entry)))
  }
  out
}

s3_generic_home <- function(generic, delayed, ns) {
  if (!is.na(delayed)) {
    if (!isNamespaceLoaded(delayed)) {
      return(NULL)
    }
    where <- asNamespace(delayed)
  } else {
    known <- .knownS3Generics[generic]
    if (!is.na(known)) {
      return(asNamespace(known))
    }
    where <- parent.env(ns)
  }
  fn <- get0(generic, envir = where, mode = "function")
  if (is.null(fn)) {
    return(NULL)
  }
  # An S4 generic made from an S3 one keeps the S3 generic as its default.
  if (inherits(fn, "genericFunction") && is.function(attr(fn, "default"))) {
    fn <- attr(fn, "default")
  }
  if (typeof(fn) == "closure") environment(fn) else .BaseNamespaceEnv
}

jit_level <- function() {
  lvl <- suppressWarnings(as.integer(Sys.getenv("R_ENABLE_JIT", NA_character_)))
  if (!is.na(lvl)) {
    return(lvl)
  }
  # compiler::enableJIT() returns the *previous* level, so asking costs a
  # round trip rather than a read.
  previous <- compiler::enableJIT(-1L)
  previous
}

#' Restore every instrumented binding
#'
#' Mostly for tests and interactive work: a campaign process exits rather than
#' tidying up. Refused, with an error of class `zufuzz_region_in_use`, while
#' the libFuzzer engine holds the counter region.
#'
#' @return Invisibly, the number of bindings restored.
#' @export
uninstrument <- function() {
  # The libFuzzer engine registered the region and reads it around every
  # input; restoring the bindings and freeing it under the engine would
  # leave it a dangling pointer (#74). Refused before anything changes.
  if (identical(counter_sink(), "libfuzzer")) {
    zufuzz_abort(
      paste0(
        "zufuzz: the libFuzzer engine holds the counter region; ",
        "uninstrument() cannot run during a campaign"
      ),
      "zufuzz_region_in_use"
    )
  }
  n <- 0L
  s3_index <- new.env(parent = emptyenv())
  for (r in state$replaced) {
    # Only a binding that still holds the instrumented copy is restored: one
    # the user has reassigned since keeps the user's value (#153).
    current <- if (exists(r$binding, envir = r$env, inherits = FALSE)) {
      get(r$binding, envir = r$env, inherits = FALSE)
    }
    ok <- (is.null(r$instrumented) || identical(current, r$instrumented)) &&
      tryCatch(
        {
          replace_binding(r$env, r$binding, r$original)
          TRUE
        },
        error = function(e) FALSE
      )
    if (ok) {
      n <- n + 1L
    }
    # Then each copy that still holds the instrumented closure: the ones
    # apply_instrumentation() rebound, and the ones library() took from the
    # namespace while it was instrumented (#135). Looked up afresh, so a
    # package detached since is skipped and one attached again is found.
    # After the namespace, so an S3 promise forced here gives the original.
    if (!is.null(r$instrumented)) {
      for (copy in read_copies(namespace_copies(r, s3_index))) {
        if (identical(copy$value, r$instrumented)) {
          tryCatch(
            replace_binding(copy$env, copy$binding, r$original),
            error = function(e) NULL
          )
        }
      }
    }
  }
  reset_state()
  counter_thaw()
  counter_alloc(0)
  invisible(n)
}

#' What instrumentation did, and did not, reach
#'
#' Reports the selections that were instrumented, the regions the transformer
#' declined to enter, and any alias that still refers to an uninstrumented
#' copy. The last of these is the one worth reading: replacing a binding
#' cannot reach a closure someone already captured.
#'
#' @return A `zufuzz_instrumentation_report`.
#' @export
instrumentation_report <- function() {
  plan <- state$plan
  structure(
    list(
      version = instrumentation_version,
      digest = if (is.null(plan)) NA_character_ else plan_digest(plan),
      n_functions = length(state$replaced),
      n_sites = if (is.null(plan)) 0L else plan$n_sites,
      n_comparisons = if (is.null(plan)) 0L else plan$n_comparisons,
      functions = vapply(state$replaced, function(r) r$name, character(1)),
      skips = if (is.null(plan)) NULL else plan_skips(plan),
      aliases = find_aliases(state$replaced),
      jit = state$jit,
      sink = counter_sink(),
      frozen = counter_frozen()
    ),
    class = "zufuzz_instrumentation_report"
  )
}

# Replacing a binding updates one place. A copy taken before that -- a
# package that imported the function into its own namespace, or a closure that
# captured it -- still refers to the original and will not be counted.
# Reporting it is the honest alternative to pretending coverage is complete.
find_aliases <- function(replaced) {
  if (!length(replaced)) {
    return(character(0))
  }
  wanted <- unique(vapply(replaced, function(r) r$binding, character(1)))
  originals <- lapply(replaced, function(r) r$original)
  names(originals) <- vapply(replaced, function(r) r$binding, character(1))

  out <- c(search_path_aliases(replaced), attached_reassigned(replaced))
  for (ns_name in loadedNamespaces()) {
    if (ns_name %in% never_instrument) {
      next
    }
    ns <- tryCatch(asNamespace(ns_name), error = function(e) NULL)
    if (is.null(ns)) {
      next
    }
    imports <- parent.env(ns)
    if (!is.environment(imports)) {
      next
    }
    present <- intersect(ls(imports, all.names = TRUE), wanted)
    for (nm in present) {
      value <- tryCatch(
        get(nm, envir = imports, inherits = FALSE),
        error = function(e) NULL
      )
      if (!is.null(value) && identical(value, originals[[nm]])) {
        out <- c(out, paste0(ns_name, " imports an uninstrumented ", nm, "()"))
      }
    }
  }
  out
}

# A copy of an original on the search path: attached with attach(), or a
# package env that instrumenting did not rebind. Base is skipped (see
# namespace_copies()), and so is zufuzz.
search_path_aliases <- function(replaced) {
  bindings <- vapply(replaced, function(r) r$binding, character(1))
  out <- character(0)
  for (pos in seq_along(search())) {
    where <- search()[[pos]]
    env <- as.environment(pos)
    if (
      identical(env, baseenv()) ||
        where %in% paste0("package:", never_instrument)
    ) {
      next
    }
    for (nm in intersect(ls(env, all.names = TRUE), bindings)) {
      value <- tryCatch(
        get(nm, envir = env, inherits = FALSE),
        error = function(e) NULL
      )
      if (!is.function(value)) {
        next
      }
      for (r in replaced[bindings == nm]) {
        if (!identical(env, r$env) && identical(value, r$original)) {
          out <- c(out, paste0(where, " holds an uninstrumented ", nm, "()"))
          break
        }
      }
    }
  }
  unique(out)
}

# An export in package:<name> that is neither the original nor the
# instrumented closure was reassigned by someone; instrumenting leaves it.
attached_reassigned <- function(replaced) {
  out <- character(0)
  for (r in replaced) {
    if (!identical(r$source, "namespace") || isBaseNamespace(r$env)) {
      next
    }
    pe <- attached_package_env(getNamespaceName(r$env))
    if (is.null(pe) || !exists(r$binding, envir = pe, inherits = FALSE)) {
      next
    }
    value <- tryCatch(
      get(r$binding, envir = pe, inherits = FALSE),
      error = function(e) NULL
    )
    if (
      is.function(value) &&
        !identical(value, r$instrumented) &&
        !identical(value, r$original)
    ) {
      out <- c(
        out,
        paste0(
          "package:",
          getNamespaceName(r$env),
          "'s ",
          r$binding,
          "() is not the namespace's, and is not instrumented"
        )
      )
    }
  }
  out
}

#' @export
print.zufuzz_instrumentation_report <- function(x, ...) {
  cat(sprintf(
    "<zufuzz instrumentation> %d function(s), %d site(s), %d comparison site(s)\n",
    x$n_functions,
    x$n_sites,
    x$n_comparisons
  ))
  if (!is.na(x$digest)) {
    cat(sprintf(
      "  version %s, digest %s\n",
      x$version,
      substr(x$digest, 1, 12)
    ))
  }
  cat(sprintf(
    "  sink %s%s, JIT level %s\n",
    x$sink,
    if (isTRUE(x$frozen)) " (frozen)" else "",
    if (is.na(x$jit)) "unknown" else x$jit
  ))
  if (!is.null(x$skips) && nrow(x$skips)) {
    cat(sprintf("  %d region(s) not instrumented\n", nrow(x$skips)))
  }
  if (length(x$aliases)) {
    cat(sprintf("  %d uninstrumented alias(es):\n", length(x$aliases)))
    for (a in utils::head(x$aliases, 5L)) {
      cat("    ", a, "\n", sep = "")
    }
    if (length(x$aliases) > 5L) {
      cat("    ... and ", length(x$aliases) - 5L, " more\n", sep = "")
    }
  }
  if (x$n_sites == 0L) {
    cat("  nothing is instrumented: a campaign would be unguided\n")
  }
  invisible(x)
}
