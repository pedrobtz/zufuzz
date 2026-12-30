# The harness entry point.
#
# `fuzz()` has three execution models (design section 4). Only run-once is
# implemented here: read each listed input, run the target on it, record what
# happened, and *return*. It never kills the process, it needs no engine, and
# it is what replay(), coverage reporting and the Windows story are built on.
#
# The worker loop (Stage 6) and the in-process companion engine reuse
# everything below the dispatch: the same target invocation, the same escaped
# error handling, the same sidecar.

# The environment variable lets a caller in another process -- fuzz_file(),
# replay() and minimize() -- decide where a harness writes its findings,
# without the harness script having to know or care. It outranks the
# harness's own `artifact_dir`: those callers learn what the child found only
# by reading that directory, so a harness that wrote elsewhere would report
# a crash as a clean run (#155).
default_artifact_dir <- function(artifact_dir = NULL) {
  from_env <- Sys.getenv("ZUFUZZ_ARTIFACT_DIR", unset = "")
  if (nzchar(from_env)) {
    return(from_env)
  }
  artifact_dir %||% file.path(".zufuzz", "artifacts")
}

#' Run a fuzzing harness
#'
#' The entry point a harness script calls. What it does depends on the engine:
#'
#' * `"none"` — run each listed input once and return. No engine needed, works
#'   everywhere, and never terminates the process. This is how [replay()] runs
#'   an artifact and how coverage over a corpus is reported. Each input is
#'   written to `inflight-<pid>-<n>` in `artifact_dir` while it runs, so an
#'   input that kills the process (a native crash, say) is left on disk; run
#'   the harness through [fuzz_file()] to have it, and any input that hangs,
#'   made into an artifact and the rest of the inputs run.
#' * `"afl"`, `"libfuzzer"` — a campaign. These require an engine that is not
#'   part of this package: an AFL++ supervisor, or the zufuzz.libfuzzer
#'   companion package, which runs libFuzzer in this process. A campaign never
#'   returns, so `fuzz()` refuses to start one from an interactive session.
#'
#' @param test_one_input A function of one argument, called with a raw vector.
#'   Its return value is ignored; an escaped error is a finding, and so is
#'   any condition it raises with [stop()], an error or not.
#' @param args Character vector of inputs: file paths, or directories whose
#'   files are each run once. Defaults to the command line, so a harness run
#'   as `Rscript harness.R corpus/` does the obvious thing.
#' @param ... Engine flags as named arguments, passed to libFuzzer as
#'   `-name=value` and validated by it. Under `"none"` and `"afl"` they are
#'   ignored: an AFL++ supervisor takes its flags on its own command line.
#'   Run-once reads one flag from `args`, libFuzzer's `-runs=N`: run at most
#'   N inputs.
#' @param engine Which execution model to use. `"auto"` is `"afl"` under an
#'   attached AFL++ supervisor and `"none"` otherwise; the companion is used
#'   only when asked for by name.
#' @param before_each A zero-argument function run before each input. Not
#'   counted as coverage. An error in it is the harness's, not a finding:
#'   run-once raises it, and an AFL++ child reports it and dies of `SIGABRT`
#'   with no artifact.
#' @param rng_seed Integer. When given, R's RNG state is restored to this seed
#'   before every input, so a target that samples is still reproducible.
#' @param gc_torture `TRUE`, or an integer step for [gctorture2()]. Makes
#'   missing `PROTECT`s in native code fail loudly. Expect a large slowdown;
#'   restored on exit.
#' @param artifact_dir Where findings are written. Defaults to
#'   `.zufuzz/artifacts`. The environment variable `ZUFUZZ_ARTIFACT_DIR`
#'   outranks it: [fuzz_file()], [replay()] and [minimize()] set it, and read
#'   the child's findings from there.
#' @param coverage_out Path to write a coverage report for this run.
#' @param quiet Suppress the progress summary.
#' @return For `engine = "none"`, a `zufuzz_run` summarising the inputs,
#'   invisibly. Other engines do not return.
#' @export
#' @examples
#' target <- function(data) {
#'   if (length(data) > 2 && data[[1]] == as.raw(0x7a)) "z" else "other"
#' }
#' corpus <- tempfile()
#' dir.create(corpus)
#' writeBin(as.raw(c(0x7a, 0x75, 0x66)), file.path(corpus, "seed"))
#'
#' fuzz(target, args = corpus, engine = "none", artifact_dir = tempfile())
fuzz <- function(
  test_one_input,
  args = commandArgs(trailingOnly = TRUE),
  ...,
  engine = c("auto", "none", "afl", "libfuzzer"),
  before_each = NULL,
  rng_seed = NULL,
  gc_torture = FALSE,
  artifact_dir = NULL,
  coverage_out = NULL,
  quiet = FALSE
) {
  engine <- match.arg(engine)

  if (!is.function(test_one_input)) {
    stop("zufuzz: `test_one_input` must be a function", call. = FALSE)
  }
  if (length(formals(test_one_input)) < 1L) {
    stop(
      "zufuzz: `test_one_input` must take one argument, the input bytes",
      call. = FALSE
    )
  }
  if (!is.null(before_each) && !is.function(before_each)) {
    stop("zufuzz: `before_each` must be a function or NULL", call. = FALSE)
  }
  if (isTRUE(state$in_fuzz)) {
    stop("zufuzz: fuzz() is already running in this process", call. = FALSE)
  }

  resolved <- resolve_engine(engine)

  if (!identical(resolved, "none")) {
    # A campaign either never returns or hands the process to a supervisor.
    # Either way it would take an interactive session with it.
    if (interactive()) {
      stop(
        "zufuzz: a campaign would end this session. Run the harness with ",
        "Rscript, or use engine = \"none\" to run inputs once.",
        call. = FALSE
      )
    }
    # A supervisor announces itself before exec'ing the target. Without one,
    # the fork server handshake would fail on its first write and the harness
    # would return having done nothing at all -- so say what is wrong instead.
    if (identical(resolved, "afl") && !nzchar(Sys.getenv("__AFL_SHM_ID"))) {
      stop(
        "zufuzz: engine \"afl\" needs a supervisor. Run this harness under ",
        "afl-fuzz, or through fuzz_file(engine = \"afl\"); ",
        "engine = \"none\" runs listed inputs once.",
        call. = FALSE
      )
    }
  }

  if (identical(resolved, "none") && nzchar(Sys.getenv("__AFL_SHM_ID"))) {
    # A supervisor is attached but this harness asked for run-once. It will
    # read its inputs, exit, and never speak the protocol -- which afl-fuzz
    # reports as a broken target. Worth saying out loud: the alternative is a
    # campaign that looks like it started and tested nothing.
    warning(
      "zufuzz: a fuzzing supervisor is attached, but this harness asked for ",
      "engine = \"none\"; it will run its inputs once and exit. Use ",
      "engine = \"auto\" for a harness that should work both ways.",
      call. = FALSE
    )
  }

  # Looked up before anything changes, so a missing companion is refused
  # with the session as it was.
  companion <- if (identical(resolved, "libfuzzer")) companion_engine()

  state$in_fuzz <- TRUE
  on.exit(state$in_fuzz <- FALSE, add = TRUE)

  if (identical(resolved, "libfuzzer")) {
    return(run_libfuzzer(
      engine = companion,
      test_one_input = test_one_input,
      args = args,
      dots = list(...),
      before_each = before_each,
      rng_seed = rng_seed,
      gc_torture = gc_torture,
      artifact_dir = default_artifact_dir(artifact_dir),
      coverage_out = coverage_out
    ))
  }

  if (identical(resolved, "afl")) {
    return(invisible(run_afl_worker(
      test_one_input = test_one_input,
      before_each = before_each,
      rng_seed = rng_seed,
      gc_torture = gc_torture,
      artifact_dir = default_artifact_dir(artifact_dir)
    )))
  }

  run_once(
    test_one_input = test_one_input,
    inputs = utils::head(collect_inputs(args), runs_flag(args)),
    before_each = before_each,
    rng_seed = rng_seed,
    gc_torture = gc_torture,
    artifact_dir = default_artifact_dir(artifact_dir),
    coverage_out = coverage_out,
    quiet = quiet
  )
}

`%||%` <- function(x, y) if (is.null(x)) y else x

# Design section 3's order. Only the last branch is implemented; the others
# are detected so that the error names what is present rather than pretending
# nothing is.
resolve_engine <- function(engine) {
  if (identical(engine, "auto")) {
    # An attached supervisor announces itself in the environment, which is how
    # the child half of AFL's protocol is meant to be discovered (Stage 6).
    if (nzchar(Sys.getenv("__AFL_SHM_ID"))) {
      return("afl")
    }
    # The companion package is checked for here from the stage that ships it.
    # Naming it earlier is not free: `R CMD check` warns about a
    # requireNamespace() call for a package that is not declared, and it
    # cannot be declared before it exists.
    return("none")
  }
  engine
}

# Positional arguments are files or directories, exactly as libFuzzer treats
# them. Anything beginning with "-" is an engine flag, not an input.
collect_inputs <- function(args) {
  args <- args[!startsWith(args, "-")]
  out <- character(0)
  for (a in args) {
    if (dir.exists(a)) {
      # Radix, so the order is by bytes in every locale: under the same
      # flags, -runs=N must pick the same N inputs everywhere (#159).
      files <- list.files(a, full.names = TRUE, recursive = FALSE)
      out <- c(out, sort(files, method = "radix"))
    } else if (file.exists(a)) {
      out <- c(out, a)
    } else {
      warning("zufuzz: no such input: ", a, call. = FALSE)
    }
  }
  out[!dir.exists(out)]
}

# `-runs=N` among the flags, as libFuzzer spells it: run at most N inputs.
# The last one given wins, as on libFuzzer's command line. Anything that is
# not a whole number of at least zero is refused rather than ignored.
runs_flag <- function(args) {
  hit <- grep("^-runs=", args, value = TRUE)
  if (!length(hit)) {
    return(Inf)
  }
  value <- sub("^-runs=", "", utils::tail(hit, 1L))
  n <- suppressWarnings(as.numeric(value))
  if (!isTRUE(n >= 0) || (is.finite(n) && n != floor(n))) {
    zufuzz_abort(
      sprintf("zufuzz: -runs=%s is not a number of inputs", value),
      "zufuzz_bad_argument"
    )
  }
  n
}

read_input <- function(path) {
  readBin(path, what = "raw", n = file.info(path)$size)
}

# gctorture is process-global, so it is always restored -- including when the
# target errors. This is the R-specific complement to a sanitizer: it makes a
# missing PROTECT in native code fail where it happens rather than later.
#
# The caller's step is what comes back, not "off" (#46): gctorture2() returns
# the step it replaced, and that is restored. Its `wait` and
# `inhibit_release` cannot be read back from R, so they return to
# gctorture2()'s defaults for that step.
with_torture <- function(gc_torture, expr) {
  if (isFALSE(gc_torture) || is.null(gc_torture)) {
    return(expr)
  }
  step <- if (isTRUE(gc_torture)) 1L else as.integer(gc_torture)
  previous <- gctorture2(step)
  on.exit(gctorture2(previous), add = TRUE)
  expr
}

#' Run the target on one input and classify what happened
#'
#' Shared by every execution model, so that a finding means the same thing
#' whichever one produced it.
#'
#' @return A list with `kind` (`"normal"` or `"error"`), and for an error the
#'   fingerprint, condition and bounded traceback.
#' @noRd
invoke_target <- function(
  test_one_input,
  bytes,
  before_each = NULL,
  rng_state = NULL
) {
  # Everything already on the stack belongs to the caller, not to the target.
  base_depth <- length(sys.calls())

  if (!is.null(rng_state)) {
    assign(".Random.seed", rng_state, envir = globalenv())
  }
  if (!is.null(before_each)) {
    before_each()
  }

  frames <- NULL
  fns <- NULL
  capture <- function(e) {
    # Captured here, while the stack still exists; by the time tryCatch runs
    # the frames are gone.
    frames <<- sys.calls()
    fns <<- lapply(seq_along(frames), sys.function)
  }
  # stop() with a condition that is not an error escapes tryCatch(error =)
  # and halts R (#152): in an AFL child, through the exit path that deletes
  # the fork server's tempdir() (#39). It ends the target just as an error
  # does, so it is a finding. Only stop() counts: a condition that is merely
  # signalled, a warning or a message returns to the target.
  #
  # The handler leaves through an internal error that the tryCatch() below
  # unwraps, not through withRestarts(): that is R code which allocates on
  # every call, and under gc_torture every allocation before the target is
  # a full collection.
  stopped <- function(cnd) {
    if (
      !inherits(cnd, "error") &&
        identical(sys.function(sys.nframe() - 1L), base::stop)
    ) {
      capture(cnd)
      stop(structure(
        list(message = "", call = NULL, condition = cnd),
        class = c("zufuzz_stopped", "error", "condition")
      ))
    }
  }
  cnd <- tryCatch(
    withCallingHandlers(
      {
        test_one_input(bytes)
        NULL
      },
      error = capture,
      condition = stopped
    ),
    error = function(e) if (inherits(e, "zufuzz_stopped")) e$condition else e
  )

  if (is.null(cnd)) {
    return(list(kind = "normal"))
  }

  site <- signal_site(
    frames,
    fns,
    base_depth = base_depth,
    skip = list(capture, stopped, base::.handleSimpleError),
    cnd = cnd
  )
  fp <- fingerprint_condition(cnd, site = site)
  expected <- expected_fingerprint()
  if (!is.null(expected) && !identical(fp$digest, expected)) {
    # A different bug. Reported as normal so that a minimizer cannot shrink
    # one finding into another and call it progress.
    return(list(kind = "normal", suppressed = fp$digest))
  }

  list(
    kind = "error",
    fingerprint = fp,
    condition = cnd,
    traceback = bounded_traceback(frames, base_depth = base_depth)
  )
}

# The diagnostic the user actually reads. Written to stderr because that is
# where a harness's diagnostics belong, and from R rather than from C -- the
# shared object is not allowed to write to the standard streams.
report_finding <- function(outcome, path) {
  msg <- c(
    "==zufuzz== Uncaught R error",
    paste0(
      "  classes:     ",
      paste(outcome$fingerprint$classes, collapse = ", ")
    ),
    paste0("  message:     ", outcome$fingerprint$message),
    paste0("  call:        ", outcome$fingerprint$call),
    if (length(outcome$fingerprint$site) && nzchar(outcome$fingerprint$site)) {
      paste0("  raised by:   ", outcome$fingerprint$site)
    },
    paste0("  fingerprint: ", outcome$fingerprint$digest),
    if (!is.na(path)) paste0("  artifact:    ", path)
  )
  if (length(outcome$traceback)) {
    msg <- c(msg, "  traceback:", paste0("    ", outcome$traceback))
  }
  message(paste(msg, collapse = "\n"))
}

run_once <- function(
  test_one_input,
  inputs,
  before_each,
  rng_seed,
  gc_torture,
  artifact_dir,
  coverage_out,
  quiet
) {
  rng_state <- NULL
  if (!is.null(rng_seed)) {
    # Captured once and copied back per input: cheaper than re-seeding, and it
    # makes a sample()-dependent target reproducible without the target
    # knowing anything about it.
    old <- if (exists(".Random.seed", envir = globalenv(), inherits = FALSE)) {
      get(".Random.seed", envir = globalenv())
    } else {
      NULL
    }
    # Registered before set.seed(), and absent stays absent: a session that
    # had never drawn a random number must not leave fuzz() with a seed in
    # its global environment (#72).
    on.exit(
      if (is.null(old)) {
        if (exists(".Random.seed", envir = globalenv(), inherits = FALSE)) {
          rm(".Random.seed", envir = globalenv())
        }
      } else {
        assign(".Random.seed", old, envir = globalenv())
      },
      add = TRUE
    )
    set.seed(rng_seed)
    rng_state <- get(".Random.seed", envir = globalenv())
  }

  findings <- list()
  counter_reset()

  # The input in flight is on disk while it runs (#208), so a process that
  # dies of it leaves it behind. A directory made only to hold it goes again.
  created <- missing_directories(artifact_dir)
  dir.create(artifact_dir, recursive = TRUE, showWarnings = FALSE)
  on.exit(remove_if_empty(created), add = TRUE)

  # A child that fuzz_file() restarts after a hang or a death skips the
  # inputs its predecessor already ran. The positions stay those of the whole
  # list, so the in-flight file names the same input in every child.
  skip <- resume_after()
  positions <- seq_along(inputs)
  if (skip > 0L) {
    positions <- positions[positions > skip]
    inputs <- inputs[positions]
  }

  for (i in seq_along(inputs)) {
    path <- inputs[[i]]
    bytes <- read_input(path)
    inflight <- hold_in_flight(bytes, artifact_dir, positions[[i]])
    outcome <- tryCatch(
      with_torture(
        gc_torture,
        invoke_target(test_one_input, bytes, before_each, rng_state)
      ),
      # Unwinding is not dying: an error in before_each, or an interrupt,
      # leaves nothing behind to be read as a crash.
      finally = unlink(inflight)
    )
    if (identical(outcome$kind, "error")) {
      sidecar <- new_sidecar(
        bytes,
        kind = "crash",
        fingerprint = outcome$fingerprint,
        traceback = outcome$traceback,
        harness = harness_path(),
        rng_seed = rng_seed,
        engine = "none"
      )
      written <- write_artifact(bytes, sidecar, artifact_dir)
      report_finding(outcome, written)
      findings[[length(findings) + 1L]] <- list(
        input = path,
        artifact = written,
        fingerprint = outcome$fingerprint$digest
      )
    }
  }

  if (!is.null(coverage_out)) {
    write_coverage(coverage_out)
  }

  result <- structure(
    list(
      engine = "none",
      inputs = length(inputs),
      findings = findings,
      coverage = coverage_summary()
    ),
    class = "zufuzz_run"
  )

  if (!quiet) {
    print(result)
  }
  invisible(result)
}

# -- the input in flight (#205, #208) -----------------------------------------
#
# Run-once writes each input to `inflight-<pid>-<n>` in the artifact
# directory before running it, `n` its position among the inputs, and
# removes it when the input returns. A process that dies of an input leaves
# the file, holding exactly the bytes that killed it; fuzz_file() reads it
# to name a hang or a death, and turns it into the artifact. Written under
# another name and renamed, so a reader never sees half an input.
inflight_pattern <- function(pid = "[0-9]+") {
  sprintf("^inflight-%s-([0-9]+)$", pid)
}

hold_in_flight <- function(bytes, dir, position) {
  path <- file.path(dir, sprintf("inflight-%d-%d", Sys.getpid(), position))
  tmp <- paste0(path, ".tmp")
  writeBin(bytes, tmp)
  if (!file.rename(tmp, path)) {
    unlink(tmp)
  }
  path
}

# ZUFUZZ_RESUME_AFTER, set by fuzz_file() when it restarts a child: the
# number of inputs already run.
resume_after <- function() {
  value <- Sys.getenv("ZUFUZZ_RESUME_AFTER", unset = "")
  n <- suppressWarnings(as.integer(value))
  if (!nzchar(value) || is.na(n) || n < 0L) 0L else n
}

# The directories dir.create(recursive = TRUE) would make for `dir`, deepest
# first.
missing_directories <- function(dir) {
  out <- character(0)
  while (!dir.exists(dir) && !identical(dirname(dir), dir)) {
    out <- c(out, dir)
    dir <- dirname(dir)
  }
  out
}

remove_if_empty <- function(dirs) {
  for (d in dirs) {
    if (
      dir.exists(d) && !length(list.files(d, all.files = TRUE, no.. = TRUE))
    ) {
      unlink(d, recursive = TRUE)
    }
  }
}

# The script R is running, when there is one. Recorded in a sidecar so a
# finding can say what produced it.
harness_path <- function() {
  args <- commandArgs(trailingOnly = FALSE)
  hit <- grep("^--file=", args, value = TRUE)
  if (!length(hit)) {
    return(NA_character_)
  }
  normalizePath(sub("^--file=", "", hit[[1L]]), mustWork = FALSE)
}

# The report for `hits`, by default the region's own counts; the companion
# passes the sums it keeps across inputs. Written beside `path` and renamed
# into place, so a reader never sees half a report: under the companion the
# process can end at any moment, a timeout's `_Exit()` included.
write_coverage <- function(path, hits = counter_hits()) {
  sites <- coverage_sites(hits)
  dir <- dirname(path)
  dir.create(dir, recursive = TRUE, showWarnings = FALSE)
  tmp <- tempfile(".coverage-", tmpdir = dir, fileext = ".json")
  on.exit(unlink(tmp), add = TRUE)
  jsonlite::write_json(
    list(
      schema = sidecar_schema_version,
      instrumentation = instrumentation_report()$digest,
      summary = coverage_summary(sites),
      sites = sites
    ),
    tmp,
    auto_unbox = TRUE,
    null = "null",
    pretty = TRUE
  )
  if (!file.rename(tmp, path)) {
    stop("zufuzz: cannot write the coverage report ", path, call. = FALSE)
  }
  invisible(path)
}

#' @export
print.zufuzz_run <- function(x, ...) {
  cat(sprintf("<zufuzz run> engine %s, %d input(s)\n", x$engine, x$inputs))
  if (length(x$findings)) {
    cat(sprintf("  %d finding(s):\n", length(x$findings)))
    for (f in x$findings) {
      cat(sprintf("    %s  %s\n", substr(f$fingerprint, 1, 12), f$artifact))
    }
  } else {
    cat("  no findings\n")
  }
  if (!is.na(x$coverage$proportion)) {
    cat(sprintf(
      "  coverage %d/%d sites (%.0f%%)\n",
      x$coverage$reached,
      x$coverage$sites,
      100 * x$coverage$proportion
    ))
  }
  invisible(x)
}

# -- the in-process engine (the zufuzz.libfuzzer companion) -----------------

# The companion's package name, written once. It is not a Suggests yet: that
# waits until the companion is installable from r-universe (roadmap Stage
# 11), and `R CMD check` notes a requireNamespace() of a literal name that
# DESCRIPTION does not declare.
companion_package <- "zufuzz.libfuzzer"

# The version of the interface the companion is built against (#150): the
# `zufuzz_counter_region` and `zufuzz_set_cmp_hook` CCallables, with the
# types and codes zufuzz_core.h declares for them, and the contract of the
# companion's `libfuzzer_engine()` that fuzz() calls below. R_GetCCallable()
# matches by name only, so the companion reads this before its first .Call,
# with get0(ifnotfound = 1L): a zufuzz without it is version 1. Bumped by
# any change to that interface; it is not recorded in sidecars, because it
# says nothing about what an artifact's bytes mean. Matrix's ABI version,
# which TMB checks, is the pattern.
companion_api_version <- 1L

# The companion's engine: its internal `libfuzzer_engine()`, found by name in
# its namespace, which is loaded but not attached. Design section 15: the
# companion depends on zufuzz, never the reverse, so zufuzz reaches it only
# here, at run time, when a harness asks for it.
companion_engine <- function(package = companion_package) {
  if (!requireNamespace(package, quietly = TRUE)) {
    zufuzz_abort(
      sprintf(
        paste0(
          "zufuzz: engine \"libfuzzer\" is not available: it needs the %s ",
          "package, which is not installed. engine = \"none\" runs listed ",
          "inputs once."
        ),
        package
      ),
      "zufuzz_engine_unavailable"
    )
  }
  ns <- asNamespace(package)
  if (!exists("libfuzzer_engine", envir = ns, inherits = FALSE)) {
    zufuzz_abort(
      sprintf(
        "zufuzz: the installed %s does not provide the libfuzzer engine; update it",
        package
      ),
      "zufuzz_engine_unavailable"
    )
  }
  get("libfuzzer_engine", envir = ns, inherits = FALSE)
}

# Design section 3: zufuzz's defaults, then the harness's own `args`, then the
# named flags, so that an explicit R argument wins (libFuzzer keeps the last
# value of a flag). Positional entries are corpus directories or input files,
# as libFuzzer reads them.
libfuzzer_arguments <- function(args, dots, artifact_dir) {
  c(
    libfuzzer_defaults(artifact_dir),
    args,
    flag_arguments(dots)
  )
}

libfuzzer_defaults <- function(artifact_dir) {
  c(
    paste0("-artifact_prefix=", artifact_dir, "/"),
    "-print_final_stats=1",
    "-timeout=25"
  )
}

#' Hand a campaign to the companion's in-process engine
#'
#' zufuzz keeps what is the same on every engine: the target invocation, the
#' fingerprint gate, the diagnostic and the sidecar. The companion gets one
#' function per input, `run_input(bytes)`, which returns `TRUE` when an
#' escaped error was reported and written (so the bridge must `abort()`, and
#' libFuzzer write `crash-<sha1>`), and `FALSE` otherwise; with it the
#' argument vector, the harness path, and the path at which to write the
#' re-exec wrapper. The companion owns `argv[0]`, the signals and the
#' driver, and does not return.
#'
#' With `coverage_out`, the companion also gets `coverage(hits)`, which writes
#' the run-once report for the hit counts it passes. libFuzzer zeroes the
#' counters before every input, so the companion keeps the campaign's sums
#' itself and calls this whenever they change: libFuzzer ends a timeout or a
#' crash with `_Exit()`, which runs no exit handler (design section 6).
#'
#' @noRd
run_libfuzzer <- function(
  engine,
  test_one_input,
  args,
  dots,
  before_each,
  rng_seed,
  gc_torture,
  artifact_dir,
  coverage_out = NULL
) {
  # Before anything is written: an older companion has no `coverage`
  # argument, and a campaign that silently wrote no report would look like
  # one that reached nothing.
  if (!is.null(coverage_out) && !("coverage" %in% names(formals(engine)))) {
    zufuzz_abort(
      sprintf(
        "zufuzz: the installed %s cannot write coverage_out; update it",
        companion_package
      ),
      "zufuzz_engine_unavailable"
    )
  }
  argv <- libfuzzer_arguments(args, dots, artifact_dir)
  if (!is.null(coverage_out)) {
    refuse_parallel_coverage(argv)
  }
  dir.create(artifact_dir, recursive = TRUE, showWarnings = FALSE)
  harness <- harness_path()

  rng_state <- NULL
  if (!is.null(rng_seed)) {
    # The process never returns to a caller, so there is no state to give
    # back: capture once, copy back before each input.
    set.seed(rng_seed)
    rng_state <- get(".Random.seed", envir = globalenv())
  }

  run_input <- function(bytes) {
    outcome <- with_torture(
      gc_torture,
      invoke_target(test_one_input, bytes, before_each, rng_state)
    )
    if (!identical(outcome$kind, "error")) {
      return(FALSE)
    }
    sidecar <- new_sidecar(
      bytes,
      kind = "crash",
      fingerprint = outcome$fingerprint,
      traceback = outcome$traceback,
      harness = harness,
      rng_seed = rng_seed,
      engine = "libfuzzer",
      extra = list(flags = argv)
    )
    # A sidecar that cannot be written must not hide the finding: libFuzzer
    # still writes the artifact once the bridge aborts.
    written <- tryCatch(
      write_artifact(bytes, sidecar, artifact_dir),
      error = function(e) NA_character_
    )
    report_finding(outcome, written)
    TRUE
  }

  # Probes wrap as sancov's counters do, and the plan is frozen: a site id
  # must mean the same counter for the whole campaign.
  counter_attach("libfuzzer")
  handoff <- list(
    run_input = run_input,
    args = argv,
    harness = harness,
    wrapper = libfuzzer_wrapper_path(harness)
  )
  if (!is.null(coverage_out)) {
    handoff$coverage <- function(hits) write_coverage(coverage_out, hits)
  }
  do.call(engine, handoff)
}

# Under -fork, -jobs and -merge libFuzzer runs the inputs in child
# processes, each its own fuzz() writing the same coverage_out: the report
# would be whichever child wrote last, which looks like a campaign's and is
# not (decided 2026-12-09, design section 6). libFuzzer keeps the last value
# of a flag, and anything but 0 turns it on.
refuse_parallel_coverage <- function(argv) {
  for (flag in c("fork", "jobs", "merge")) {
    hit <- grep(paste0("^-", flag, "="), argv, value = TRUE)
    if (!length(hit)) {
      next
    }
    value <- sub("^-[a-z]+=", "", utils::tail(hit, 1L))
    if (!identical(suppressWarnings(as.numeric(value)), 0)) {
      zufuzz_abort(
        sprintf(
          paste0(
            "zufuzz: coverage_out cannot be written under -%s, where ",
            "libFuzzer runs the inputs in other processes; run the harness ",
            "over the final corpus with coverage_out instead"
          ),
          flag
        ),
        "zufuzz_bad_argument"
      )
    }
  }
  invisible(NULL)
}

# Where the companion writes the re-exec wrapper that libFuzzer runs as
# argv[0] for -fork, -jobs and -minimize_crash (design section 8:
# `.zufuzz/bin/<harness-sha1>.sh`). The SHA-1 is of the harness's path, since
# the wrapper's content is a function of the path alone: an edited harness
# keeps its wrapper. NA when R is not running a script, as under
# `Rscript -e`, where there is nothing to re-execute.
libfuzzer_wrapper_path <- function(harness, dir = file.path(".zufuzz", "bin")) {
  if (is.na(harness)) {
    return(NA_character_)
  }
  file.path(dir, paste0(bytes_digest(charToRaw(enc2utf8(harness))), ".sh"))
}

# -- the AFL worker ------------------------------------------------------

# `tools` exports SIGKILL, SIGTERM and friends, but not SIGABRT, so the number
# is written out. POSIX fixes it at 6 on every platform an AFL supervisor runs
# on, and it is the right signal for this:
#
#   SIGKILL  is what AFL itself sends a child that overran its timeout, so a
#            child that killed itself that way would be filed as a hang.
#   SIGUSR1  is what python-afl uses, but R installs a handler for it that
#            saves a workspace and quits -- a clean exit, which AFL would read
#            as "this input was fine".
#   SIGABRT  R installs no handler, and AFL counts any signal death as a
#            crash.
signal_abort <- 6L

# Under a supervisor the input arrives one of two ways: written to a fixed
# file whose path AFL substituted for `@@`, or on stdin. The file is
# preferred because AFL rewrites the same path each round, so reading it is
# cheaper and unambiguous.
#
# Both ways share one cap, and past it both refuse with the same class rather
# than one truncating and the other not (#80): a target handed the first 1e7
# bytes of a longer input would be tested on bytes AFL never sent. AFL++'s
# own default maximum is 1 MB, so the cap is reached only by a corpus file.
afl_input_cap <- 1e7

afl_read_input <- function(
  args = commandArgs(trailingOnly = TRUE),
  stdin = NULL,
  max_bytes = afl_input_cap
) {
  candidates <- args[!startsWith(args, "-")]
  candidates <- candidates[file.exists(candidates) & !dir.exists(candidates)]
  if (length(candidates)) {
    path <- candidates[[length(candidates)]]
    size <- file.info(path)$size
    if (isTRUE(size > max_bytes)) {
      afl_input_too_large(format(size, scientific = FALSE), max_bytes)
    }
    return(read_input(path))
  }
  if (is.null(stdin)) {
    stdin <- file("stdin", "rb")
    on.exit(close(stdin), add = TRUE)
  }
  bytes <- readBin(stdin, what = "raw", n = max_bytes + 1)
  if (length(bytes) > max_bytes) {
    afl_input_too_large(
      paste("more than", format(max_bytes, scientific = FALSE)),
      max_bytes
    )
  }
  bytes
}

afl_input_too_large <- function(size, max_bytes) {
  zufuzz_abort(
    sprintf(
      "zufuzz: the input (%s bytes) exceeds the cap of %s bytes; the target was not run",
      size,
      format(max_bytes, scientific = FALSE)
    ),
    "zufuzz_input_too_large"
  )
}

# The end of every forked child that did not crash. Not quit(): R's exit path
# deletes the session tempdir(), which the child shares with the fork server,
# and runs every exit finalizer, so the first child would break every input
# after it (#39). The child tells the fork server it finished, then dies of
# SIGKILL, which runs nothing; the server reports that to AFL as exit 0.
afl_child_exit <- function() {
  flush(stdout())
  flush(stderr())
  .Call(C_zufuzz_afl_child_done)
  tools::pskill(Sys.getpid(), tools::SIGKILL)
  # Not reached: a process cannot outlive SIGKILL sent to itself.
  invisible(NULL)
}

# Why the fork server returned in the parent, in words. Codes are
# ZF_FS_* in src/protocol_afl.c.
afl_forkserver_stopped <- function(res) {
  detail <- res[[2L]]
  msg <- switch(
    as.character(res[[1L]]),
    "3" = sprintf(
      "the AFL supervisor closed the control pipe %d of 4 bytes into a word; stopping",
      detail
    ),
    "4" = sprintf("fork() failed (errno %d); stopping", detail),
    "5" = sprintf(
      "could not write to the AFL status pipe (errno %d); stopping",
      detail
    ),
    "6" = sprintf("waitpid() failed (errno %d); stopping", detail),
    "7" = sprintf(
      "could not read the AFL control pipe (errno %d); stopping",
      detail
    ),
    "8" = sprintf(
      "could not create a pipe for the child (errno %d); stopping",
      detail
    ),
    NULL
  )
  if (!is.null(msg)) {
    message("==zufuzz== ", msg)
  }
  invisible(res[[1L]])
}

#' Run as an AFL worker
#'
#' Attaches to the supervisor's bitmap, then becomes a deferred fork server.
#' The parent never returns from the handshake: it *is* the fork server. Each
#' child comes back with one input to run, runs it, and quits -- so everything
#' after the `.Call()` below executes only in a child.
#'
#' @noRd
run_afl_worker <- function(
  test_one_input,
  before_each,
  rng_seed,
  gc_torture,
  artifact_dir
) {
  if (identical(instrumentation_report()$n_sites, 0L)) {
    # AFL decides a target is uninstrumented by looking at the bitmap after
    # its dry run, and aborts outright if it is still all zero -- so the
    # campaign never starts, and the failure surfaces as an unhelpful
    # "infrastructure" with afl-fuzz's own wording. Say it here, where the
    # cause is obvious.
    warning(
      "zufuzz: nothing is instrumented, so the coverage map will stay empty ",
      "and afl-fuzz will abort with \"no instrumentation detected\". ",
      "Call instrument_package() or instrument() before fuzz().",
      call. = FALSE
    )
  }
  attached <- afl_attach_map()
  # Every child ends through tools::pskill(). Loading the tools namespace
  # here, once, in the fork server, keeps each child from loading it again:
  # that load was half the cost of an execution.
  loadNamespace("tools")

  rng_state <- NULL
  if (!is.null(rng_seed)) {
    set.seed(rng_seed)
    rng_state <- get(".Random.seed", envir = globalenv())
  }

  repeat {
    server <- .Call(C_zufuzz_afl_forkserver)
    if (server[[1L]] != 1L) {
      # No supervisor was listening, or it went away. Returning lets R exit
      # through its own path rather than waiting to be killed.
      afl_forkserver_stopped(server)
      break
    }

    # Everything a child does after the fork is inside this handler: an
    # error that reached R's top level would leave through the exit path,
    # which deletes the fork server's tempdir() and runs exit finalizers
    # (#39, #152). A failing before_each() or sidecar is the harness's, not
    # the target's: the child says so and dies of SIGABRT with no artifact.
    tryCatch(
      afl_child_run(
        test_one_input,
        before_each = before_each,
        rng_state = rng_state,
        rng_seed = rng_seed,
        gc_torture = gc_torture,
        artifact_dir = artifact_dir
      ),
      error = function(e) {
        message(
          "==zufuzz== the harness failed outside the target: ",
          conditionMessage(e)
        )
        flush(stderr())
        tools::pskill(Sys.getpid(), signal_abort)
      }
    )

    # A child runs exactly one input. Not persistent mode: that would save a
    # fork per input but doubles the protocol state machine, and for an R
    # target the fork is not the expensive part. Stage 12 benchmarks decide.
    afl_child_exit()
  }

  invisible(attached)
}

# One forked child's input: read it, run the target, and on a finding write
# the artifact and die of SIGABRT, as the supervisor counts a crash.
afl_child_run <- function(
  test_one_input,
  before_each,
  rng_state,
  rng_seed,
  gc_torture,
  artifact_dir
) {
  bytes <- tryCatch(
    afl_read_input(),
    zufuzz_input_too_large = function(e) {
      message("==zufuzz== ", conditionMessage(e))
      NULL
    }
  )
  if (is.null(bytes)) {
    afl_child_exit()
  }
  outcome <- with_torture(
    gc_torture,
    invoke_target(test_one_input, bytes, before_each, rng_state)
  )

  if (identical(outcome$kind, "error")) {
    sidecar <- new_sidecar(
      bytes,
      kind = "crash",
      fingerprint = outcome$fingerprint,
      traceback = outcome$traceback,
      harness = harness_path(),
      rng_seed = rng_seed,
      engine = "afl"
    )
    written <- tryCatch(
      write_artifact(bytes, sidecar, artifact_dir),
      error = function(e) NA_character_
    )
    report_finding(outcome, written)
    flush(stderr())

    # The supervisor decides what a crash is by how the child died, so the
    # child has to actually die of a signal. Raised from R rather than from
    # compiled code: zufuzz.so is not allowed to abort, and does not need
    # to be.
    tools::pskill(Sys.getpid(), signal_abort)
  }
  invisible(NULL)
}

afl_attach_map <- function() {
  shm_id <- Sys.getenv("__AFL_SHM_ID", unset = "")
  if (!nzchar(shm_id)) {
    return(FALSE)
  }
  size <- afl_map_size()
  res <- .Call(C_zufuzz_afl_attach, shm_id, size)
  if (res[[1L]] != 1) {
    # Worth a word: the campaign will run, but with no feedback at all, and
    # silence here would look like a target with no branches.
    why <- switch(
      as.character(res[[1L]]),
      "-1" = sprintf(
        "AFL_MAP_SIZE asks for %s bytes but the segment holds %s; ",
        format(res[[2L]], scientific = FALSE),
        format(res[[3L]], scientific = FALSE)
      ),
      "-2" = sprintf(
        "the map size %s is not a usable power of two (at least 2); ",
        format(res[[2L]], scientific = FALSE)
      ),
      ""
    )
    message(
      "==zufuzz== could not attach to the AFL coverage map; ",
      why,
      "the campaign will run unguided"
    )
    return(FALSE)
  }
  counter_attach(
    "afl",
    .Call(C_zufuzz_afl_map_ptr),
    size = .Call(C_zufuzz_afl_map_size)
  )
  TRUE
}

# AFL's map size: AFL_MAP_SIZE when it is a number, else AFL's default of
# 65536, rounded down to a power of two because the edge wrap is a mask. The
# segment's real size is checked in C, which refuses a size larger than it
# (#48); rounding down only ever uses less of the segment.
afl_map_size <- function(value = Sys.getenv("AFL_MAP_SIZE", unset = "")) {
  size <- suppressWarnings(as.numeric(value))
  if (!isTRUE(is.finite(size)) || size < 1) {
    return(65536)
  }
  2^floor(log2(size))
}
