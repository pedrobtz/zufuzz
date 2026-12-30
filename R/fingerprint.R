# What makes two findings the same finding.
#
# A fingerprint has one job: decide whether the thing that just failed is the
# thing we were already looking at. It gates minimization (never shrink one
# bug into another), it is how replay() says "confirmed", and it is how two
# processes agree they found the same defect.
#
# It must therefore depend on the *defect* and not on the input. The obvious
# mistake is to include the originating call verbatim: a call usually carries
# the offending value, so every input would produce a new fingerprint and
# nothing would ever match anything. The message is the same mistake (#50): it
# often quotes the input ("invalid value 'xyz'"), and R translates it, so one
# defect became a new finding per input and per locale. The message is kept
# for the reader and left out of the digest; what tells two stop() calls in
# one function apart is the signalling call itself, which is code.

fingerprint_version <- "2"

# `parse(text = x)` becomes "parse/1", `stop(msg)` becomes "stop/1". The
# function and its arity survive; the arguments -- which is where the fuzzed
# bytes live -- do not.
normalize_call <- function(cl) {
  if (is.null(cl)) {
    return("")
  }
  if (!is.call(cl)) {
    return(paste(utils::head(deparse(cl), 1L), collapse = ""))
  }
  head <- cl[[1L]]
  name <- if (is.name(head)) {
    as.character(head)
  } else if (is.call(head)) {
    # `pkg::fn(x)` and the like: keep the whole accessor, drop its arguments.
    paste(utils::head(deparse(head), 1L), collapse = "")
  } else {
    "<anonymous>"
  }
  paste0(name, "/", length(cl) - 1L)
}

# zufuzz's own frames, and R's condition machinery, say nothing about the
# target's defect. Their depth also changes with the execution model, so a
# traceback that kept them would differ between run-once and a campaign for
# reasons that have nothing to do with the bug.
zufuzz_frame_pattern <- paste0(
  "^(run_once|run_one_input|fuzz|invoke_target|with_torture|",
  "withCallingHandlers|tryCatch|tryCatchList|tryCatchOne|doTryCatch|",
  "\\.handleSimpleError|h\\(simpleError)\\b"
)

strip_zufuzz_frames <- function(calls) {
  if (!length(calls)) {
    return(character(0))
  }
  txt <- vapply(
    calls,
    function(x) paste(utils::head(deparse(x), 1L), collapse = ""),
    character(1)
  )
  txt[!grepl(zufuzz_frame_pattern, txt)]
}

#' Fingerprint an escaped R error
#'
#' @param site The signalling call, from `signal_site()`: the code that raised
#'   the condition, as written.
#' @return A list with the parts and their digest. The parts are kept so a
#'   sidecar can show *why* two findings differ, not just that they do. The
#'   message is among the parts, for display, but not in the digest.
#' @noRd
fingerprint_condition <- function(cnd, kind = "r_error", site = "") {
  classes <- class(cnd)
  message <- conditionMessage(cnd)
  # unrewrite(): an error raised by `if`, `while` or `switch` itself carries
  # the instrumented code as its call (R/compare.R).
  call_txt <- normalize_call(unrewrite(conditionCall(cnd)))

  parts <- list(
    version = fingerprint_version,
    kind = kind,
    classes = classes,
    message = message,
    call = call_txt,
    site = site
  )
  parts$digest <- digest::digest(
    paste(
      c(
        fingerprint_version,
        kind,
        paste(classes, collapse = ","),
        call_txt,
        site
      ),
      collapse = "\n"
    ),
    algo = "sha1",
    serialize = FALSE
  )
  parts
}

# A run-once input that outlived fuzz_file()'s per-input timeout (#205). The
# launcher kills the child without asking it where it was, so nothing about
# the hang is known but that it happened: the fingerprint is the kind alone,
# and every timeout is the same finding. It keeps timeouts apart from every
# R error and native report, and lets replay() confirm one. minimize()
# refuses timeouts whatever their fingerprint.
fingerprint_timeout <- function() {
  parts <- list(version = fingerprint_version, kind = "timeout")
  parts$digest <- digest::digest(
    paste(c(fingerprint_version, "timeout"), collapse = "\n"),
    algo = "sha1",
    serialize = FALSE
  )
  parts
}

# Where a condition was raised, as code. The stack captured while the error
# is being signalled holds, innermost last: the code under test, then the
# library frames that raise (stop(), rlang::abort(), a base closure that
# failed), then the handlers. The site is the call the innermost frame of the
# code under test made into that library code -- `stop("bad value: ", x)` as
# written, never the message it built. An error from a builtin has no frame
# of its own, and is sited at the condition's call, which is that builtin
# call as written.
#
# `skip` holds the handler functions, which are on the stack but are not part
# of the defect.
signal_site <- function(
  calls,
  fns,
  base_depth = 0L,
  skip = list(),
  cnd = NULL
) {
  n <- length(calls)
  if (!n || length(fns) != n) {
    return(site_text(if (is.null(cnd)) NULL else unrewrite(conditionCall(cnd))))
  }
  handler <- vapply(
    fns,
    function(f) any(vapply(skip, identical, logical(1), f)),
    logical(1)
  )
  idx <- which(seq_len(n) > base_depth & !handler)
  library <- vapply(fns[idx], is_library_function, logical(1))
  users <- idx[!library]
  call <- NULL
  if (length(users)) {
    after <- idx[idx > max(users)]
    if (length(after)) {
      call <- calls[[after[[1L]]]]
    }
  }
  if (is.null(call) && !is.null(cnd)) {
    call <- conditionCall(cnd)
  }
  site_text(unrewrite(call))
}

# Code that raises on someone else's behalf: base R, and the condition
# packages a target raises through. Everything else is the code under test.
site_library_namespaces <- c("base", "methods", "rlang", "cli")

is_library_function <- function(fn) {
  if (!is.function(fn)) {
    return(TRUE)
  }
  env <- environment(fn)
  if (is.null(env)) {
    return(TRUE)
  }
  top <- topenv(env)
  if (identical(top, baseenv()) || identical(top, .BaseNamespaceEnv)) {
    return(TRUE)
  }
  isNamespace(top) && getNamespaceName(top) %in% site_library_namespaces
}

# A call as text, with any constant that cannot have been written in source
# replaced by its shape: a vector of several values, a long string or an
# object spliced into the call by do.call() or bquote() is data, and data
# would make the site depend on the input again.
site_text <- function(call) {
  if (is.null(call)) {
    return("")
  }
  txt <- deparse(site_shape(call), width.cutoff = 500L)
  utils::head(paste(trimws(txt), collapse = " "), 1L)
}

site_shape <- function(x) {
  # A function literal keeps its shape: its formals are a pairlist, and
  # assigning a NULL one below would drop it and leave a call deparse()
  # cannot read ("badly formed function expression").
  if (is.call(x) && identical(x[[1L]], as.name("function"))) {
    return(x)
  }
  if (is.call(x)) {
    for (i in seq_along(x)) {
      el <- x[[i]]
      if (!missing(el)) {
        shaped <- site_shape(el)
        x[[i]] <- shaped
      }
    }
    return(x)
  }
  if (is.symbol(x)) {
    return(x)
  }
  if (
    is.atomic(x) &&
      length(x) == 1L &&
      is.null(attributes(x)) &&
      !is.raw(x) &&
      (!is.character(x) || isTRUE(nchar(x, type = "bytes") <= 80L))
  ) {
    return(if (is.character(x)) ascii_string(x) else x)
  }
  as.name(paste0("<", class(x)[[1L]], ">"))
}

# deparse() writes a non-ASCII string by the session's locale -- an e-acute
# as itself under UTF-8, as "\303\251" or "<U+00E9>" under C -- so a site holding
# one hashed differently by locale and a finding did not replay across them
# (#158). Such a string is written from its bytes, which no locale changes:
# each non-ASCII character as \uXXXX, or each byte as \xHH where the bytes
# are not UTF-8.
ascii_string <- function(x) {
  if (is.na(x)) {
    return(x)
  }
  bytes <- charToRaw(x)
  if (all(bytes < as.raw(0x80))) {
    return(x)
  }
  text <- rawToChar(bytes)
  if (validUTF8(text)) {
    cp <- utf8ToInt(text)
    out <- ifelse(
      cp < 128L,
      vapply(cp, intToUtf8, ""),
      ifelse(cp > 0xFFFF, sprintf("\\U%08x", cp), sprintf("\\u%04x", cp))
    )
  } else {
    out <- ifelse(
      bytes < as.raw(0x80),
      vapply(as.integer(bytes), intToUtf8, ""),
      sprintf("\\x%02x", as.integer(bytes))
    )
  }
  paste(out, collapse = "")
}

# A bounded traceback: enough to locate the defect, capped so a deep recursion
# cannot write a megabyte of sidecar. Truncation is marked rather than silent.
#
# `base_depth` is how deep the stack already was when zufuzz called the
# target. Everything above it belongs to whatever invoked zufuzz -- a harness,
# testthat, an IDE -- and putting twenty frames of that in a sidecar buries
# the one frame anybody wants to see.
bounded_traceback <- function(calls, limit = 20L, base_depth = 0L) {
  if (base_depth > 0L && length(calls) > base_depth) {
    calls <- calls[-seq_len(base_depth)]
  }
  txt <- strip_zufuzz_frames(calls)
  if (length(txt) <= limit) {
    return(txt)
  }
  c(
    utils::head(txt, limit),
    sprintf("... %d more frame(s) not recorded", length(txt) - limit)
  )
}

# Set by minimize() (Stage 7) and by any caller that wants an error to count
# only if it is *the* error. A mismatch is reported as a normal outcome, which
# is what keeps a minimizer from silently switching bugs.
expected_fingerprint <- function() {
  value <- Sys.getenv("ZUFUZZ_EXPECT_FINGERPRINT", unset = "")
  if (!nzchar(value)) NULL else value
}
