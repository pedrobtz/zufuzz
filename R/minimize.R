# Shrinking a finding without changing which finding it is.
#
# The property that makes this worth writing rather than delegating: neither
# libFuzzer's `-minimize_crash` nor `afl-tmin` knows what bug it is shrinking.
# Both treat *any* death as "still crashes", so both will happily walk from
# the bug you are minimizing into a different, smaller one and report success.
# Every candidate here is confirmed against the original fingerprint.
#
# That is also why the reducer is engine-neutral R rather than a wrapper: it
# has to work with no engine installed, and on Windows, where the accelerators
# do not exist at all.

#' Shrink a finding to a smaller input that fails the same way
#'
#' Each candidate is re-run through [replay()] in a fresh process and kept
#' only if it reproduces the *same* fingerprint. A candidate that fails
#' differently is rejected, however much smaller it is.
#'
#' @param harness Path to the harness that produced the finding.
#' @param finding Path to the artifact.
#' @param out Where to write the minimized artifact. Defaults to a file beside
#'   `finding` with a `.min` suffix.
#' @param runs Maximum number of runs, at least 3, or `Inf` for no limit.
#'   Each run is a fresh process, so this is the real cost control. One run
#'   confirms the finding and one is kept back to reconfirm the result, so a
#'   budget the reducer exhausts still ends with a confirmed answer.
#' @param accelerate Shrink with an engine's own minimizer first, then finish
#'   with the gated reducer: libFuzzer's `-minimize_crash` when the
#'   zufuzz.libfuzzer companion is installed and the harness runs under it,
#'   otherwise `afl-tmin` when AFL++ is available. Each runs under the
#'   fingerprint gate, and its answer is never trusted on its own.
#' @param timeout Seconds allowed for each run, as in [replay()].
#' @return A `zufuzz_minimize`. Its `stats` give the sizes before and after,
#'   the fingerprint kept, the runs used, and `accelerator`: `"libfuzzer"` or
#'   `"afl-tmin"` when that minimizer's candidate was kept, otherwise `NA`.
#' @export
minimize <- function(
  harness,
  finding,
  out = NULL,
  runs = 1000,
  accelerate = TRUE,
  timeout = 60
) {
  if (!file.exists(harness)) {
    stop("zufuzz: no such harness: ", harness, call. = FALSE)
  }
  if (!file.exists(finding)) {
    stop("zufuzz: no such artifact: ", finding, call. = FALSE)
  }
  if (
    !is.numeric(runs) ||
      length(runs) != 1L ||
      is.na(runs) ||
      runs < 3 ||
      (is.finite(runs) && runs != floor(runs))
  ) {
    # Fewer than three leaves no budget to confirm the original, try anything,
    # and reconfirm the result -- so the answer would be untrustworthy rather
    # than merely unminimized.
    zufuzz_abort(
      "zufuzz: `runs` must be a whole number of at least 3, or Inf",
      "zufuzz_bad_argument"
    )
  }
  check_seconds(timeout, "timeout")

  recorded <- read_sidecar(finding)
  refusal <- refuse_to_minimize(recorded)
  if (!is.null(refusal)) {
    return(new_minimize_result(finding, NA_character_, refusal, list()))
  }
  target_fp <- recorded$fingerprint

  # Kept in doubles, so `runs = Inf` is a budget rather than NA (#42). The
  # last run is held back for the reconfirmation: the reducer used to spend
  # it, and a candidate it had confirmed came back "did not reconfirm".
  budget <- new.env(parent = emptyenv())
  budget$limit <- as.double(runs)
  budget$used <- 0
  budget$reserve <- 1

  # Confirm before shrinking. Minimizing something that no longer reproduces
  # would produce a confident answer about nothing.
  if (!still_fails(harness, read_input(finding), target_fp, timeout, budget)) {
    return(new_minimize_result(
      finding,
      NA_character_,
      "the finding does not reproduce, so there is nothing to minimize",
      list()
    ))
  }

  original <- read_input(finding)
  bytes <- original
  accelerator <- NA_character_

  if (isTRUE(accelerate)) {
    accelerated <- accelerated_candidate(
      harness,
      finding,
      target_fp,
      timeout,
      budget,
      bytes
    )
    bytes <- accelerated$bytes
    accelerator <- accelerated$accelerator
  }

  bytes <- reduce_bytes(harness, bytes, target_fp, timeout, budget)

  # Reconfirm what is actually being handed back, not what the last accepted
  # candidate was believed to be.
  budget$reserve <- 0
  confirmed <- still_fails(harness, bytes, target_fp, timeout, budget)

  out <- out %||% paste0(finding, ".min")
  if (confirmed) {
    sidecar <- recorded
    sidecar$artifact <- basename(out)
    sidecar$sha1 <- bytes_digest(bytes)
    sidecar$length <- length(bytes)
    writeBin(bytes, out)
    jsonlite::write_json(
      sidecar,
      paste0(out, ".json"),
      auto_unbox = TRUE,
      null = "null",
      pretty = TRUE
    )
  }

  new_minimize_result(
    finding,
    if (confirmed) out else NA_character_,
    if (confirmed) {
      NA_character_
    } else {
      "the minimized candidate did not reconfirm"
    },
    list(
      original_bytes = length(original),
      minimized_bytes = length(bytes),
      fingerprint = target_fp,
      runs_used = as.integer(budget$used),
      accelerator = accelerator
    )
  )
}

# What cannot be minimized, and why. Each of these would otherwise produce a
# confident but meaningless answer.
refuse_to_minimize <- function(recorded) {
  if (is.null(recorded)) {
    return("no sidecar: nothing records what this finding was")
  }
  # A native finding's sidecar carries its report (schema 3), and the reason
  # it cannot be shrunk is the report's.
  native <- recorded$sanitizer
  if (!is.null(native)) {
    why <- refuse_native_minimize(native)
    if (!is.null(why)) {
      return(why)
    }
    # The reducer confirms a candidate by the fingerprint of an R error
    # (still_fails()), so a sanitizer report would never confirm, and the
    # answer would be "does not reproduce", which is false.
    return(paste(
      "this is a sanitizer finding, and the reducer confirms candidates by",
      "an R error's fingerprint; it is not minimized in this release"
    ))
  }
  if (is.null(recorded$fingerprint) || !nzchar(recorded$fingerprint)) {
    # Native crashes and timeouts have no R condition to fingerprint, so there
    # is no way to tell "the same bug" from "a different one".
    return("this finding has no fingerprint, so sameness cannot be checked")
  }
  if (identical(recorded$kind, "timeout")) {
    # Every timeout has the same fingerprint (#205), so it cannot tell one
    # hang from another while shrinking.
    return(paste(
      "a timeout's fingerprint says nothing about where it hung,",
      "so there is nothing to preserve while shrinking"
    ))
  }
  NULL
}

# Native findings reach the same gate by a different road, and deserve to be
# told why rather than handed the generic "no fingerprint" line. Both of these
# are recorded findings -- the artifact is real and worth keeping -- they just
# cannot be shrunk safely.
refuse_native_minimize <- function(native) {
  if (is.null(native)) {
    return(NULL)
  }
  if (identical(native$kind, "signal")) {
    return(paste(
      "this is a bare",
      native$signal_name %||% "signal",
      "with no sanitizer report: nothing describes the defect, so a smaller",
      "input that also dies cannot be shown to die of the same thing.",
      "Re-run under a sanitized build to get a report worth shrinking"
    ))
  }
  if (isTRUE(native$misconfigured)) {
    return(paste(
      "this is a LeakSanitizer report, which means detect_leaks=0 did not",
      "reach the process; fix the options rather than minimizing the leak"
    ))
  }
  NULL
}

# One candidate, one fresh process. The environment gate makes the child treat
# a *different* error as a normal run, so an accelerator that only knows
# "crashed or not" still cannot wander into another bug.
still_fails <- function(harness, bytes, target_fp, timeout, budget) {
  if (budget_left(budget) <= 0) {
    return(FALSE)
  }
  budget$used <- budget$used + 1

  path <- tempfile("zufuzz-candidate-")
  on.exit(unlink(path), add = TRUE)
  writeBin(bytes, path)

  result <- tryCatch(
    replay(harness, path, expect = target_fp, timeout = timeout),
    error = function(e) NULL
  )
  !is.null(result) &&
    identical(result$outcome, "error") &&
    identical(result$fingerprint, target_fp)
}

# Runs still available to spend, after the one held back for reconfirming.
budget_left <- function(budget) {
  budget$limit - budget$reserve - budget$used
}

# Delta debugging over the bytes: try removing ever-finer slices, keeping any
# removal that still fails the same way. Simple, engine-free, and it works on
# Windows -- which is the point of not delegating.
reduce_bytes <- function(harness, bytes, target_fp, timeout, budget) {
  n <- 2L
  while (length(bytes) >= 2L && budget_left(budget) > 0) {
    size <- max(1L, length(bytes) %/% n)
    starts <- seq(1L, length(bytes), by = size)
    removed_any <- FALSE

    for (start in starts) {
      if (budget_left(budget) <= 0) {
        break
      }
      end <- min(start + size - 1L, length(bytes))
      candidate <- bytes[-seq.int(start, end)]
      if (!length(candidate)) {
        next
      }
      if (still_fails(harness, candidate, target_fp, timeout, budget)) {
        bytes <- candidate
        removed_any <- TRUE
        n <- max(n - 1L, 2L)
        break
      }
    }

    if (!removed_any) {
      if (n >= length(bytes)) {
        break
      }
      n <- min(n * 2L, length(bytes))
    }
  }
  bytes
}

# The engines' minimizers do the same job far faster, and get "same bug"
# wrong. Each runs under the fingerprint gate so the child only dies on the
# right error, and whatever it produces is then checked and finished by the
# reducer above -- so a wrong answer costs time, never correctness. The
# companion's goes first: it works only for a harness that runs under it
# (engine = "libfuzzer"), and for any other leaves no smaller file, so
# afl-tmin still gets its turn. The bytes to go on with, and the name of the
# accelerator whose candidate they are, or NA.
accelerated_candidate <- function(
  harness,
  finding,
  target_fp,
  timeout,
  budget,
  fallback
) {
  accelerators <- list(
    libfuzzer = libfuzzer_minimize,
    `afl-tmin` = afl_minimize
  )
  for (name in names(accelerators)) {
    candidate <- accelerators[[name]](
      harness,
      finding,
      target_fp,
      budget$limit,
      timeout
    )
    if (
      !is.null(candidate) &&
        length(candidate) &&
        length(candidate) < length(fallback) &&
        still_fails(harness, candidate, target_fp, timeout, budget)
    ) {
      return(list(bytes = candidate, accelerator = name))
    }
    # Otherwise it shrank into something else, which is exactly what it
    # cannot be trusted not to do, or did not shrink at all.
  }
  list(bytes = fallback, accelerator = NA_character_)
}

# libFuzzer's -minimize_crash, through the companion (design section 9). The
# harness runs as libFuzzer's argv[0] would: the parent re-executes it once
# per step through the companion's wrapper, each child aborting only on the
# expected fingerprint. Run in a directory of its own, where the wrapper and
# the steps' artifacts go, so nothing lands in the caller's. The bytes it
# leaves at `-exact_artifact_path`, or NULL.
libfuzzer_minimize <- function(harness, finding, target_fp, runs, timeout) {
  if (!companion_installed()) {
    return(NULL)
  }
  wd <- tempfile("zufuzz-minimize-crash-")
  dir.create(file.path(wd, "artifacts"), recursive = TRUE)
  on.exit(unlink(wd, recursive = TRUE), add = TRUE)
  out <- file.path(wd, "minimized")

  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_EXPECT_FINGERPRINT = target_fp,
    ZUFUZZ_ARTIFACT_DIR = file.path(wd, "artifacts"),
    # The wrapper sets it for every re-executed step; the first process is
    # started here, and R reads it only at startup.
    R_NO_SEGV_HANDLER = "1"
  )
  run <- tryCatch(
    processx::run(
      rscript_path(),
      c(
        "--vanilla",
        normalizePath(harness, mustWork = TRUE),
        libfuzzer_minimize_flags(
          normalizePath(finding, mustWork = TRUE),
          out,
          runs,
          timeout
        )
      ),
      env = child_env,
      wd = wd,
      error_on_status = FALSE,
      timeout = timeout * 4,
      cleanup_tree = TRUE
    ),
    error = function(e) NULL
  )
  if (is.null(run) || !file.exists(out)) {
    return(NULL)
  }
  read_input(out)
}

# libFuzzer's arguments for one -minimize_crash run (design section 9):
# `-runs=<runs>` bounds the inputs each step tries in its one process.
# libFuzzer needs -runs or -max_total_time with -minimize_crash, and would
# otherwise give itself ten minutes, so `runs = Inf` bounds each step by
# minimize()'s per-run timeout instead. The finding comes last, as
# libFuzzer's one input file.
libfuzzer_minimize_flags <- function(finding, out, runs, timeout) {
  budget <- if (is.finite(runs)) {
    sprintf("-runs=%.0f", runs)
  } else {
    sprintf("-max_total_time=%.0f", max(1, ceiling(timeout)))
  }
  c(
    "-minimize_crash=1",
    budget,
    paste0("-exact_artifact_path=", out),
    finding
  )
}

# Whether the companion is installed. Its namespace is loaded only to ask;
# minimize() never calls into it, the harness's own process does.
companion_installed <- function(package = companion_package) {
  requireNamespace(package, quietly = TRUE)
}

# afl-tmin, with the same gate. The bytes it wrote, or NULL.
afl_minimize <- function(harness, finding, target_fp, runs, timeout) {
  if (!engine_available("afl")) {
    return(NULL)
  }
  out <- tempfile("zufuzz-tmin-")
  # Each step that still fails writes its artifact; without a directory of
  # its own that is .zufuzz/ in the caller's working directory (#66).
  artifacts <- tempfile("zufuzz-tmin-artifacts-")
  on.exit(unlink(c(out, artifacts), recursive = TRUE), add = TRUE)

  run <- afl_tool(
    "afl-tmin",
    c("-i", finding, "-o", out, "--", rscript_path(), "--vanilla", harness),
    timeout = timeout * 4,
    # The gate is what afl-tmin is missing. Under it the child treats any
    # *other* error as a normal run, so the tool's own "did it crash" test
    # cannot lead it into a different bug.
    env = c(
      ZUFUZZ_EXPECT_FINGERPRINT = target_fp,
      ZUFUZZ_ARTIFACT_DIR = artifacts
    )
  )
  if (is.null(run) || !file.exists(out)) {
    return(NULL)
  }
  read_input(out)
}

new_minimize_result <- function(original, minimized, refusal, stats) {
  structure(
    list(
      original = original,
      minimized = minimized,
      refused = refusal,
      stats = stats
    ),
    class = "zufuzz_minimize"
  )
}

#' @export
print.zufuzz_minimize <- function(x, ...) {
  if (!is.na(x$refused)) {
    cat("<zufuzz minimize> refused\n  ", x$refused, "\n", sep = "")
    return(invisible(x))
  }
  cat(sprintf(
    "<zufuzz minimize> %d -> %d bytes in %d run(s)\n",
    x$stats$original_bytes,
    x$stats$minimized_bytes,
    x$stats$runs_used
  ))
  cat(sprintf(
    "  fingerprint %s (unchanged)\n",
    substr(x$stats$fingerprint, 1, 12)
  ))
  cat(sprintf("  %s\n", x$minimized))
  invisible(x)
}
