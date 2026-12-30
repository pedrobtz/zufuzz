# Running a harness in a child process, and deciding what happened.
#
# The classification rule is design section 12's, and it is the opposite of
# the obvious one: **the artifact directory is the evidence, and the exit code
# only corroborates.** Engines disagree about exit codes -- libFuzzer encodes
# the outcome, `afl-fuzz` exits 0 whether or not it found crashes, and
# run-once returns normally by design -- but every one of them writes an
# artifact when it finds something.

#' Run a fuzzing harness in a child process
#'
#' The way to start a campaign from a live session or from CI: the harness
#' runs in its own process, so a finding that kills that process is a result
#' rather than the end of yours.
#'
#' @param path Path to the harness script.
#' @param corpus Corpus directory, or `NULL`.
#' @param args Extra arguments passed through to the harness.
#' @param ... Engine flags, as named arguments. `timeout` is in seconds on
#'   every engine; under `"afl"` it becomes afl-fuzz's `-t` in milliseconds.
#'   Under `"none"` it is the per-input timeout, 25 seconds unless given
#'   (`Inf` for none): an input still running after it is stopped and
#'   becomes a `timeout-<sha1>` finding.
#' @param engine Which engine to run under. `"none"` runs each input of
#'   `corpus` and `args` once. `"afl"` starts an `afl-fuzz` campaign and needs
#'   AFL++ (see [engines()]). `"auto"` is `"none"` in this release: it never
#'   starts an `afl-fuzz` campaign on its own, so ask for `"afl"` by name.
#'   `"libfuzzer"` returns an `infrastructure` result in this release: to run
#'   under the zufuzz.libfuzzer companion, call `fuzz(engine = "libfuzzer")`
#'   in the harness and launch it with `engine = "none"`, which hands the
#'   process to the companion.
#' @details
#' **Hangs and deaths under `"none"`.**
#' Run-once writes the input it is about to run to `inflight-<pid>-<n>` in
#' the artifact directory and removes it when the input returns.
#' `fuzz_file()` watches that file. An input that runs past `timeout` is
#' stopped by killing the child, and becomes `timeout-<sha1>`. An input that
#' ends the R process (a segfault, a fatal sanitizer report, a C stack
#' overflow, `quit()`) becomes `crash-<sha1>`, described from one re-run of
#' it. Either artifact holds exactly the input's bytes, has a sidecar and is
#' reported among `findings`, and the rest of the inputs then run in a fresh
#' child. A timeout's fingerprint is the same for every timeout: nothing
#' says where it hung. Reaching `time_limit` is not a finding, and what was
#' in flight then is discarded.
#' @param time_limit Seconds before the campaign is stopped, or `Inf`.
#' @param runs Maximum inputs to try, or `Inf`. Under `"none"` the harness
#'   runs at most this many of its inputs; under `"afl"` it is `-E`.
#' @param artifact_dir Where findings are collected. A temporary directory by
#'   default, so a run cannot quietly litter the working directory.
#' @param env Named character vector of extra environment variables. To
#'   preload a sanitizer runtime, or the companion's
#'   `zufuzz.libfuzzer::preload_path()`, into the child (design section 10,
#'   Configuration B), give `LD_PRELOAD`; on macOS it is passed on as
#'   `DYLD_INSERT_LIBRARIES` too, which System Integrity Protection removes
#'   before R starts, so Linux is where it takes effect. When `env` asks for
#'   sanitizer options and preloads something, the warning about an
#'   unsanitized campaign is judged in a fresh R started with that
#'   environment, not in this one.
#' @param quiet Suppress the summary.
#' @return A `zufuzz_result`, a list with:
#'   * `engine`: the engine resolved from `engine`.
#'   * `stop_reason`: `"budget"`, `"finding"`, `"interrupted"` or
#'     `"infrastructure"`, read from the artifact directory first and the
#'     exit status second.
#'   * `findings`: one entry per new artifact, each a list of `artifact`
#'     (its path), `kind` (`"crash"`, `"timeout"` or `"oom"`), `fingerprint`
#'     (`NA` when it has none) and `sidecar` (the parsed JSON, or `NULL`).
#'   * `finding`: the first of `findings`, or `NULL`.
#'   * `elapsed`: seconds.
#'   * `status`: the child's exit status.
#'   * `timed_out`: whether `time_limit` stopped it.
#'   * `artifact_dir`: where the artifacts are.
#'   * `stdout`, `stderr`: the child's output.
#' @export
fuzz_file <- function(
  path,
  corpus = NULL,
  args = character(),
  ...,
  engine = c("auto", "none", "afl", "libfuzzer"),
  time_limit = Inf,
  runs = Inf,
  artifact_dir = NULL,
  env = character(),
  quiet = FALSE
) {
  engine <- match.arg(engine)
  if (!file.exists(path)) {
    stop("zufuzz: no such harness: ", path, call. = FALSE)
  }
  check_seconds(time_limit, "time_limit", allow_inf = TRUE)
  check_runs(runs)
  warn_if_unsanitized(env)

  resolved <- resolve_engine(engine)
  if (!identical(resolved, "none") && !engine_available(resolved)) {
    return(infrastructure_result(
      resolved,
      sprintf(
        "engine \"%s\" is not available; see engines() for what is installed",
        resolved
      )
    ))
  }
  if (identical(resolved, "afl")) {
    return(run_afl_campaign(
      harness = path,
      corpus = corpus,
      args = args,
      dots = list(...),
      time_limit = time_limit,
      runs = runs,
      artifact_dir = artifact_dir %||% tempfile("zufuzz-artifacts-"),
      env = env,
      quiet = quiet
    ))
  }
  if (!identical(resolved, "none")) {
    return(infrastructure_result(
      resolved,
      sprintf("engine \"%s\" is not implemented in this release", resolved)
    ))
  }

  # The per-input timeout (#205): seconds, as everywhere in zufuzz, and Inf
  # for none. It is the launcher's to enforce, so a harness that hands its
  # process to the companion is given only a timeout the caller gave.
  dots <- list(...)
  timeout <- run_once_timeout
  if ("timeout" %in% names(dots)) {
    timeout <- check_seconds(dots$timeout, "timeout", allow_inf = TRUE)
    if (!is.finite(timeout)) {
      dots$timeout <- NULL
    }
  }

  artifact_dir <- artifact_dir %||% tempfile("zufuzz-artifacts-")
  dir.create(artifact_dir, recursive = TRUE, showWarnings = FALSE)
  before <- artifact_snapshot(artifact_dir)

  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_ARTIFACT_DIR = artifact_dir,
    # R's own SIGSEGV/SIGILL/SIGBUS handlers turn a native crash into a tidy
    # message and a clean exit, which would hide exactly what a campaign is
    # looking for.
    R_NO_SEGV_HANDLER = "1"
  )
  for (nm in names(env)) {
    child_env[[nm]] <- env[[nm]]
  }
  child_env <- preload_for_child(child_env, env)

  # Run-once reads `-runs=N` the way libFuzzer does, so the budget means the
  # same thing under every engine (#81).
  budget_flag <- runs_argument(runs)
  argv <- c(
    "--vanilla",
    path,
    corpus,
    args,
    flag_arguments(dots),
    budget_flag
  )
  argv <- argv[!is.na(argv) & nzchar(argv)]

  started <- Sys.time()
  run <- run_once_supervised(
    argv,
    child_env,
    artifact_dir,
    time_limit = time_limit,
    timeout = timeout,
    harness = path
  )
  elapsed <- as.numeric(difftime(Sys.time(), started, units = "secs"))

  if (isTRUE(run$interrupted)) {
    return(new_result(
      engine = resolved,
      stop_reason = "interrupted",
      findings = list(),
      elapsed = elapsed,
      artifact_dir = artifact_dir,
      quiet = quiet
    ))
  }

  # An input that killed its child is described the way a native finding
  # is, from one re-run of it (design section 8), and as run-once's.
  describe_native_findings(
    run$died,
    artifact_dir,
    harness = path,
    env = env,
    engine = "none",
    child_env = child_env,
    timeout = if (is.finite(timeout)) timeout + 60 else 300
  )
  # A run-once harness writes a sidecar for every artifact it writes; an
  # artifact without one is libFuzzer's, from a process that died of a
  # native finding, under the companion's in-process engine.
  describe_native_findings(
    fresh_artifacts(artifact_dir, before),
    artifact_dir,
    harness = path,
    env = env,
    engine = "libfuzzer",
    child_env = child_env,
    log = run$stderr,
    status = run$status
  )
  findings <- collect_findings(artifact_dir, before)
  reason <- classify_run(run, findings)

  result <- new_result(
    engine = resolved,
    stop_reason = reason,
    findings = findings,
    elapsed = elapsed,
    artifact_dir = artifact_dir,
    status = run$status,
    stdout = run$stdout,
    stderr = run$stderr,
    timed_out = isTRUE(run$timeout),
    quiet = quiet
  )
  result
}

# -- run-once under a watchdog (#205, #208) ------------------------------------
#
# Run-once writes the input it is running to `inflight-<pid>-<n>` in its
# artifact directory and removes it when the input returns (R/fuzz.R). The
# launcher polls for that file. One that stays longer than `timeout` is a
# hang: the child is killed and the input becomes `timeout-<sha1>`. One
# left behind by a child that ended on its own is a death: the input
# becomes `crash-<sha1>`, described afterwards like any native finding.
# Either way the batch resumes in a fresh child after that input
# (ZUFUZZ_RESUME_AFTER), until a child ends with nothing in flight or the
# time limit is reached. A child killed for the time limit or by an
# interrupt is not a finding, and what it had in flight is discarded.
#
# Decided 2026-12-30 (#205): 25 seconds by default, the companion's
# `-timeout=25`, so a hang ends a run-once batch as it ends a campaign.
run_once_timeout <- 25

# How often the watchdog looks, in seconds. A timeout fires at most this
# late.
run_once_poll <- 0.05

run_once_supervised <- function(
  argv,
  child_env,
  artifact_dir,
  time_limit,
  timeout,
  harness
) {
  deadline <- if (is.finite(time_limit)) Sys.time() + time_limit
  out <- character(0)
  err <- character(0)
  died <- character(0)
  resume <- 0L
  status <- NA_integer_
  ran_out <- FALSE
  proc <- NULL
  # Whatever ends this function, no child outlives it.
  on.exit(
    if (!is.null(proc) && proc$is_alive()) proc$kill_tree(),
    add = TRUE
  )
  discard_in_flight <- function(pid) {
    unlink(list.files(
      artifact_dir,
      pattern = inflight_pattern(pid),
      full.names = TRUE
    ))
  }
  interrupted <- tryCatch(
    {
      repeat {
        # Always set, so a value in the caller's environment cannot make
        # the first child skip anything.
        env <- child_env
        env[["ZUFUZZ_RESUME_AFTER"]] <- as.character(resume)
        stdout_file <- tempfile("zufuzz-stdout-")
        stderr_file <- tempfile("zufuzz-stderr-")
        proc <- processx::process$new(
          rscript_path(),
          argv,
          env = env,
          stdout = stdout_file,
          stderr = stderr_file,
          # A target's own children die with it, even those in a process
          # group of their own, when the run ends, times out or is
          # interrupted (#73).
          cleanup_tree = TRUE
        )
        pid <- proc$get_pid()
        pattern <- inflight_pattern(pid)
        held <- character(0)
        held_since <- NULL
        hung <- FALSE
        while (proc$is_alive()) {
          proc$wait(run_once_poll * 1000)
          if (!proc$is_alive()) {
            break
          }
          now <- Sys.time()
          if (!is.null(deadline) && now >= deadline) {
            ran_out <- TRUE
            break
          }
          now_held <- list.files(artifact_dir, pattern = pattern)
          if (!identical(now_held, held)) {
            held <- now_held
            held_since <- now
          } else if (
            length(held) &&
              as.numeric(difftime(now, held_since, units = "secs")) > timeout
          ) {
            hung <- TRUE
            break
          }
        }
        if (proc$is_alive()) {
          proc$kill_tree()
        }
        proc$wait()
        status <- proc$get_exit_status()
        out <- c(out, read_text(stdout_file))
        err <- c(err, read_text(stderr_file))
        unlink(c(stdout_file, stderr_file))

        if (ran_out) {
          discard_in_flight(pid)
          break
        }
        left <- list.files(artifact_dir, pattern = pattern, full.names = TRUE)
        if (!length(left)) {
          break
        }
        # One input at a time is in flight; the last one is the one that
        # was running.
        positions <- as.integer(sub(pattern, "\\1", basename(left)))
        bytes <- read_input(left[[which.max(positions)]])
        unlink(left)
        if (hung) {
          sidecar <- new_sidecar(
            bytes,
            kind = "timeout",
            harness = harness,
            engine = "none",
            extra = list(timeout = timeout)
          )
          sidecar$fingerprint <- fingerprint_timeout()$digest
          write_artifact(bytes, sidecar, artifact_dir)
        } else {
          # Bytes only: describe_native_findings() writes the sidecar, from
          # one re-run of the input.
          name <- artifact_name(bytes, "crash")
          writeBin(bytes, file.path(artifact_dir, name))
          unlink(paste0(file.path(artifact_dir, name), ".json"))
          died <- c(died, name)
        }
        resume <- max(positions)
      }
      FALSE
    },
    # Ctrl-C in the caller must not leave an orphan, nor an error escaping
    # into the caller's session.
    interrupt = function(cnd) {
      if (!is.null(proc) && proc$is_alive()) {
        proc$kill_tree()
      }
      if (!is.null(proc)) {
        discard_in_flight(proc$get_pid())
      }
      TRUE
    }
  )
  list(
    interrupted = interrupted,
    status = status,
    stdout = paste(out, collapse = ""),
    stderr = paste(err, collapse = ""),
    timeout = ran_out,
    died = unique(died)
  )
}

read_text <- function(path) {
  if (!file.exists(path) || !file.info(path)$size) {
    return("")
  }
  rawToChar(readBin(path, "raw", file.info(path)$size))
}

# libFuzzer's spelling of a run budget, which run-once reads back with
# runs_flag(). Written without an exponent whatever `scipen` says.
runs_argument <- function(runs) {
  if (is.finite(runs)) {
    paste0("-runs=", format(runs, scientific = FALSE, big.mark = ""))
  }
}

# Named arguments become engine flags. Shared by every engine because the
# spelling is the engine's business, not the launcher's.
flag_arguments <- function(dots) {
  if (!length(dots)) {
    return(character(0))
  }
  nms <- names(dots)
  if (is.null(nms) || any(!nzchar(nms))) {
    stop(
      "zufuzz: engine flags must be named, e.g. max_len = 4096",
      call. = FALSE
    )
  }
  paste0(
    "-",
    nms,
    "=",
    vapply(nms, function(nm) flag_value(dots[[nm]], nm), "")
  )
}

# One flag value as an engine reads it. Both engines parse integers with
# strtol()-like functions that stop at the first non-digit, so a number is
# written without an exponent ("1e+05" reads as 1) and a logical as 1 or 0
# ("TRUE" reads as 0) (#157).
flag_value <- function(value, name) {
  ok <- is.atomic(value) && length(value) == 1L && !is.na(value)
  if (ok && is.numeric(value)) {
    ok <- is.finite(value) && value == round(value)
  }
  if (!ok || !(is.numeric(value) || is.logical(value) || is.character(value))) {
    zufuzz_abort(
      sprintf(
        "zufuzz: engine flag `%s` must be one string, whole number or TRUE/FALSE",
        name
      ),
      "zufuzz_bad_argument"
    )
  }
  if (is.logical(value)) {
    return(if (value) "1" else "0")
  }
  if (is.numeric(value)) {
    return(format(value, scientific = FALSE, trim = TRUE))
  }
  value
}

artifact_inventory <- function(dir) {
  list.files(dir, pattern = "^(crash|timeout|oom)-[0-9a-f]+$")
}

# Each artifact's and sidecar's modification time, by artifact name. Names
# are content-addressed, so a crash found again rewrites a file that was
# already there: a run's findings are the artifacts that are new *or*
# rewritten since the snapshot, never the new names alone (#154).
artifact_snapshot <- function(dir) {
  names <- artifact_inventory(dir)
  paths <- file.path(dir, names)
  stamp <- function(p) sprintf("%.6f", as.numeric(file.mtime(p)))
  stats::setNames(paste(stamp(paths), stamp(paste0(paths, ".json"))), names)
}

fresh_artifacts <- function(dir, before, also = character()) {
  now <- artifact_snapshot(dir)
  old <- before[names(now)]
  sort(union(names(now)[is.na(old) | old != now], intersect(also, names(now))))
}

collect_findings <- function(dir, before, also = character()) {
  lapply(fresh_artifacts(dir, before, also), function(name) {
    path <- file.path(dir, name)
    sidecar <- read_sidecar(path)
    list(
      artifact = path,
      kind = sub("-.*$", "", name),
      fingerprint = sidecar$fingerprint %||% NA_character_,
      sidecar = sidecar
    )
  })
}

# -- native findings: a sidecar from the log ----------------------------------
#
# A process that dies of a sanitizer report or a signal runs no R code
# afterwards, so it leaves an artifact and no sidecar, or under AFL++ the
# import's placeholder (design section 8). This gives each such crash its
# sidecar and its `.log`: the report, its fingerprint, the exit status and
# signal, and the sanitizer options and preload it ran under, which replay()
# gives back to the replay (design section 10).
#
# The log is the campaign's own where the campaign is the process that died
# and libFuzzer named the artifact in it (the in-process engine). Otherwise
# it is one re-run of the artifact under the campaign's environment: afl-fuzz
# keeps none of its target's output, and the symbolize=0 it requires leaves
# frames no fingerprint can use. Decided 2026-12-23 (Stage 10).

# The variables recorded with a native finding: the sanitizers' options and
# the preload. By name, never the environment at large (design section 8).
sanitizer_variables <- c(
  "ASAN_OPTIONS",
  "UBSAN_OPTIONS",
  "LSAN_OPTIONS",
  "MSAN_OPTIONS",
  "TSAN_OPTIONS",
  "LD_PRELOAD",
  "DYLD_INSERT_LIBRARIES"
)

options_in_effect <- function(env) {
  env <- env[names(env) %in% sanitizer_variables]
  as.list(env[nzchar(env)])
}

# A crash whose sidecar says nothing about what killed it: none at all, or the
# import's placeholder. A sidecar from the child of an R error always carries
# a fingerprint.
needs_description <- function(sidecar) {
  is.null(sidecar) ||
    (identical(sidecar$kind, "crash") &&
      is.null(sidecar$fingerprint) &&
      is.null(sidecar$sanitizer))
}

# The lines of `log` that end in libFuzzer's line naming `artifact`
# ("artifact_prefix='<dir>/'; Test unit written to <dir>/crash-<sha1>"),
# starting after the line before it that names another artifact: the report
# that preceded the artifact, and nothing a later input printed. libFuzzer
# names an artifact twice when the abort after a report reaches its own
# handler too; the first is the one the report precedes. NULL when the log
# never names it.
artifact_log <- function(log, artifact) {
  lines <- unlist(strsplit(paste(log, collapse = "\n"), "\n", fixed = TRUE))
  marker <- grepl("Test unit written to ", lines, fixed = TRUE)
  named <- marker & endsWith(trimws(lines), paste0("/", artifact))
  named <- named | (marker & endsWith(trimws(lines), paste0(" ", artifact)))
  at <- which(named)
  if (!length(at)) {
    return(NULL)
  }
  at <- at[[1L]]
  before <- which(marker & !named)
  before <- before[before < at]
  from <- if (length(before)) max(before) + 1L else 1L
  lines[seq.int(from, at)]
}

# The artifact run once more, the way the campaign ran its target: the same
# harness, the campaign's environment, R's signal handlers off, no
# supervisor. Its stderr is the log a native finding's sidecar is read from.
rerun_artifact <- function(harness, artifact, env, timeout = 300) {
  scratch <- tempfile("zufuzz-describe-")
  dir.create(scratch, recursive = TRUE, showWarnings = FALSE)
  on.exit(unlink(scratch, recursive = TRUE), add = TRUE)
  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_ARTIFACT_DIR = scratch,
    R_NO_SEGV_HANDLER = "1"
  )
  for (nm in names(env)) {
    child_env[[nm]] <- env[[nm]]
  }
  # afl-fuzz turns AFL_PRELOAD into LD_PRELOAD for its target; outside it,
  # that is done here.
  value <- function(name) {
    if (name %in% names(child_env)) child_env[[name]] else ""
  }
  if (!nzchar(value("LD_PRELOAD")) && nzchar(value("AFL_PRELOAD"))) {
    child_env[["LD_PRELOAD"]] <- value("AFL_PRELOAD")
  }
  child_env <- child_env[names(child_env) != "__AFL_SHM_ID"]
  child_env <- preload_for_child(child_env, env)
  run <- tryCatch(
    processx::run(
      rscript_path(),
      c("--vanilla", harness, artifact),
      env = child_env,
      error_on_status = FALSE,
      timeout = timeout,
      cleanup_tree = TRUE
    ),
    error = function(e) NULL
  )
  if (is.null(run)) {
    return(NULL)
  }
  run$options <- options_in_effect(child_env)
  run
}

# The fields of a native finding a sidecar keeps, with where its log came
# from and the options in effect.
sanitizer_record <- function(native, source, options) {
  fields <- c(
    "kind",
    "tool",
    "category",
    "summary",
    "location",
    "function_name",
    "message",
    "top_frames",
    "signal",
    "signal_name",
    "status",
    "misconfigured",
    "truncated"
  )
  out <- native[intersect(fields, names(native))]
  # Absent is null, never NA or an empty array (schema 2, #60).
  absent <- function(x) {
    if (!length(x) || (length(x) == 1L && is.na(x))) NULL else x
  }
  out <- lapply(out, absent)
  out$top_frames <- absent(as.character(native$top_frames))
  out$log <- source
  out$options <- if (length(options)) options
  out
}

# Gives every crash in `names` that needs one a sidecar and a `.log`, from
# `log` (the campaign's stderr, with `status`) when it names the artifact,
# else from a re-run. A crash that does not die again keeps what it had; a
# crash with no sidecar at all gets one, so every artifact has one.
describe_native_findings <- function(
  names,
  artifact_dir,
  harness,
  env,
  engine,
  child_env = env,
  log = NULL,
  status = NA_integer_,
  timeout = 300
) {
  for (name in names[startsWith(names, "crash-")]) {
    path <- file.path(artifact_dir, name)
    sidecar <- read_sidecar(path)
    if (!needs_description(sidecar)) {
      next
    }
    bytes <- read_input(path)
    segment <- if (!is.null(log)) artifact_log(log, name)
    native <- if (!is.null(segment)) native_finding(segment, status)
    source <- "campaign"
    options <- options_in_effect(child_env)
    if (is.null(native) || identical(native$kind, "signal")) {
      # No report in the campaign's log, or no log: one more run says what
      # the input does. It replaces what the campaign saw only when it says
      # more: a report where there was a bare signal, or anything where there
      # was nothing.
      again <- rerun_artifact(harness, path, env, timeout = timeout)
      found <- if (!is.null(again)) native_finding(again$stderr, again$status)
      if (
        !is.null(found) &&
          (is.null(native) || !identical(found$kind, "signal"))
      ) {
        segment <- strsplit(again$stderr, "\n", fixed = TRUE)[[1L]]
        native <- found
        source <- "re-run"
        options <- again$options
      }
    }
    # Every described death keeps its log, an empty one too: a re-run that
    # printed nothing (R's own handler is off) is the evidence for a bare
    # signal.
    if (!is.null(segment)) {
      writeLines(segment, paste0(path, ".log"))
    }
    if (is.null(native)) {
      if (is.null(sidecar)) {
        write_artifact(
          bytes,
          new_sidecar(
            bytes,
            kind = "crash",
            harness = harness,
            engine = engine
          ),
          artifact_dir
        )
      }
      next
    }
    write_artifact(
      bytes,
      new_sidecar(
        bytes,
        kind = "crash",
        fingerprint = fingerprint_sanitizer(native),
        traceback = native$top_frames,
        harness = harness,
        engine = engine,
        sanitizer = sanitizer_record(native, source, options)
      ),
      artifact_dir
    )
  }
  invisible(NULL)
}

# Artifacts first, exit status second. A harness that fails to load produces
# no artifact and a non-zero status; a campaign that exhausts its budget
# produces no artifact and a zero status; either can look like the other if
# you read only one of them.
classify_run <- function(run, findings) {
  if (length(findings)) {
    return("finding")
  }
  # `time_limit` is the caller's budget, not a per-input timeout. Reaching it
  # means the campaign ran out of wall clock with nothing found, which is
  # `budget`. A timeout *finding* is a `timeout-<sha1>` artifact written by
  # the engine because one input hung, and that is handled above.
  if (isTRUE(run$timeout)) {
    return("budget")
  }
  if (identical(run$status, 0L)) {
    return("budget")
  }
  "infrastructure"
}

infrastructure_result <- function(engine, message) {
  new_result(
    engine = engine,
    stop_reason = "infrastructure",
    findings = list(),
    elapsed = 0,
    artifact_dir = NA_character_,
    stderr = message,
    quiet = TRUE
  )
}

new_result <- function(
  engine,
  stop_reason,
  findings,
  elapsed,
  artifact_dir,
  status = NA_integer_,
  stdout = "",
  stderr = "",
  timed_out = FALSE,
  quiet = TRUE
) {
  result <- structure(
    list(
      engine = engine,
      stop_reason = stop_reason,
      findings = findings,
      finding = if (length(findings)) findings[[1L]] else NULL,
      elapsed = elapsed,
      status = status,
      timed_out = timed_out,
      artifact_dir = artifact_dir,
      stdout = stdout,
      stderr = stderr
    ),
    class = "zufuzz_result"
  )
  if (!quiet) {
    print(result)
  }
  result
}

#' @export
print.zufuzz_result <- function(x, ...) {
  cat(sprintf(
    "<zufuzz result> %s via %s, %.1fs\n",
    x$stop_reason,
    x$engine,
    x$elapsed
  ))
  if (length(x$findings)) {
    cat(sprintf("  %d finding(s):\n", length(x$findings)))
    for (f in x$findings) {
      cat(sprintf(
        "    %-8s %s %s\n",
        f$kind,
        if (is.na(f$fingerprint)) {
          "            "
        } else {
          substr(f$fingerprint, 1, 12)
        },
        basename(f$artifact)
      ))
    }
  }
  # Length-checked: `nzchar(character(0))` is logical(0), and `&&` on a
  # zero-length operand is an error in current R. A print method that can
  # throw is the worst place for this -- it fails while you are trying to
  # look at what went wrong.
  if (
    identical(x$stop_reason, "infrastructure") &&
      length(x$stderr) &&
      nzchar(x$stderr[[1L]])
  ) {
    cat(
      "  ",
      utils::tail(strsplit(x$stderr[[1L]], "\n")[[1L]], 3L),
      sep = "\n  "
    )
    cat("\n")
  }
  invisible(x)
}

# -- the AFL campaign ----------------------------------------------------

# AFL's options are `-x file` pairs, not libFuzzer's `-name=value`. Mapping
# them by hand rather than passing anything through means an unsupported flag
# is refused with the list of what works, instead of reaching afl-fuzz and
# failing there with its own vocabulary.
afl_flag_map <- c(
  dict = "-x",
  timeout = "-t",
  memory = "-m",
  seed = "-s",
  power = "-p"
)

afl_flag_arguments <- function(dots) {
  if (!length(dots)) {
    return(character(0))
  }
  nms <- names(dots)
  if (is.null(nms) || any(!nzchar(nms))) {
    stop("zufuzz: engine flags must be named", call. = FALSE)
  }
  unknown <- setdiff(nms, names(afl_flag_map))
  if (length(unknown)) {
    stop(
      "zufuzz: afl-fuzz has no option for ",
      paste(sQuote(unknown), collapse = ", "),
      "; supported: ",
      paste(names(afl_flag_map), collapse = ", "),
      call. = FALSE
    )
  }
  unlist(
    lapply(nms, function(nm) {
      value <- dots[[nm]]
      if (identical(nm, "timeout")) {
        # Seconds, as everywhere else in zufuzz; afl-fuzz's -t is in
        # milliseconds (#81).
        value <- format(
          round(check_seconds(value, "timeout") * 1000),
          scientific = FALSE
        )
      }
      c(afl_flag_map[[nm]], flag_value(value, nm))
    }),
    use.names = FALSE
  )
}

afl_command <- function(
  afl,
  corpus,
  out_dir,
  harness,
  args,
  dots,
  time_limit,
  runs
) {
  argv <- c("-i", corpus, "-o", out_dir)
  # -V is a wall-clock budget and -E an execution budget; both make afl-fuzz
  # exit by itself, which is what turns a campaign into something CI can run.
  if (is.finite(time_limit)) {
    argv <- c(argv, "-V", format(time_limit, scientific = FALSE))
  }
  if (is.finite(runs)) {
    argv <- c(argv, "-E", format(runs, scientific = FALSE))
  }
  argv <- c(argv, afl_flag_arguments(dots))
  c(argv, "--", rscript_path(), "--vanilla", harness, args)
}

run_afl_campaign <- function(
  harness,
  corpus,
  args,
  dots,
  time_limit,
  runs,
  artifact_dir,
  env,
  quiet
) {
  afl <- locate_engine("afl")$path
  if (is.na(afl)) {
    return(infrastructure_result(
      "afl",
      "afl-fuzz was not found; see engines()"
    ))
  }
  if (is.null(corpus) || !dir.exists(corpus)) {
    # afl-fuzz refuses to start without seeds, and its own message is about
    # directories rather than about what the caller forgot.
    return(infrastructure_result(
      "afl",
      "engine \"afl\" needs a corpus directory with at least one seed"
    ))
  }

  dir.create(artifact_dir, recursive = TRUE, showWarnings = FALSE)
  out_dir <- file.path(artifact_dir, "afl")
  dir.create(out_dir, recursive = TRUE, showWarnings = FALSE)
  before <- artifact_snapshot(artifact_dir)

  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_ARTIFACT_DIR = artifact_dir,
    R_NO_SEGV_HANDLER = "1",
    # The target is Rscript, not an afl-cc-instrumented binary; without this
    # afl-fuzz refuses to run it at all. This is what python-afl's launcher
    # does too.
    AFL_SKIP_BIN_CHECK = "1",
    # No terminal in CI, and the full-screen UI corrupts a captured log.
    AFL_NO_UI = "1",
    # A CI runner has no cpufreq governor to tune, and AFL otherwise refuses
    # to start rather than running slightly slower.
    AFL_SKIP_CPUFREQ = "1",
    # A campaign that finds something should keep going; the artifacts are
    # the result, not a reason to stop.
    AFL_IGNORE_PROBLEMS = "1"
  )
  for (nm in names(env)) {
    child_env[[nm]] <- env[[nm]]
  }
  child_env <- preload_for_child(child_env, env)
  child_env <- afl_sanitizer_options(child_env)

  started <- Sys.time()
  run <- tryCatch(
    processx::run(
      afl,
      afl_command(afl, corpus, out_dir, harness, args, dots, time_limit, runs),
      env = child_env,
      error_on_status = FALSE,
      timeout = if (is.finite(time_limit)) time_limit * 3 + 60 else Inf,
      # afl-fuzz, its forked targets and anything they started; a killed
      # afl-fuzz otherwise leaves its workers running (#73).
      cleanup_tree = TRUE
    ),
    interrupt = function(cnd) {
      structure(list(interrupted = TRUE), class = "zufuzz_interrupted")
    }
  )
  elapsed <- as.numeric(difftime(Sys.time(), started, units = "secs"))

  if (inherits(run, "zufuzz_interrupted")) {
    return(new_result(
      engine = "afl",
      stop_reason = "interrupted",
      findings = list(),
      elapsed = elapsed,
      artifact_dir = artifact_dir,
      quiet = quiet
    ))
  }

  # What AFL saved is this campaign's, even where the artifact was already
  # there from an earlier run and so was not rewritten.
  imported <- basename(import_afl_findings(out_dir, artifact_dir))
  # `env` as given, not as afl-fuzz needed it: the re-run is outside AFL,
  # and symbolized.
  describe_native_findings(
    fresh_artifacts(artifact_dir, before, imported),
    artifact_dir,
    harness = harness,
    env = env,
    engine = "afl"
  )
  findings <- collect_findings(artifact_dir, before, imported)

  new_result(
    engine = "afl",
    stop_reason = classify_run(run, findings),
    findings = findings,
    elapsed = elapsed,
    artifact_dir = artifact_dir,
    status = run$status,
    stdout = run$stdout,
    stderr = run$stderr,
    timed_out = isTRUE(run$timeout),
    quiet = quiet
  )
}

# afl-fuzz refuses to start when ASAN_OPTIONS lacks `abort_on_error=1` or
# `symbolize=0` (AFL++'s check_asan_opts(), #101), and UBSan's
# `halt_on_error=1` without `abort_on_error=1` exits with status 1, which
# AFL does not record as a crash. sanitizer_options() keeps neither change:
# replay() and a re-run outside AFL want symbolized frames. The options go
# last, where the sanitizers' parsers let a later value win. An option is
# already in effect only when its last setting is the one required: AFL++'s
# substring check passes `abort_on_error=1:abort_on_error=0`, and the
# sanitizer then runs with 0. The parsers split on colons, commas and white
# space (sanitizer_common's FlagParser).
afl_sanitizer_options <- function(env) {
  require_options <- function(value, options) {
    for (opt in options) {
      settings <- strsplit(value, "[[:space:],:]+")[[1L]]
      key <- paste0(sub("=.*$", "", opt), "=")
      same <- settings[startsWith(settings, key)]
      if (!length(same) || !identical(same[[length(same)]], opt)) {
        value <- paste0(sub(":$", "", value), ":", opt)
      }
    }
    value
  }
  given <- function(name) name %in% names(env) && nzchar(env[[name]])
  if (given("ASAN_OPTIONS")) {
    env[["ASAN_OPTIONS"]] <- require_options(
      env[["ASAN_OPTIONS"]],
      c("abort_on_error=1", "symbolize=0")
    )
  }
  if (given("UBSAN_OPTIONS")) {
    env[["UBSAN_OPTIONS"]] <- require_options(
      env[["UBSAN_OPTIONS"]],
      "abort_on_error=1"
    )
  }
  env
}

# AFL names its findings `id:000000,sig:06,...`; zufuzz names everything
# `crash-<sha1>` so that an artifact means the same thing whichever engine
# produced it. The import copies rather than moves, leaving AFL's directory
# untouched so afl-cmin, afl-tmin and afl-whatsup keep working on it.
import_afl_findings <- function(out_dir, artifact_dir) {
  imported <- character(0)
  for (kind in c("crashes", "hangs")) {
    # Single-instance runs land in <out>/default/; -M/-S runs in <out>/<name>/.
    dirs <- c(
      file.path(out_dir, kind),
      Sys.glob(file.path(out_dir, "*", kind))
    )
    for (dir in dirs[dir.exists(dirs)]) {
      for (src in list.files(dir, pattern = "^id:", full.names = TRUE)) {
        bytes <- read_input(src)
        prefix <- if (identical(kind, "crashes")) "crash" else "timeout"
        dest <- file.path(artifact_dir, artifact_name(bytes, prefix))
        if (!file.exists(dest)) {
          writeBin(bytes, dest)
        }
        if (!file.exists(paste0(dest, ".json"))) {
          # A finding the child could not describe -- a native crash, or a
          # hang -- still gets a sidecar, so every artifact has one and
          # downstream tooling need not special-case.
          jsonlite::write_json(
            new_sidecar(bytes, kind = prefix, engine = "afl"),
            paste0(dest, ".json"),
            auto_unbox = TRUE,
            null = "null",
            pretty = TRUE
          )
        }
        imported <- c(imported, dest)
      }
    }
  }
  invisible(imported)
}

#' Thin wrappers over AFL's corpus and test-case minimizers
#'
#' Used by [minimize()] as accelerators. They are AFL's tools, run as AFL
#' documents them; zufuzz only supplies the command line.
#'
#' @noRd
afl_tool <- function(tool, args, timeout = 300, env = character()) {
  path <- Sys.which(tool)
  if (!nzchar(path)) {
    return(NULL)
  }
  child_env <- c(
    Sys.getenv(),
    AFL_SKIP_BIN_CHECK = "1",
    AFL_NO_UI = "1",
    AFL_SKIP_CPUFREQ = "1",
    R_NO_SEGV_HANDLER = "1"
  )
  for (nm in names(env)) {
    child_env[[nm]] <- env[[nm]]
  }
  processx::run(
    unname(path),
    args,
    env = child_env,
    error_on_status = FALSE,
    timeout = timeout,
    cleanup_tree = TRUE
  )
}


# Asking for sanitizer options and not getting a sanitizer is the quiet
# failure design section 10 exists to prevent: the campaign runs, finds less,
# and exits zero, which is indistinguishable from a clean result. Saying so
# costs one warning and saves a false "we fuzzed it under ASan".
#
# A warning rather than an error, because the run is still worth having, and
# because detection is only possible where /proc/self/maps is -- everywhere
# else this stays silent rather than nagging about something it cannot check.
#
# A runtime preloaded through `env` reaches the child, not this R (design
# section 10, Configuration B), so then the child is what is asked: a fresh R
# with the same environment reads its own /proc/self/maps (#101).
warn_if_unsanitized <- function(env, status = NULL) {
  if (!length(env) || is.null(names(env))) {
    return(invisible(FALSE))
  }
  asked <- any(names(env) %in% c("ASAN_OPTIONS", "UBSAN_OPTIONS"))
  if (!asked) {
    return(invisible(FALSE))
  }
  if (is.null(status)) {
    status <- if (length(child_preload(env))) {
      child_sanitizer_status(env)
    } else {
      sanitizer_status()
    }
  }
  if (!status$detectable || status$sanitized) {
    return(invisible(FALSE))
  }
  warning(
    "zufuzz: sanitizer options were given, but no sanitizer runtime is ",
    if (length(child_preload(env))) {
      "loaded in the child, preload and all. "
    } else {
      "loaded in this R. "
    },
    "The campaign will run unsanitized: memory errors ",
    "that do not crash outright will go unnoticed. See ",
    "vignette(\"sanitizers\", package = \"zufuzz\").",
    call. = FALSE
  )
  invisible(TRUE)
}

# -- a preloaded runtime (design section 10, Configuration B) -----------------
#
# What `env` asks to preload into the child, by any of the names that do it:
# LD_PRELOAD (Linux), DYLD_INSERT_LIBRARIES (macOS) and AFL_PRELOAD, which
# afl-fuzz turns into either for its target. The first one given, or
# character(0).
preload_variables <- c("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "AFL_PRELOAD")

child_preload <- function(env) {
  if (!length(env) || is.null(names(env))) {
    return(character(0))
  }
  hit <- names(env) %in% preload_variables & nzchar(env)
  if (!any(hit)) {
    return(character(0))
  }
  unname(env[hit][[1L]])
}

# `fuzz_file(env = c(LD_PRELOAD = preload))` is the documented way to preload
# a runtime into the child; on macOS the dynamic linker reads
# DYLD_INSERT_LIBRARIES instead, so the one name works on both. macOS's System
# Integrity Protection removes the variable from any protected program on
# the way (Rscript starts R through /bin/sh), which is why Linux is the
# supported platform for Configuration B; the variable is set regardless, so
# the outcome is the platform's and not a silent choice made here.
preload_for_child <- function(
  child_env,
  env,
  sysname = Sys.info()[["sysname"]]
) {
  given <- if ("LD_PRELOAD" %in% names(env)) env[["LD_PRELOAD"]]
  if (
    identical(sysname, "Darwin") &&
      length(given) &&
      nzchar(given) &&
      !("DYLD_INSERT_LIBRARIES" %in% names(env))
  ) {
    child_env[["DYLD_INSERT_LIBRARIES"]] <- given
  }
  child_env
}

# sanitizer_status() of a fresh R started with `env`, the way fuzz_file()
# starts the child: the maps are read there and judged here, by the same
# rule. With no /proc, or a child that does not start, the answer is
# "cannot tell", which warns about nothing.
child_sanitizer_status <- function(env) {
  unknown <- list(detectable = FALSE, sanitized = FALSE)
  if (!file.exists("/proc/self/maps")) {
    return(unknown)
  }
  child_env <- c(Sys.getenv(), R_NO_SEGV_HANDLER = "1")
  for (nm in names(env)) {
    child_env[[nm]] <- env[[nm]]
  }
  # Whichever name `env` used, the probe is preloaded the way the target
  # will be (afl-fuzz turns AFL_PRELOAD into LD_PRELOAD for it).
  child_env[["LD_PRELOAD"]] <- child_preload(env)
  maps <- tempfile("zufuzz-child-maps-")
  exe <- tempfile("zufuzz-child-exe-")
  on.exit(unlink(c(maps, exe)), add = TRUE)
  probe <- tryCatch(
    processx::run(
      rscript_path(),
      c(
        "--vanilla",
        "-e",
        sprintf(
          paste0(
            "writeLines(readLines('/proc/self/maps'), %s); ",
            "writeLines(Sys.readlink('/proc/self/exe'), %s)"
          ),
          deparse(maps),
          deparse(exe)
        )
      ),
      env = child_env,
      error_on_status = FALSE,
      timeout = 60
    ),
    error = function(e) NULL
  )
  if (is.null(probe) || !identical(probe$status, 0L) || !file.exists(maps)) {
    return(unknown)
  }
  # The child's executable too: a runtime linked into it is in no library
  # the map names (#113).
  status <- read_sanitizer_status(
    maps = maps,
    exe = if (file.exists(exe)) readLines(exe, warn = FALSE)[1L] else ""
  )
  list(detectable = status$detectable, sanitized = status$sanitized)
}
