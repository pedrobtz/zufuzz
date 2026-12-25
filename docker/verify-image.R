#!/usr/bin/env Rscript
#
# Roadmap Stage 10's evidence, in docker/Dockerfile's image: a heap overflow
# in a fixture built with -fsanitize=address, found and replayed under the
# worker path and under both companion configurations, the same input on
# stock R reported as unsanitized, a bare signal recorded without a
# fingerprint, and the use_sigaltstack=0 question (design section 10).
#
# docker/verify-image.sh runs it twice, because the parts need different Rs:
#
#   RDscript docker/verify-image.R --out=DIR status worker config-a sigaltstack
#   Rscript  docker/verify-image.R --out=DIR config-b stock
#
# Every check runs, failed or not, and the exit status is 1 if any failed.
# The campaigns' logs, artifacts and sidecars go to DIR.

args <- commandArgs(trailingOnly = TRUE)
out <- sub("^--out=", "", grep("^--out=", args, value = TRUE)[1L])
if (is.na(out)) {
  out <- tempfile("zufuzz-verify-")
}
parts <- args[!startsWith(args, "--")]
dir.create(out, recursive = TRUE, showWarnings = FALSE)

`%||%` <- function(x, y) if (is.null(x)) y else x

suppressPackageStartupMessages(library(zufuzz))
z <- asNamespace("zufuzz")
harness <- normalizePath("docker/harness.R", mustWork = TRUE)

failures <- character(0)
current <- ""
say <- function(...) cat(..., "\n", sep = "")
check <- function(ok, what) {
  ok <- isTRUE(ok)
  say(if (ok) "  ok    " else "  FAIL  ", what)
  if (!ok) {
    failures <<- c(failures, paste0(current, ": ", what))
  }
  invisible(ok)
}
same <- function(a, b) {
  !is.null(a) && !is.null(b) && length(a) == 1L && identical(a, b)
}

seeds <- function(...) {
  dir <- tempfile("zufuzz-seeds-")
  dir.create(dir)
  items <- list(...)
  for (i in seq_along(items)) {
    writeBin(charToRaw(items[[i]]), file.path(dir, sprintf("seed-%02d", i)))
  }
  dir
}

# The documented options (design section 10), and the same with one more.
options_plus <- function(extra = NULL) {
  opts <- z$sanitizer_options()
  if (length(extra)) {
    opts[["ASAN_OPTIONS"]] <- paste(
      c(opts[["ASAN_OPTIONS"]], extra),
      collapse = ":"
    )
  }
  opts
}

symbolizer <- Sys.which("llvm-symbolizer")
symbolizer_env <- if (nzchar(symbolizer)) {
  c(ASAN_SYMBOLIZER_PATH = unname(symbolizer))
}

# What every AFL++ campaign here adds: R under ASan takes a while to start,
# and a container's CPU list is not AFL++'s to bind to.
afl_env <- c(AFL_FORKSRV_INIT_TMOUT = "120000", AFL_NO_AFFINITY = "1")

# fuzz_file(), with its warnings kept and everything it wrote copied to
# `out` under `name`.
campaign <- function(name, ...) {
  warnings <- character(0)
  dir <- file.path(tempfile("zufuzz-image-"), "artifacts")
  result <- withCallingHandlers(
    fuzz_file(harness, ..., artifact_dir = dir, quiet = TRUE),
    warning = function(w) {
      warnings <<- c(warnings, conditionMessage(w))
      invokeRestart("muffleWarning")
    }
  )
  writeLines(result$stderr, file.path(out, paste0(name, ".log")))
  if (nzchar(paste(result$stdout, collapse = ""))) {
    writeLines(result$stdout, file.path(out, paste0(name, ".stdout")))
  }
  keep <- file.path(out, name)
  dir.create(keep, showWarnings = FALSE)
  # AFL++'s own tree names files with colons, which an upload refuses.
  files <- list.files(dir, full.names = TRUE)
  file.copy(files[!dir.exists(files)], keep)
  say(sprintf(
    "  %s: %s via %s, %d finding(s), status %s, %.0fs",
    name,
    result$stop_reason,
    result$engine,
    length(result$findings),
    format(result$status),
    result$elapsed
  ))
  for (w in warnings) {
    say("  warning: ", w)
  }
  list(result = result, warnings = warnings)
}

first_crash <- function(result) {
  crash <- Filter(function(f) identical(f$kind, "crash"), result$findings)
  if (length(crash)) crash[[1L]] else NULL
}

# The SUMMARY: line of a log file, the first sanitizer one.
summary_line <- function(path) {
  if (!file.exists(path)) {
    return(NULL)
  }
  hit <- grep(
    "^SUMMARY: [A-Za-z]+Sanitizer:",
    readLines(path, warn = FALSE),
    value = TRUE
  )
  if (length(hit)) trimws(hit[[1L]]) else NULL
}

# replay() with `env` set in this process for the child to inherit, and put
# back afterwards. replay() gives the child the options the sidecar recorded.
replay_with <- function(artifact, env) {
  old <- Sys.getenv(names(env), unset = NA)
  do.call(Sys.setenv, as.list(env))
  on.exit({
    for (nm in names(old)) {
      if (is.na(old[[nm]])) {
        Sys.unsetenv(nm)
      } else {
        do.call(Sys.setenv, as.list(old[nm]))
      }
    }
  })
  replay(harness, artifact, timeout = 300)
}

# The checks every sanitizer finding must pass: a crash- artifact whose
# sidecar carries the report, the same SUMMARY: line in its .log and in its
# replay, a confirmed fingerprint, and minimize()'s refusal.
check_finding <- function(run, replay_env, category = "heap-buffer-overflow") {
  crash <- first_crash(run$result)
  if (!check(!is.null(crash), "the campaign wrote a crash- artifact")) {
    return(invisible(NULL))
  }
  check(
    grepl("^crash-[0-9a-f]{40}$", basename(crash$artifact)),
    "named crash-<sha1>"
  )
  s <- crash$sidecar$sanitizer
  check(identical(crash$sidecar$schema, "4"), "its sidecar is schema 4")
  check(
    identical(s$kind, "asan"),
    sprintf("the sidecar records an ASan report (kind %s)", format(s$kind))
  )
  check(
    identical(s$category, category),
    sprintf("of category %s (%s)", category, format(s$category))
  )
  check(!is.null(crash$sidecar$fingerprint), "and a fingerprint")
  check(length(s$options$ASAN_OPTIONS) == 1L, "and the options in effect")
  logged <- summary_line(paste0(crash$artifact, ".log"))
  check(
    same(logged, s$summary),
    sprintf("the .log's SUMMARY: line is the sidecar's: %s", format(logged))
  )
  rp <- replay_with(crash$artifact, replay_env)
  writeLines(rp$stderr, paste0(crash$artifact, ".replay.log"))
  check(
    identical(rp$outcome, "sanitizer"),
    sprintf("replay dies of a sanitizer report (%s)", rp$outcome)
  )
  check(
    same(rp$native$summary, s$summary),
    sprintf(
      "replay's SUMMARY: line is the campaign's: %s",
      format(rp$native$summary)
    )
  )
  check(isTRUE(rp$confirmed), "replay confirms the recorded fingerprint")
  for (m in rp$environment_mismatches) {
    say("  replay environment: ", m)
  }
  refused <- minimize(harness, crash$artifact)$refused
  check(
    grepl("sanitizer finding", refused),
    "minimize() refuses it, saying why"
  )
  invisible(crash)
}

check_bare_signal <- function(crash, signal_name = "SIGSEGV") {
  if (!check(!is.null(crash), "the campaign wrote a crash- artifact")) {
    return(invisible(NULL))
  }
  s <- crash$sidecar$sanitizer
  check(
    identical(s$kind, "signal"),
    sprintf("the sidecar records a bare signal (kind %s)", format(s$kind))
  )
  check(
    identical(s$signal_name, signal_name),
    sprintf("%s (%s)", signal_name, format(s$signal_name))
  )
  check(is.null(crash$sidecar$fingerprint), "and no fingerprint")
  refused <- minimize(harness, crash$artifact)$refused
  check(
    grepl(paste("bare", signal_name), refused),
    "minimize() refuses it as a bare signal"
  )
}

# -- parts -------------------------------------------------------------------

parts_run <- list()

# #113: RD's runtime is inside bin/exec/R, where its map shows no library.
parts_run$status <- function() {
  st <- z$sanitizer_status()
  print(st)
  check(isTRUE(st$sanitized), "sanitizer_status() reads RD as sanitized")
  check("asan" %in% st$sanitizers, "with ASan")
  check(
    any(grepl("linked into the R executable", st$evidence, fixed = TRUE)),
    "from the runtime linked into the executable"
  )
  check(
    length(z$maps_evidence()) == 0L,
    "and the map alone names no runtime (so #113 was real)"
  )
  # The probe that judges a preloaded child: a preload that does not exist
  # starts the same RD, which must be judged by its executable too.
  child <- z$child_sanitizer_status(c(
    options_plus(),
    LD_PRELOAD = "/nonexistent/zufuzz-no-such-preload.so"
  ))
  check(isTRUE(child$sanitized), "a child RD is judged sanitized too")
}

# The worker path: afl-fuzz over RD, the recommended configuration.
parts_run$worker <- function() {
  env <- c(
    options_plus(),
    symbolizer_env,
    afl_env,
    ZUFUZZ_DOCKER_TARGET = "consume",
    AFL_BENCH_UNTIL_CRASH = "1",
    # AFL++ sees R's branches only, not the fixture's prefix check, so its
    # trimming would cut the prefix out of the seed.
    AFL_DISABLE_TRIM = "1"
  )
  # A near miss: eight bytes after the prefix fit; one more does not.
  run <- campaign(
    "worker",
    corpus = seeds("ZUFZ12345678"),
    engine = "afl",
    runs = 50000,
    time_limit = 900,
    seed = 1,
    memory = "none",
    timeout = 10,
    env = env
  )
  check(!any(grepl("unsanitized", run$warnings)), "no unsanitized warning")
  check(
    identical(run$result$stop_reason, "finding"),
    "the campaign found something"
  )
  check_finding(run, c(symbolizer_env, ZUFUZZ_DOCKER_TARGET = "consume"))
}

# Configuration A: the companion in RD. Detection only, because a target's
# sancov callbacks bind to the executable's runtime (design section 10,
# corrected 2026-12-10), and the startup check says so.
parts_run[["config-a"]] <- function() {
  env <- c(
    options_plus(),
    symbolizer_env,
    ZUFUZZ_DOCKER_ENGINE = "libfuzzer",
    ZUFUZZ_DOCKER_TARGET = "consume"
  )
  run <- campaign(
    "config-a",
    corpus = seeds("ZUFZ12345678"),
    engine = "none",
    runs = 500000,
    time_limit = 900,
    seed = 1,
    # libFuzzer sees R's branches only here, not the fixture's prefix check,
    # so a shorter input looks just as good and replaces the seed; the
    # reduction cut the prefix out of it in the 2026-12-23 run, as AFL++'s
    # trimming did on the worker path.
    reduce_inputs = 0,
    env = env
  )
  log <- run$result$stderr
  check(
    identical(run$result$stop_reason, "finding"),
    "the campaign found something"
  )
  check(
    grepl("INFO: Loaded 1 modules", log, fixed = TRUE),
    "libFuzzer loaded one module, R's"
  )
  check(
    grepl(
      "WARNING: zufuzz: no native counters appeared: R's executable",
      log,
      fixed = TRUE
    ),
    "the startup check says R's executable holds the callbacks"
  )
  crash <- check_finding(
    run,
    c(
      symbolizer_env,
      ZUFUZZ_DOCKER_ENGINE = "libfuzzer",
      ZUFUZZ_DOCKER_TARGET = "consume"
    )
  )
  if (!is.null(crash)) {
    check(
      identical(crash$sidecar$sanitizer$log, "campaign"),
      "the sidecar is read from the campaign's own log"
    )
  }
}

# use_sigaltstack=0 (Ruzzy's set) under R_NO_SEGV_HANDLER=1, which every
# zufuzz child runs with: a heap overflow and a stack overflow, run once and
# under the companion, with and without it.
parts_run$sigaltstack <- function() {
  input <- function(text) {
    path <- tempfile("zufuzz-input-")
    writeBin(charToRaw(text), path)
    path
  }
  once <- function(text, target, extra = NULL) {
    env <- c(options_plus(extra), symbolizer_env, ZUFUZZ_DOCKER_TARGET = target)
    rp <- replay_with(input(text), env)
    native <- rp$native
    say(sprintf(
      "  run once, %s, %s: %s %s",
      target,
      if (length(extra)) extra else "default",
      rp$outcome,
      format(native$summary %||% native$message %||% "")
    ))
    rp
  }
  heap_default <- once("ZUFZ123456789", "consume")
  heap_off <- once("ZUFZ123456789", "consume", "use_sigaltstack=0")
  stack_default <- once("ZUSO", "recurse")
  stack_off <- once("ZUSO", "recurse", "use_sigaltstack=0")
  check(
    identical(heap_default$native$category, "heap-buffer-overflow"),
    "heap overflow, default: reported"
  )
  check(
    identical(heap_off$native$category, "heap-buffer-overflow"),
    "heap overflow, use_sigaltstack=0: reported the same"
  )
  check(
    identical(stack_default$native$category, "stack-overflow"),
    "stack overflow, default: reported as stack-overflow"
  )
  check(
    identical(stack_off$outcome, "signal"),
    "stack overflow, use_sigaltstack=0: a bare signal, no report"
  )
  check(identical(stack_off$native$signal_name, "SIGSEGV"), "SIGSEGV")

  companion <- function(name, extra = NULL) {
    campaign(
      name,
      corpus = seeds("ZUSO"),
      engine = "none",
      runs = 10,
      env = c(
        options_plus(extra),
        symbolizer_env,
        ZUFUZZ_DOCKER_ENGINE = "libfuzzer",
        ZUFUZZ_DOCKER_TARGET = "recurse"
      )
    )
  }
  # Recorded, not asserted: what the companion makes of a stack overflow is
  # the companion's (pedrobtz/zufuzz.libfuzzer#35). The question here is
  # only whether use_sigaltstack=0 helps it.
  observe <- function(name, run) {
    crash <- first_crash(run$result)
    say(sprintf(
      "  %s: %s, %d artifact(s), status %s, report %s",
      name,
      run$result$stop_reason,
      length(run$result$findings),
      format(run$result$status),
      format(crash$sidecar$sanitizer$category %||% "none")
    ))
  }
  a_default <- companion("sigaltstack-companion-default")
  observe("companion, default", a_default)
  a_off <- companion("sigaltstack-companion-off", "use_sigaltstack=0")
  observe("companion, use_sigaltstack=0", a_off)
  check(
    is.null(first_crash(a_off$result)) ||
      !identical(
        first_crash(a_off$result)$sidecar$sanitizer$category,
        "stack-overflow"
      ),
    "companion, use_sigaltstack=0: the stack overflow is not reported"
  )

  # The worker path with use_sigaltstack=0: the bare signal a crash without
  # a report leaves, recorded and not fingerprinted. The crashing seed is
  # the finding (AFL_CRASHING_SEEDS_AS_NEW_CRASH).
  run <- campaign(
    "sigaltstack-worker-off",
    corpus = seeds("ZUSN", "ZUSO"),
    engine = "afl",
    runs = 200,
    time_limit = 600,
    seed = 1,
    memory = "none",
    timeout = 10,
    env = c(
      options_plus("use_sigaltstack=0"),
      symbolizer_env,
      afl_env,
      ZUFUZZ_DOCKER_TARGET = "recurse",
      AFL_SKIP_CRASHES = "1",
      AFL_CRASHING_SEEDS_AS_NEW_CRASH = "1"
    )
  )
  check_bare_signal(first_crash(run$result))
}

# Configuration B: the companion in stock R, its preload ahead of clang's
# ASan runtime, over the fixture built with -fsanitize=address,fuzzer-no-link.
parts_run[["config-b"]] <- function() {
  runtime <- system2(
    "clang",
    "-print-file-name=libclang_rt.asan-x86_64.so",
    stdout = TRUE
  )
  preload <- zufuzz.libfuzzer::preload_path()
  libs <- paste(
    Sys.getenv("ZUFUZZ_LIB_TARGET"),
    Sys.getenv("ZUFUZZ_LIB_STOCK"),
    sep = ":"
  )
  say("  preload: ", preload, ":", runtime)
  env <- c(
    options_plus("verify_asan_link_order=0"),
    symbolizer_env,
    LD_PRELOAD = paste(preload, runtime, sep = ":"),
    R_LIBS = libs,
    ZUFUZZ_DOCKER_ENGINE = "libfuzzer",
    ZUFUZZ_DOCKER_TARGET = "consume"
  )
  run <- campaign(
    "config-b",
    corpus = seeds("ZUFZ12345678"),
    engine = "none",
    runs = 500000,
    time_limit = 900,
    seed = 1,
    env = env
  )
  log <- run$result$stderr
  check(
    !any(grepl("unsanitized", run$warnings)),
    "no unsanitized warning: the preloaded child is judged"
  )
  check(
    identical(run$result$stop_reason, "finding"),
    "the campaign found something"
  )
  check(
    grepl("INFO: Loaded 2 modules", log, fixed = TRUE),
    "libFuzzer loaded two modules, R's and the target's"
  )
  counters <- regmatches(
    log,
    regexec("INFO: zufuzz: native counters: ([0-9]+) in 1 modules", log)
  )[[1L]]
  check(
    length(counters) == 2L && as.integer(counters[[2L]]) > 0L,
    "the startup check counts native counters"
  )
  check(
    !grepl("no native counters appeared", log, fixed = TRUE),
    "and gives no warning"
  )
  check_finding(
    run,
    c(
      symbolizer_env,
      R_LIBS = libs,
      ZUFUZZ_DOCKER_ENGINE = "libfuzzer",
      ZUFUZZ_DOCKER_TARGET = "consume"
    )
  )
}

# Stock R, no runtime: the input that is a heap overflow under RD runs to
# the end, and zufuzz says the campaign was unsanitized rather than letting
# a clean run pass for a sanitized one.
parts_run$stock <- function() {
  st <- z$sanitizer_status()
  check(
    isTRUE(st$detectable) && !isTRUE(st$sanitized),
    "sanitizer_status() reads stock R as unsanitized"
  )
  # The worker path over the same fixture, built as Debian builds packages:
  # _FORTIFY_SOURCE turns the overflow into glibc's abort, a bare SIGABRT.
  run <- campaign(
    "stock-worker",
    corpus = seeds("ZUFZ12345678"),
    engine = "afl",
    runs = 50000,
    time_limit = 900,
    seed = 1,
    timeout = 10,
    env = c(
      options_plus(),
      afl_env,
      ZUFUZZ_DOCKER_TARGET = "consume",
      AFL_BENCH_UNTIL_CRASH = "1",
      AFL_DISABLE_TRIM = "1"
    )
  )
  check(
    any(grepl("will run unsanitized", run$warnings, fixed = TRUE)),
    "fuzz_file() warns that the campaign runs unsanitized"
  )
  check_bare_signal(first_crash(run$result), "SIGABRT")

  # The input that is a heap-buffer-overflow report under RD, run once here.
  path <- tempfile("zufuzz-input-")
  writeBin(charToRaw("ZUFZ123456789"), path)
  rp <- replay_with(path, c(options_plus(), ZUFUZZ_DOCKER_TARGET = "consume"))
  say(sprintf(
    "  run once: %s, %s",
    rp$outcome,
    format(rp$native$message %||% "")
  ))
  check(
    identical(rp$outcome, "signal") && is.null(rp$fingerprint),
    "run once, the same input is a bare signal with no report"
  )
}

unknown <- setdiff(parts, names(parts_run))
if (length(unknown)) {
  stop("unknown part(s): ", paste(unknown, collapse = ", "))
}
say("R: ", R.version.string, " at ", R.home())
for (part in parts) {
  current <- part
  say("\n== ", part)
  tryCatch(
    parts_run[[part]](),
    error = function(e) check(FALSE, paste("error:", conditionMessage(e)))
  )
}

say("")
if (length(failures)) {
  say(length(failures), " check(s) failed:")
  for (f in failures) {
    say("  ", f)
  }
  quit(status = 1L)
}
say("all checks passed: ", paste(parts, collapse = ", "))
