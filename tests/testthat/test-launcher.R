# Stage 5: running a harness in a child, and deciding what happened.
#
# Every stop_reason is produced by a real fixture rather than a mock. The
# roadmap called for a fake supervisor; it turned out not to be needed,
# because run-once is itself a real engine the launcher can drive, and real
# harnesses produce every outcome.

test_that("a clean run over a corpus is budget", {
  skip_without_install()
  result <- fuzz_file(
    harness("harness-ok.R"),
    corpus = corpus_with(as.raw(1:4), as.raw(5:8)),
    quiet = TRUE
  )
  expect_s3_class(result, "zufuzz_result")
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
  expect_null(result$finding)
})

test_that("an escaped error is a finding, with its artifact and fingerprint", {
  skip_without_install()
  result <- fuzz_file(
    harness("harness-error.R"),
    corpus = corpus_with(charToRaw("zfMAGIC"), charToRaw("harmless")),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "finding")
  expect_length(result$findings, 1L)

  finding <- result$finding
  expect_identical(finding$kind, "crash")
  expect_true(file.exists(finding$artifact))
  expect_true(nzchar(finding$fingerprint))
  # The artifact holds the bytes that caused it, and the sidecar's digest is
  # of those same bytes -- input reproduction, the first of design section 9's
  # three claims.
  bytes <- readBin(finding$artifact, "raw", 16L)
  expect_identical(bytes, charToRaw("zfMAGIC"))
  expect_identical(finding$sidecar$sha1, bytes_digest(bytes))
  expect_identical(basename(finding$artifact), finding$sidecar$artifact)
})

test_that("a harness that cannot load is infrastructure, not a finding", {
  skip_without_install()
  result <- fuzz_file(
    harness("harness-missing-package.R"),
    corpus = corpus_with(as.raw(1)),
    quiet = TRUE
  )
  # Reporting this as a finding would send someone hunting a defect in a
  # package that never loaded.
  expect_identical(result$stop_reason, "infrastructure")
  expect_length(result$findings, 0L)
  expect_match(result$stderr, "definitelyNotARealPackage")
})

test_that("reaching the wall-clock budget is budget, not a finding", {
  skip_without_install()
  started <- Sys.time()
  result <- fuzz_file(
    harness("harness-slow.R"),
    corpus = corpus_with(as.raw(1)),
    time_limit = 3,
    quiet = TRUE
  )
  elapsed <- as.numeric(difftime(Sys.time(), started, units = "secs"))

  # time_limit is the caller's budget. A timeout *finding* is a timeout-<sha1>
  # artifact written because one input hung, which is a different thing.
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
  # And the child is actually dead, not orphaned: the run returned promptly.
  expect_lt(elapsed, 60)
})

test_that("classification reads artifacts first and the exit code second", {
  # A run that produced a finding is a finding even with a zero exit status,
  # which is what afl-fuzz gives; and a zero status with no artifact is a
  # budget, which is what run-once gives.
  finding <- list(list(artifact = "x", kind = "crash", fingerprint = "abc"))
  expect_identical(classify_run(list(status = 0L), finding), "finding")
  expect_identical(classify_run(list(status = 0L), list()), "budget")
  expect_identical(classify_run(list(status = 1L), list()), "infrastructure")
  expect_identical(classify_run(list(status = 1L), finding), "finding")
  expect_identical(
    classify_run(list(status = NA_integer_, timeout = TRUE), list()),
    "budget"
  )
})

test_that("only artifacts created by this run are reported", {
  skip_without_install()
  artifacts <- tempfile("zufuzz-shared-")
  dir.create(artifacts, recursive = TRUE)
  # A stale artifact from an earlier campaign must not be re-reported.
  writeBin(as.raw(0), file.path(artifacts, paste0("crash-", strrep("a", 40))))

  result <- fuzz_file(
    harness("harness-ok.R"),
    corpus = corpus_with(as.raw(1)),
    artifact_dir = artifacts,
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
})

test_that("quiet and verbose runs produce identical results", {
  skip_without_install()
  corpus <- corpus_with(charToRaw("zfMAGIC"))
  quiet <- fuzz_file(harness("harness-error.R"), corpus = corpus, quiet = TRUE)
  loud <- capture.output(
    verbose <- fuzz_file(
      harness("harness-error.R"),
      corpus = corpus,
      quiet = FALSE
    )
  )
  expect_identical(quiet$stop_reason, verbose$stop_reason)
  expect_identical(
    vapply(quiet$findings, function(f) f$fingerprint, character(1)),
    vapply(verbose$findings, function(f) f$fingerprint, character(1))
  )
  expect_true(any(grepl("zufuzz result", loud)))
})

test_that("an unavailable engine is infrastructure with an actionable message", {
  result <- fuzz_file(
    harness("harness-ok.R"),
    engine = "libfuzzer",
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "infrastructure")
  expect_match(result$stderr, "engines\\(\\)|not implemented")
})

test_that("the launcher refuses a harness that is not there", {
  expect_error(fuzz_file("no-such-harness.R"), "no such harness")
})

test_that("engine flags must be named", {
  expect_error(flag_arguments(list(4096)), "must be named")
  expect_identical(flag_arguments(list(max_len = 4096)), "-max_len=4096")
  expect_identical(flag_arguments(list()), character(0))
})

test_that("issue #157: flag values are written in the engines' number syntax", {
  withr::local_options(scipen = 0)
  # libFuzzer's flag parser stops at the first non-digit, so "1e+05" reads
  # as 1 and "TRUE" as 0; afl-fuzz's strtoul() reads -s 1e+05 as 1.
  expect_identical(
    flag_arguments(list(
      max_len = 100000,
      max_total_time = 3e5,
      use_value_profile = TRUE,
      only_ascii = FALSE,
      runs = 7L,
      dict = "d.txt"
    )),
    c(
      "-max_len=100000",
      "-max_total_time=300000",
      "-use_value_profile=1",
      "-only_ascii=0",
      "-runs=7",
      "-dict=d.txt"
    )
  )
  expect_identical(
    afl_flag_arguments(list(seed = 100000, memory = 2e5)),
    c("-s", "100000", "-m", "200000")
  )
  for (bad in list(c(1, 2), NA, 1.5, NULL, list(1))) {
    expect_error(
      flag_arguments(list(max_len = bad)),
      class = "zufuzz_bad_argument"
    )
    expect_error(
      afl_flag_arguments(list(seed = bad)),
      class = "zufuzz_bad_argument"
    )
  }
})

test_that("extra environment variables reach the child", {
  skip_without_install()
  # env passthrough is how a sanitized configuration gets its ASAN_OPTIONS.
  result <- fuzz_file(
    harness("harness-ok.R"),
    corpus = corpus_with(as.raw(1)),
    env = c(ZUFUZZ_TEST_MARKER = "present"),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
})

test_that("a result prints even when there is no stderr to show", {
  # nzchar(character(0)) is logical(0), and `&&` on a zero-length operand is
  # an error in current R. A print method that throws fails exactly when you
  # are trying to see what went wrong.
  empty <- new_result(
    "none",
    "infrastructure",
    list(),
    0,
    NA_character_,
    stderr = character(0)
  )
  expect_output(print(empty), "infrastructure")
  expect_silent(capture.output(print(empty)))
})

test_that("an installed zufuzz older than the code under test is not used", {
  lib <- withr::local_tempdir()
  dir.create(file.path(lib, "zufuzz", "R"), recursive = TRUE)
  index <- file.path(lib, "zufuzz", "R", "zufuzz.rdx")
  saveRDS(list(variables = list(fuzz = 1L)), index)
  # Missing every other object: a stale build, so subprocess tests skip.
  expect_false(installed_is_current(lib))
  expect_identical(installed_zufuzz_lib(lib), NA_character_)

  everything <- ls(asNamespace("zufuzz"), all.names = TRUE)
  variables <- as.list(everything)
  names(variables) <- everything
  saveRDS(list(variables = variables), index)
  expect_true(installed_is_current(lib))
  expect_identical(installed_zufuzz_lib(lib), lib)
})

# -- budgets and units (#81) -----------------------------------------------

test_that("issue #81: runs = n under engine none runs at most n inputs", {
  skip_without_install()
  corpus <- corpus_with(charToRaw("zf1"), charToRaw("zf2"), charToRaw("zf3"))
  for (n in c(1, 2, 3, Inf)) {
    result <- fuzz_file(
      harness("harness-error.R"),
      corpus = corpus,
      engine = "none",
      runs = n,
      quiet = TRUE
    )
    expect_length(result$findings, min(n, 3))
  }
})

test_that("issue #81: runs and time_limit are refused unless they are budgets", {
  h <- harness("harness-ok.R")
  for (bad in list(NA, -1, 0, "10", c(1, 2), 2.5)) {
    expect_error(fuzz_file(h, runs = bad), class = "zufuzz_bad_argument")
  }
  for (bad in list(NA, -1, 0, "10", c(1, 2))) {
    expect_error(fuzz_file(h, time_limit = bad), class = "zufuzz_bad_argument")
  }
})

test_that("issue #81: time_limit straddles a target's running time", {
  skip_without_install()
  withr::local_envvar(ZUFUZZ_TEST_SLEEP = "2")
  corpus <- corpus_with(charToRaw("ok"))

  # Two seconds of target inside a fifteen-second budget: the run ends by
  # itself.
  under <- fuzz_file(
    harness("harness-sleep.R"),
    corpus = corpus,
    time_limit = 15,
    quiet = TRUE
  )
  expect_identical(under$stop_reason, "budget")
  expect_false(under$timed_out)
  expect_identical(under$status, 0L)

  # The same target past a one-second budget is stopped.
  over <- fuzz_file(
    harness("harness-sleep.R"),
    corpus = corpus,
    time_limit = 1,
    quiet = TRUE
  )
  expect_identical(over$stop_reason, "budget")
  expect_true(over$timed_out)
  expect_lt(over$elapsed, 15)
})

test_that("issue #81: replay's timeout is in seconds", {
  skip_without_install()
  withr::local_envvar(ZUFUZZ_TEST_SLEEP = "2")
  input <- write_input(charToRaw("zf"), tempfile("zufuzz-in-"))

  under <- replay(harness("harness-sleep.R"), input, timeout = 15)
  expect_identical(under$outcome, "error")
  over <- replay(harness("harness-sleep.R"), input, timeout = 1)
  expect_identical(over$outcome, "timeout")
})

test_that("issue #81: minimize's timeout is in seconds, per candidate", {
  skip_without_install()
  withr::local_envvar(ZUFUZZ_TEST_SLEEP = "0")
  artifact <- make_finding("harness-sleep.R", charToRaw("zf"))
  expect_false(is.na(artifact))

  withr::local_envvar(ZUFUZZ_TEST_SLEEP = "2")
  under <- minimize(
    harness("harness-sleep.R"),
    artifact,
    runs = 3,
    timeout = 15
  )
  expect_true(is.na(under$refused))
  over <- minimize(harness("harness-sleep.R"), artifact, runs = 3, timeout = 1)
  expect_match(over$refused, "does not reproduce")
})

test_that("issue #81: an AFL timeout is given in seconds and passed in milliseconds", {
  expect_identical(afl_flag_arguments(list(timeout = 2)), c("-t", "2000"))
  expect_identical(afl_flag_arguments(list(timeout = 0.25)), c("-t", "250"))
  for (bad in list(NA, -1, 0, "fast", c(1, 2))) {
    expect_error(
      afl_flag_arguments(list(timeout = bad)),
      class = "zufuzz_bad_argument"
    )
  }
})

# -- children (#73) ------------------------------------------------------

test_that("pid_alive() sees a running process, and not a reaped or zombie one", {
  skip_without_ps()
  skip_on_os("windows")
  running <- processx::process$new("sleep", "30")
  withr::defer(running$kill())
  expect_true(pid_alive(running$get_pid()))
  running$kill()
  running$wait(5000)
  expect_false(pid_alive(running$get_pid()))
  # `sleep 0` exits as a child of the `sleep 5` its shell becomes, which
  # never waits for it: a zombie that ps(1) still lists.
  parent <- processx::process$new(
    "sh",
    c("-c", "sleep 0 & echo $!; exec sleep 5"),
    stdout = "|"
  )
  withr::defer(parent$kill())
  parent$poll_io(5000)
  zombie <- as.integer(parent$read_output_lines())
  expect_length(zombie, 1L)
  Sys.sleep(0.5)
  listed <- system2("ps", c("-p", zombie, "-o", "stat="), stdout = TRUE)
  expect_match(trimws(listed), "^Z")
  expect_false(pid_alive(zombie))
})

test_that("issue #73: a stopped run leaves no grandchild behind", {
  skip_without_ps()
  skip_without_install()
  skip_on_os("windows")
  pidfile <- withr::local_tempfile()
  result <- fuzz_file(
    harness("harness-grandchild.R"),
    corpus = corpus_with(charToRaw("x")),
    time_limit = 3,
    env = c(ZUFUZZ_TEST_PIDFILE = pidfile),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_true(file.exists(pidfile))
  pid <- as.integer(readLines(pidfile))
  withr::defer(tools::pskill(pid, tools::SIGKILL))
  deadline <- Sys.time() + 5
  while (pid_alive(pid) && Sys.time() < deadline) {
    Sys.sleep(0.1)
  }
  expect_false(pid_alive(pid))
})

test_that("issue #73: an interrupted run leaves no child or grandchild", {
  skip_without_ps()
  skip_without_install()
  skip_on_os("windows")
  dir <- withr::local_tempdir()
  pidfile <- file.path(dir, "grandchild.pid")
  out <- file.path(dir, "result.txt")
  code <- sprintf(
    paste(
      "lib <- Sys.getenv('ZUFUZZ_TEST_LIB')",
      "if (nzchar(lib)) .libPaths(c(lib, .libPaths()))",
      "res <- zufuzz::fuzz_file(%s, corpus = %s,",
      "  env = c(ZUFUZZ_TEST_PIDFILE = %s), quiet = TRUE)",
      "writeLines(res$stop_reason, %s)",
      sep = "\n"
    ),
    deparse(normalizePath(harness("harness-grandchild.R"))),
    deparse(corpus_with(charToRaw("x"))),
    deparse(pidfile),
    deparse(out)
  )
  launcher <- processx::process$new(
    rscript_bin(),
    c("--vanilla", "-e", code),
    env = child_env()
  )
  withr::defer(launcher$kill())
  deadline <- Sys.time() + 60
  while (!file.exists(pidfile) && Sys.time() < deadline) {
    Sys.sleep(0.1)
  }
  expect_true(file.exists(pidfile))
  Sys.sleep(0.5)
  pid <- as.integer(readLines(pidfile))
  harness_pid <- as.integer(readLines(paste0(pidfile, ".harness")))
  withr::defer(tools::pskill(c(pid, harness_pid), tools::SIGKILL))

  # Ctrl-C, as a user at the terminal would send it to the launcher.
  launcher$signal(tools::SIGINT)
  launcher$wait(30000)
  expect_false(launcher$is_alive())
  expect_identical(readLines(out), "interrupted")
  deadline <- Sys.time() + 5
  while ((pid_alive(pid) || pid_alive(harness_pid)) && Sys.time() < deadline) {
    Sys.sleep(0.1)
  }
  expect_false(pid_alive(harness_pid))
  expect_false(pid_alive(pid))
})

test_that("issue #81: a run budget survives the trip through the command line", {
  withr::local_options(scipen = -5, OutDec = ",")
  for (n in c(1, 7, 12345678, 1e9)) {
    flag <- runs_argument(n)
    expect_identical(flag, paste0("-runs=", sprintf("%.0f", n)))
    expect_identical(runs_flag(c("corpus", flag)), n)
  }
  expect_null(runs_argument(Inf))
  expect_identical(runs_flag(c("corpus", "-timeout=3")), Inf)
  # The last one given wins, as on libFuzzer's command line.
  expect_identical(runs_flag(c("-runs=5", "-runs=2")), 2)
  expect_identical(runs_flag("-runs=0"), 0)
  for (bad in c("-runs=", "-runs=abc", "-runs=-1", "-runs=2.5", "-runs=NA")) {
    expect_error(runs_flag(bad), class = "zufuzz_bad_argument")
  }
  expect_identical(
    afl_flag_arguments(list(timeout = 12345)),
    c("-t", "12345000")
  )
})

test_that("issue #154: a crash found again into the same artifact_dir is a finding", {
  skip_without_install()
  art <- tempfile("zufuzz-art-")
  corpus <- corpus_with(charToRaw("zfMAGIC"))
  first <- fuzz_file(
    harness("harness-error.R"),
    corpus = corpus,
    artifact_dir = art,
    quiet = TRUE
  )
  second <- fuzz_file(
    harness("harness-error.R"),
    corpus = corpus,
    artifact_dir = art,
    quiet = TRUE
  )
  expect_identical(first$stop_reason, "finding")
  # The same bytes give the same content-addressed name; the second run
  # found it all the same.
  expect_identical(second$stop_reason, "finding")
  expect_length(second$findings, 1L)
  expect_identical(second$finding$artifact, first$finding$artifact)

  # An artifact the run did not write is still not this run's.
  third <- fuzz_file(
    harness("harness-ok.R"),
    corpus = corpus,
    artifact_dir = art,
    quiet = TRUE
  )
  expect_identical(third$stop_reason, "budget")
  expect_length(third$findings, 0L)
})

test_that("issue #155: ZUFUZZ_ARTIFACT_DIR outranks a harness's artifact_dir", {
  skip_without_install()
  own <- tempfile("zufuzz-own-")
  # Inherited by every child below: fuzz_file()'s, replay()'s and
  # minimize()'s.
  withr::local_envvar(ZUFUZZ_FIXTURE_OWN_DIR = own)
  result <- fuzz_file(
    harness("harness-artifact-dir.R"),
    corpus = corpus_with(charToRaw("zfMAGIC")),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "finding")
  expect_length(result$findings, 1L)
  expect_false(dir.exists(own))

  replayed <- replay(harness("harness-artifact-dir.R"), result$finding$artifact)
  expect_true(replayed$confirmed)
  reduced <- minimize(
    harness("harness-artifact-dir.R"),
    result$finding$artifact
  )
  expect_true(is.na(reduced$refused))
  expect_false(dir.exists(own))
})
