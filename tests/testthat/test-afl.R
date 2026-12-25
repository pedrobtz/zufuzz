# Stage 6: the AFL worker protocol.
#
# Split deliberately in two. The parts that need no supervisor -- command-line
# construction, flag mapping, artifact import, engine resolution -- are tested
# everywhere. The protocol itself needs something that speaks it, so those
# tests run only where afl-fuzz is installed, which is the one CI job that
# installs it. A protocol cannot be verified against a mock of itself.

# -- no supervisor needed ------------------------------------------------

test_that("AFL flags map to afl-fuzz options, and unknown ones are refused", {
  expect_identical(afl_flag_arguments(list(dict = "d.txt")), c("-x", "d.txt"))
  expect_identical(afl_flag_arguments(list(timeout = 2)), c("-t", "2000"))
  expect_identical(
    afl_flag_arguments(list(dict = "d.txt", memory = "none")),
    c("-x", "d.txt", "-m", "none")
  )
  expect_identical(afl_flag_arguments(list()), character(0))

  # libFuzzer's spelling must not silently reach afl-fuzz, which has no such
  # option and would fail with its own vocabulary.
  expect_error(afl_flag_arguments(list(max_len = 4096)), "no option for")
  expect_error(afl_flag_arguments(list("x")), "must be named")
})

test_that("the command line puts budgets before the target", {
  argv <- afl_command(
    "afl-fuzz",
    "corpus",
    "out",
    "h.R",
    character(),
    list(),
    time_limit = 30,
    runs = Inf
  )
  expect_identical(argv[1:4], c("-i", "corpus", "-o", "out"))
  expect_true("-V" %in% argv)
  expect_identical(argv[[which(argv == "-V") + 1L]], "30")
  # Everything after `--` is the target, and it has to come last.
  sep <- which(argv == "--")
  expect_length(sep, 1L)
  expect_true(all(which(argv %in% c("-i", "-o", "-V", "-E")) < sep))
  expect_identical(utils::tail(argv, 1L), "h.R")

  # -E is an execution budget; both budgets make afl-fuzz exit by itself,
  # which is what lets CI run a campaign at all.
  runs_argv <- afl_command(
    "afl-fuzz",
    "corpus",
    "out",
    "h.R",
    character(),
    list(),
    time_limit = Inf,
    runs = 500
  )
  expect_true("-E" %in% runs_argv)
  expect_false("-V" %in% runs_argv)
})

test_that("a campaign without a corpus is infrastructure, not a crash", {
  result <- run_afl_campaign(
    harness = "h.R",
    corpus = NULL,
    args = character(),
    dots = list(),
    time_limit = 5,
    runs = Inf,
    artifact_dir = tempfile(),
    env = character(),
    quiet = TRUE
  )
  # afl-fuzz refuses to start without seeds, and its own message is about
  # directories rather than about what the caller forgot.
  expect_identical(result$stop_reason, "infrastructure")
  expect_match(result$stderr, "corpus|not found")
})

test_that("AFL findings are imported under zufuzz names, leaving AFL's alone", {
  # AFL names its findings with colons (`id:000000,sig:06`), which Windows
  # forbids in a filename, so the fixture cannot even be created there. AFL
  # does not run on Windows either, so this path is unreachable rather than
  # untested.
  skip_on_os("windows")

  out_dir <- tempfile("afl-out-")
  artifacts <- tempfile("zufuzz-art-")
  dir.create(file.path(out_dir, "default", "crashes"), recursive = TRUE)
  dir.create(file.path(out_dir, "default", "hangs"), recursive = TRUE)
  dir.create(artifacts, recursive = TRUE)

  crash_bytes <- charToRaw("zf-crash")
  hang_bytes <- charToRaw("zf-hang")
  writeBin(
    crash_bytes,
    file.path(out_dir, "default", "crashes", "id:000000,sig:06")
  )
  writeBin(
    hang_bytes,
    file.path(out_dir, "default", "hangs", "id:000000,src:000001")
  )
  # AFL writes a README into crashes/; it is not a finding.
  writeLines(
    "not an input",
    file.path(out_dir, "default", "crashes", "README.txt")
  )

  import_afl_findings(out_dir, artifacts)

  expect_true(file.exists(file.path(
    artifacts,
    artifact_name(crash_bytes, "crash")
  )))
  expect_true(file.exists(file.path(
    artifacts,
    artifact_name(hang_bytes, "timeout")
  )))
  expect_length(list.files(artifacts, pattern = "^crash-[0-9a-f]+$"), 1L)
  expect_length(list.files(artifacts, pattern = "^timeout-[0-9a-f]+$"), 1L)

  # Every artifact has a sidecar, even one the child could not describe, so
  # downstream tooling never has to special-case.
  sidecar <- read_sidecar(file.path(
    artifacts,
    artifact_name(hang_bytes, "timeout")
  ))
  expect_identical(sidecar$kind, "timeout")
  expect_identical(sidecar$engine, "afl")

  # AFL's own directory is untouched, so afl-cmin, afl-tmin and afl-whatsup
  # keep working on it.
  expect_true(file.exists(file.path(
    out_dir,
    "default",
    "crashes",
    "id:000000,sig:06"
  )))

  # Importing twice must not duplicate.
  import_afl_findings(out_dir, artifacts)
  expect_length(list.files(artifacts, pattern = "^crash-[0-9a-f]+$"), 1L)
})

test_that("parallel-instance output directories are imported too", {
  # AFL names its findings with colons (`id:000000,sig:06`), which Windows
  # forbids in a filename, so the fixture cannot even be created there. AFL
  # does not run on Windows either, so this path is unreachable rather than
  # untested.
  skip_on_os("windows")

  out_dir <- tempfile("afl-out-")
  artifacts <- tempfile("zufuzz-art-")
  # -M/-S runs put findings under <out>/<instance>/ rather than <out>/default/.
  dir.create(file.path(out_dir, "secondary01", "crashes"), recursive = TRUE)
  dir.create(artifacts, recursive = TRUE)
  writeBin(
    charToRaw("from-a-secondary"),
    file.path(out_dir, "secondary01", "crashes", "id:000001,sig:06")
  )

  import_afl_findings(out_dir, artifacts)
  expect_length(list.files(artifacts, pattern = "^crash-[0-9a-f]+$"), 1L)
})

test_that("the worker reads its input from the file AFL substituted", {
  path <- tempfile("afl-input-")
  writeBin(charToRaw("from the file"), path)
  # afl_read_input() prefers a path on the command line because AFL rewrites
  # the same file each round; stdin is the fallback.
  expect_identical(read_input(path), charToRaw("from the file"))
})

test_that("attaching fails cleanly when there is no supervisor", {
  skip_if_not(
    isTRUE(.Call(C_zufuzz_afl_supported)),
    "no System V shared memory"
  )
  # A bogus id must be a clean FALSE, not a crash: a harness run by hand
  # should fall back rather than die.
  expect_identical(
    .Call(C_zufuzz_afl_attach, "not-a-real-shm-id", 65536)[[1L]],
    0
  )
  expect_identical(.Call(C_zufuzz_afl_attach, "", 65536)[[1L]], 0)
})

test_that("the fork server declines when nobody is listening", {
  skip_if_not(
    isTRUE(.Call(C_zufuzz_afl_supported)),
    "no System V shared memory"
  )
  skip_if(nzchar(Sys.getenv("__AFL_SHM_ID")), "a supervisor is attached")
  # Descriptor 199 is not open, so the hello write fails and this returns
  # FALSE rather than blocking forever on a pipe nobody holds. That is what
  # lets `Rscript harness.R` with engine = "auto" fall back to run-once.
  expect_identical(.Call(C_zufuzz_afl_forkserver), c(0L, 0L))
})

test_that("asking for run-once under a supervisor warns", {
  old <- Sys.getenv("__AFL_SHM_ID", unset = NA)
  Sys.setenv(`__AFL_SHM_ID` = "12345")
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("__AFL_SHM_ID")
    } else {
      Sys.setenv(`__AFL_SHM_ID` = old)
    },
    add = TRUE
  )
  # The trap this catches: a harness that hardcodes engine = "none" runs its
  # inputs once and exits, so afl-fuzz sees a target that never speaks the
  # protocol. Silence here means a campaign that looks like it started and
  # tested nothing.
  expect_warning(
    fuzz(
      function(d) NULL,
      args = character(),
      engine = "none",
      quiet = TRUE,
      artifact_dir = tempfile()
    ),
    "supervisor"
  )
})

test_that("an uninstrumented AFL campaign is warned about", {
  old <- Sys.getenv("__AFL_SHM_ID", unset = NA)
  Sys.setenv(`__AFL_SHM_ID` = "not-a-real-id")
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("__AFL_SHM_ID")
    } else {
      Sys.setenv(`__AFL_SHM_ID` = old)
    },
    add = TRUE
  )
  on.exit(uninstrument(), add = TRUE)
  uninstrument()

  # AFL decides a target is uninstrumented from the bitmap after its dry run
  # and aborts, so the campaign never starts and the failure surfaces as an
  # unhelpful "infrastructure" carrying afl-fuzz's wording. Warning here puts
  # the message next to the cause.
  expect_warning(
    fuzz(
      function(d) NULL,
      args = character(),
      engine = "afl",
      quiet = TRUE,
      artifact_dir = tempfile()
    ),
    "nothing is instrumented"
  )
})

test_that("the same harness runs without a supervisor", {
  skip_if(
    is.na(installed_zufuzz_lib()),
    "zufuzz is not installed; the harness runs in a child"
  )
  # engine = "auto" with nothing attached must be run-once. The same file
  # under afl-fuzz is a worker; that is the whole point of the seam.
  result <- fuzz_file(
    test_path("fixtures", "harness-afl.R"),
    corpus = corpus_with(charToRaw("zf"), charToRaw("aa")),
    quiet = TRUE
  )
  expect_identical(result$engine, "none")
  expect_identical(result$stop_reason, "finding")
})

# -- needs a real supervisor ---------------------------------------------

test_that("a campaign finds the planted error and imports it", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")

  # Seeded one byte from the crash, with AFL's RNG fixed by `seed`.
  #
  # The first version of this test seeded "aa" and asked the campaign to find
  # the nested "zf" prefix in 45 seconds. It passed once and failed once --
  # a stochastic test, which the roadmap's own working rules forbid, because
  # a red build then means nothing. AFL++ also skips its deterministic
  # mutation stage by default, so "reachable by a byte increment" is not the
  # guarantee it looks like.
  #
  # What this test is *for* is the protocol: worker speaks it, crash is
  # detected as a crash, artifact is imported with a sidecar. Whether guided
  # search beats unguided is Gate C's question, measured over many seeds in
  # Stage 12, not asserted by one CI run.
  result <- fuzz_file(
    test_path("fixtures", "harness-afl.R"),
    corpus = corpus_with(charToRaw("za"), charToRaw("zb")),
    engine = "afl",
    # -E, not -V: a fixed number of executions, whatever the runner's speed
    # (Gate B, 2026-12-10). AFL_BENCH_UNTIL_CRASH ends it at its first
    # finding, so a pass costs no more than the old 60 seconds.
    runs = 2000,
    env = c(AFL_BENCH_UNTIL_CRASH = "1"),
    seed = 1,
    quiet = TRUE
  )

  expect_identical(result$engine, "afl")
  expect_identical(result$stop_reason, "finding")
  expect_true(length(result$findings) >= 1L)
  expect_true(file.exists(result$finding$artifact))
})

test_that("a campaign over a target that cannot fail exhausts its budget", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")

  # Note the fixture: engine = "auto", not "none". A harness that hardcodes
  # run-once exits without speaking the protocol, and AFL rightly calls that a
  # broken target -- which zufuzz reports as `infrastructure`.
  result <- fuzz_file(
    test_path("fixtures", "harness-afl-ok.R"),
    corpus = corpus_with(charToRaw("aa")),
    engine = "afl",
    time_limit = 20,
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
})

test_that("issue #101: a campaign under the documented sanitizer options starts", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  # The oracle is afl-fuzz itself: it refuses to start when ASAN_OPTIONS
  # lacks abort_on_error=1 or symbolize=0, and the campaign is then
  # infrastructure, not budget.
  result <- without_unsanitized_warning(fuzz_file(
    test_path("fixtures", "harness-afl-ok.R"),
    corpus = corpus_with(charToRaw("aa")),
    engine = "afl",
    runs = 300,
    env = sanitizer_options(),
    quiet = TRUE
  ))
  expect_identical(result$stop_reason, "budget")
})

test_that("issue #101: the options afl-fuzz requires are added, and nothing else changes", {
  # AFL++'s check_asan_opts() looks for the literal "abort_on_error=1" and
  # "symbolize=0"; the sanitizers' own parsers let the last value win.
  given <- sanitizer_options()
  out <- afl_sanitizer_options(given)
  expect_identical(
    out[["ASAN_OPTIONS"]],
    paste0(given[["ASAN_OPTIONS"]], ":symbolize=0")
  )
  expect_identical(
    out[["UBSAN_OPTIONS"]],
    paste0(given[["UBSAN_OPTIONS"]], ":abort_on_error=1")
  )

  out <- afl_sanitizer_options(c(
    ASAN_OPTIONS = "symbolize=1:abort_on_error=10:",
    HOME = "/home/x"
  ))
  expect_identical(
    out[["ASAN_OPTIONS"]],
    "symbolize=1:abort_on_error=10:abort_on_error=1:symbolize=0"
  )
  expect_identical(out[["HOME"]], "/home/x")
  expect_false("UBSAN_OPTIONS" %in% names(out))

  # Already there, anywhere in the list: unchanged.
  done <- c(ASAN_OPTIONS = "abort_on_error=1:detect_leaks=0:symbolize=0")
  expect_identical(afl_sanitizer_options(done), done)
  # There but overridden later: AFL++'s substring check would pass it, and
  # the sanitizer would run with the later value, so it goes on the end.
  # The parsers split on spaces and commas as well as colons.
  overridden <- c(
    ASAN_OPTIONS = "abort_on_error=1 symbolize=0,abort_on_error=0"
  )
  expect_identical(
    afl_sanitizer_options(overridden)[["ASAN_OPTIONS"]],
    "abort_on_error=1 symbolize=0,abort_on_error=0:abort_on_error=1"
  )
  # A longer name that ends in the option's is a different option.
  longer <- c(ASAN_OPTIONS = "xsymbolize=0:abort_on_error=1")
  expect_identical(
    afl_sanitizer_options(longer)[["ASAN_OPTIONS"]],
    "xsymbolize=0:abort_on_error=1:symbolize=0"
  )
  # Unset or empty: left as it was, since afl-fuzz checks only what is set.
  expect_identical(afl_sanitizer_options(character(0)), character(0))
  empty <- c(ASAN_OPTIONS = "")
  expect_identical(afl_sanitizer_options(empty), empty)
})

test_that("a native death in an AFL campaign gets a sidecar from a re-run, and is not minimized", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  harness <- test_path("fixtures", "harness-afl-native.R")
  result <- fuzz_file(
    harness,
    corpus = corpus_with(charToRaw("za"), charToRaw("zb")),
    engine = "afl",
    runs = 2000,
    env = c(AFL_BENCH_UNTIL_CRASH = "1"),
    seed = 1,
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "finding")
  crash <- Filter(function(f) identical(f$kind, "crash"), result$findings)
  expect_true(length(crash) >= 1L)
  sidecar <- crash[[1L]]$sidecar
  # The oracle is the fixture: its only way to fail is SIGSEGV, with no
  # report, so the sidecar records that and no fingerprint.
  expect_identical(sidecar$engine, "afl")
  expect_null(sidecar$fingerprint)
  expect_identical(sidecar$sanitizer$kind, "signal")
  expect_identical(sidecar$sanitizer$signal_name, "SIGSEGV")
  expect_identical(sidecar$sanitizer$log, "re-run")
  expect_true(file.exists(paste0(crash[[1L]]$artifact, ".log")))
  expect_match(minimize(harness, crash[[1L]]$artifact)$refused, "bare SIGSEGV")
})

# -- the fork server against a mock supervisor ---------------------------
#
# fixtures/mock-afl.R plays afl-fuzz's side of the words, in a subprocess, and
# records every byte the worker writes back. That is what lets the protocol's
# edge cases (short words, early close) run on every Unix leg rather than only
# where afl-fuzz is installed.

test_that("issue #39: a forked child leaves the parent's tempdir and finalizers alone", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(
    list(
      mock_read(), # hello
      mock_send(afl_word(0)),
      mock_read(), # pid
      mock_read(), # status
      mock_tempdir(),
      mock_send(afl_word(0)),
      mock_read(),
      mock_read(),
      mock_tempdir(),
      mock_close()
    ),
    args = input
  )

  expect_identical(res$reads$hex[[1L]], afl_word(0))
  # Both children ended cleanly (status 0): the second one could still write
  # its tempfile(), which it cannot once the first has removed the directory.
  expect_identical(res$reads$hex[c(3L, 5L)], c(afl_word(0), afl_word(0)))
  expect_identical(unlist(res$tempdirs), c(TRUE, TRUE))
  expect_false(file.exists(file.path(res$out, "finalizer")))
  expect_length(res$children, 2L)
  expect_identical(res$status, 0L)
})

test_that("issue #152: a child that fails outside tryCatch(error =) dies of SIGABRT", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  steps <- list(
    mock_read(), # hello
    mock_send(afl_word(0)),
    mock_read(), # pid
    mock_read(), # status
    mock_tempdir(),
    mock_send(afl_word(0)),
    mock_read(),
    mock_read(),
    mock_tempdir(),
    mock_close()
  )
  for (mode in c("condition", "before_each")) {
    res <- run_mock_afl(
      steps,
      harness = test_path("fixtures", "harness-afl-escape.R"),
      args = input,
      env = c(ZUFUZZ_ESCAPE_MODE = mode)
    )
    # Both children died of SIGABRT (status 6), not exit 1, and the second
    # could still use the tempdir() the first would have deleted.
    expect_identical(
      res$reads$hex[c(3L, 5L)],
      c(afl_word(6), afl_word(6)),
      info = mode
    )
    expect_identical(unlist(res$tempdirs), c(TRUE, TRUE), info = mode)
    artifacts <- list.files(
      file.path(dirname(res$out), "artifacts"),
      pattern = "^crash-[0-9a-f]{40}$"
    )
    # A target's condition is a finding; a failing before_each is the
    # harness's, and is reported without an artifact.
    expect_length(artifacts, if (mode == "condition") 1L else 0L)
    expect_identical(res$status, 0L, info = mode)
  }
  expect_match(res$output, "the fixture's setup failed")
})

test_that("each forked child starts its AFL edges from prev == 0", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(
    list(
      mock_read(),
      mock_send(afl_word(0)),
      mock_read(),
      mock_read(),
      mock_send(afl_word(0)),
      mock_read(),
      mock_read(),
      mock_close()
    ),
    args = input
  )
  # The fixture leaves prev at 3 >> 1 == 1 in the parent before fuzz().
  expect_length(res$children, 2L)
  expect_identical(vapply(res$children, `[[`, "", 3L), c("0", "0"))
})

test_that("a go word split across two writes is still one word", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(
    list(
      mock_read(),
      mock_send("000000"),
      mock_sleep(0.5),
      mock_send("00"),
      mock_read(),
      mock_read(),
      mock_close()
    ),
    args = input
  )
  expect_length(res$children, 1L)
  expect_identical(res$reads$hex[[3L]], afl_word(0))
  expect_identical(res$status, 0L)
  expect_no_match(res$output, "of 4 bytes")
})

test_that("a supervisor that closes three bytes into a word stops the worker", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(
    list(mock_read(), mock_send("000000"), mock_close()),
    args = input
  )
  expect_length(res$children, 0L)
  expect_identical(res$rest$hex, "")
  expect_identical(res$status, 0L)
  expect_match(res$output, "closed the control pipe 3 of 4 bytes into a word")
})

test_that("five bytes are one go word and the start of another", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(
    list(
      mock_read(),
      mock_send("0000000000"),
      mock_read(),
      mock_read(),
      mock_close()
    ),
    args = input
  )
  expect_length(res$children, 1L)
  expect_identical(res$reads$hex[[3L]], afl_word(0))
  expect_identical(res$status, 0L)
  expect_match(res$output, "closed the control pipe 1 of 4 bytes into a word")
})

test_that("a supervisor that closes after the hello ends the worker quietly", {
  skip_without_mock_afl()
  input <- write_input(charToRaw("abc"), tempfile("mock-in-"))
  res <- run_mock_afl(list(mock_read(), mock_close()), args = input)
  expect_identical(res$reads$hex[[1L]], afl_word(0))
  expect_length(res$children, 0L)
  expect_identical(res$rest$hex, "")
  expect_identical(res$status, 0L)
  expect_no_match(res$output, "of 4 bytes")
})

# -- the input cap --------------------------------------------------------

test_that("issue #163: the AFL input cap is 10^7 bytes", {
  # A literal, so the cap tests below, which straddle afl_input_cap, cannot
  # follow a changed constant.
  expect_identical(afl_input_cap, 1e7)
})

test_that("stdin and a file give the target the same bytes up to the cap", {
  sizes <- afl_input_cap + c(-1, 0, 1)
  for (n in sizes) {
    path <- tempfile("afl-cap-")
    writeBin(as.raw(seq_len(n) %% 251), path)
    from_file <- tryCatch(
      afl_read_input(args = path),
      zufuzz_input_too_large = function(e) "refused"
    )
    con <- file(path, "rb")
    from_stdin <- tryCatch(
      afl_read_input(args = character(), stdin = con),
      zufuzz_input_too_large = function(e) "refused"
    )
    close(con)
    unlink(path)
    if (n <= afl_input_cap) {
      expect_length(from_file, n)
      expect_identical(from_stdin, from_file)
    } else {
      expect_identical(from_file, "refused")
      expect_identical(from_stdin, "refused")
    }
  }
})

test_that("an input past the cap is refused on the real stdin, not truncated", {
  skip_without_mock_afl()
  for (n in afl_input_cap + c(0, 1)) {
    path <- tempfile("afl-cap-")
    writeBin(as.raw(seq_len(n) %% 251), path)
    res <- run_mock_afl(
      list(mock_read(), mock_send(afl_word(0)), mock_read(), mock_read()),
      stdin = path
    )
    expect_identical(res$reads$hex[[3L]], afl_word(0))
    if (n <= afl_input_cap) {
      expect_length(res$children, 1L)
      expect_identical(res$children[[1L]][[1L]], format(n, scientific = FALSE))
      expect_identical(res$children[[1L]][[2L]], unname(tools::md5sum(path)))
    } else {
      expect_length(res$children, 0L)
      expect_match(res$output, "exceeds the cap")
    }
    unlink(path)
  }
})

test_that("a campaign whose target writes tempfiles and finalizers ends in budget (#39)", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  out <- tempfile("afl-child-out-")
  dir.create(out)
  result <- fuzz_file(
    test_path("fixtures", "harness-afl-child.R"),
    corpus = corpus_with(charToRaw("aa"), charToRaw("bb")),
    engine = "afl",
    time_limit = 20,
    env = c(ZUFUZZ_MOCK_OUT = out, ZUFUZZ_MOCK_REAL_MAP = "1"),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
  expect_false(file.exists(file.path(out, "finalizer")))
  expect_true(length(list.files(out, pattern = "^child-")) > 1L)
})

# -- the map against its segment (#48, #68, #77) ----------------------------

test_that("issue #48: AFL_MAP_SIZE larger than the segment is refused", {
  skip_without_shm_segments()
  id <- local_shm_segment(65536)
  withr::local_envvar(c(`__AFL_SHM_ID` = id, AFL_MAP_SIZE = "131072"))
  expect_message(
    attached <- afl_attach_map(),
    "asks for 131072 bytes but the segment holds 65536"
  )
  expect_false(attached)
  expect_identical(.Call(C_zufuzz_afl_map_size), 0)
  expect_identical(counter_sink(), "none")
})

test_that("map sizes straddle the limits through AFL_MAP_SIZE", {
  skip_without_shm_segments()
  id <- local_shm_segment(65536)
  # AFL_MAP_SIZE -> the size used: rounded down to a power of two, at least
  # 2, at most the segment; unset is AFL's default.
  cases <- list(
    "1" = list(FALSE, 0),
    "2" = list(TRUE, 2),
    "63" = list(TRUE, 32),
    "64" = list(TRUE, 64),
    "65" = list(TRUE, 64),
    "65536" = list(TRUE, 65536),
    "65537" = list(TRUE, 65536),
    "131072" = list(FALSE, 0),
    unset = list(TRUE, 65536)
  )
  for (value in names(cases)) {
    got <- attach_with_env(id, if (value == "unset") "" else value)
    expect_identical(got$attached, cases[[value]][[1L]], info = value)
    expect_identical(got$size, cases[[value]][[2L]], info = value)
    .Call(C_zufuzz_afl_detach)
    counter_thaw()
  }
})

test_that("the default map size is refused against a smaller segment", {
  skip_without_shm_segments()
  id <- local_shm_segment(4096)
  expect_identical(attach_with_env(id, "")$attached, FALSE)
  expect_identical(
    attach_with_env(id, "4096"),
    list(attached = TRUE, size = 4096)
  )
})

test_that("attaching twice leaves one mapping of the segment", {
  skip_without_shm_segments()
  skip_if_not(file.exists("/proc/self/maps"), "no /proc/self/maps")
  id <- local_shm_segment(65536)
  expect_true(attach_with_env(id, "")$attached)
  expect_identical(sysv_mappings(id), 1L)
  expect_true(attach_with_env(id, "")$attached)
  expect_identical(sysv_mappings(id), 1L)
  .Call(C_zufuzz_afl_detach)
  expect_identical(sysv_mappings(id), 0L)
  # Detaching moved the sink off the map, so a probe now cannot reach it.
  expect_identical(counter_sink(), "none")
})

test_that("a POSIX segment smaller than the map size is refused", {
  skip_without_shm_segments()
  skip_if_not(
    dir.exists("/dev/shm"),
    "POSIX shared memory is not under /dev/shm"
  )
  name <- paste0("zufuzz-test-", Sys.getpid())
  path <- file.path("/dev/shm", name)
  writeBin(raw(4096), path)
  withr::defer({
    .Call(C_zufuzz_afl_detach)
    counter_thaw()
    unlink(path)
  })
  expect_identical(
    attach_with_env(paste0("/", name), "4096"),
    list(attached = TRUE, size = 4096)
  )
  .Call(C_zufuzz_afl_detach)
  counter_thaw()
  expect_identical(attach_with_env(paste0("/", name), "8192")$attached, FALSE)
})

test_that("issue #44: fuzz_function() runs as an AFL campaign and ends in budget", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  result <- fuzz_function(
    digest::digest,
    corpus = corpus_with(charToRaw("aa")),
    engine = "afl",
    time_limit = 20,
    quiet = TRUE
  )
  expect_identical(result$engine, "afl")
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
})

test_that("issue #81: an AFL timeout in seconds lets a slow target run", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  # Each input takes half a second. Read as milliseconds, `timeout = 5`
  # times out every seed and afl-fuzz refuses to start.
  result <- fuzz_file(
    test_path("fixtures", "harness-sleep.R"),
    corpus = corpus_with(charToRaw("aa")),
    engine = "afl",
    time_limit = 20,
    timeout = 5,
    env = c(ZUFUZZ_TEST_SLEEP = "0.5"),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_length(result$findings, 0L)
})

# -- the edge map against afl-showmap (#56) ---------------------------------
#
# afl-showmap is AFL's own reader of the map: it creates the segment, starts
# the target through the fork server, and prints what the segment holds after
# each input. The expected map comes from the counters' report of the same
# input under run-once and AFL's documented edge formula; the fixture runs
# its sites once each, in the order of their ids.

test_that("the edge-map helpers follow AFL's formula on a hand-worked run", {
  # Sites 0, 1, 2, 3, 4, 5, 8: indexes 0, 1, 2, 3 ^ 1, 4 ^ 1, 5 ^ 2, 8 ^ 2,
  # so 2 is hit twice (the edges 1 -> 2 and 2 -> 3 collide).
  expect_identical(
    afl_edge_map(c(0L, 1L, 2L, 3L, 4L, 5L, 8L)),
    c(`0` = 1L, `1` = 1L, `2` = 2L, `5` = 1L, `7` = 1L, `10` = 1L)
  )
  # The index wraps at the map size, and prev is the last site shifted.
  expect_identical(
    afl_edge_map(c(70000L, 3L), 65536L),
    c(`4464` = 1L, `35003` = 1L)
  )
  path <- withr::local_tempfile()
  writeLines(c("000010:1", "000002:2", "000000:255"), path)
  expect_identical(read_showmap(path), c(`0` = 255L, `2` = 2L, `10` = 1L))
  # afl-showmap prints map[0] less one, AFL++'s sign of life.
  expect_identical(
    afl_showmap_view(c(`0` = 1L, `2` = 2L)),
    c(`2` = 2L)
  )
  expect_identical(afl_showmap_view(c(`0` = 3L)), c(`0` = 2L))
  expect_identical(afl_showmap_view(c(`5` = 1L)), c(`5` = 1L))
})

expect_showmap_matches_counters <- function(showmap) {
  h <- harness("harness-afl-showmap.R")
  inputs <- list(long = charToRaw("abc"), short = charToRaw("a"))
  shown <- run_showmap(showmap, h, inputs)
  for (name in names(inputs)) {
    sites <- reached_sites(h, inputs[[name]])
    # The fixture's premise: each site once, so the ids are the order.
    expect_true(nrow(sites) >= 5L, info = name)
    expect_true(all(sites$hits == 1L), info = name)
    expect_identical(
      shown$maps[[name]],
      afl_showmap_view(afl_edge_map(sort(sites$id))),
      info = paste(name, shown$run$stdout, shown$run$stderr)
    )
  }
  # Two inputs down two branches give two different maps, so neither match
  # is a map that ignores its input.
  expect_false(identical(shown$maps$long, shown$maps$short))
  shown$shm_id
}

test_that("issue #56: afl-showmap reads AFL's edges from a System V map", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  showmap <- Sys.which("afl-showmap")
  skip_if_not(nzchar(showmap), "afl-showmap is not installed")
  id <- expect_showmap_matches_counters(unname(showmap))
  # The apt build uses System V shared memory: a decimal segment id.
  expect_match(id, "^[0-9]+$")
})

test_that("issue #56: afl-showmap reads AFL's edges from a POSIX map", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  id <- expect_showmap_matches_counters(posix_showmap())
  # USEMMAP: a shared-memory object's name, which the attach opens with
  # shm_open() after the integer form fails.
  expect_match(id, "^/")
})

# -- afl-fuzz reads back the flags it was given (#65) ------------------------

test_that("issue #65: afl-fuzz loads the dictionary, applies the memory limit and uses the schedule", {
  skip_without_afl()
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")
  skip_if_not(file.exists("/proc/self/limits"), "no /proc/self/limits")
  dict <- withr::local_tempfile(fileext = ".dict")
  writeLines(c('"zf"', 'kw="abc"', '"\\x01\\x02q"'), dict)
  limits <- withr::local_tempfile()
  result <- fuzz_file(
    harness("harness-afl-limits.R"),
    corpus = corpus_with(charToRaw("aa")),
    engine = "afl",
    runs = 300,
    dict = dict,
    memory = 4096,
    power = "explore",
    env = c(ZUFUZZ_TEST_LIMITS = limits),
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  said <- paste(result$stdout, result$stderr)
  # afl-fuzz's own reading of -x and -p: the tokens it parsed out of the
  # file, and the schedule it chose (FAST when -p is not given).
  expect_match(said, "Loaded 3 extra tokens", fixed = TRUE)
  expect_match(said, "power schedule (EXPLORE)", fixed = TRUE)
  # -m as the target received it: afl-fuzz sets RLIMIT_AS, in bytes, from
  # megabytes, before it starts the target.
  line <- grep("^Max address space", readLines(limits), value = TRUE)
  expect_length(line, 1L)
  fields <- strsplit(
    trimws(sub("^Max address space", "", line)),
    "[[:space:]]+"
  )
  expect_identical(
    fields[[1L]][1:3],
    c(rep(format(4096 * 2^20, scientific = FALSE), 2L), "bytes")
  )
})
