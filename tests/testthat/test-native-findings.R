# Native findings: the sidecar a crash gets from its log, the options replay()
# gives back, and minimize()'s refusal (Stage 10, design sections 8-10).
#
# The fixture harness-native-death.R raises SIGSEGV. In a process with a
# sanitizer runtime (an instrumented R, or any package built with
# -fsanitize, as on the sanitizer CI legs) the runtime catches it and writes
# a report, which is a sanitizer finding and not the bare signal these tests
# are about; `handle_segv=0` leaves the signal bare under every runtime.
# An ASAN_OPTIONS given here replaces the image's own, so it keeps
# `detect_leaks=0` too: gcc-asan's `R` and `Rscript` wrappers preload
# libasan into every process they start, and only that option keeps those
# processes from writing reports into the log.

test_that("a native death under the in-process engine gets a sidecar, a log and no fingerprint", {
  skip_on_os("windows")
  harness <- test_path("fixtures", "harness-native-death.R")
  out <- tempfile("zufuzz-native-")
  given <- "detect_leaks=0:abort_on_error=1:handle_segv=0"
  result <- without_unsanitized_warning(fuzz_file(
    harness,
    corpus_with(charToRaw("zf-dies")),
    engine = "none",
    artifact_dir = out,
    env = c(ZUFUZZ_TEST_EMULATE_ENGINE = "1", ASAN_OPTIONS = given),
    quiet = TRUE
  ))

  # The oracle is the fixture: it wrote exactly one input, the one it died
  # on, under libFuzzer's name for it, and then raised SIGSEGV.
  name <- paste0("crash-", bytes_digest(charToRaw("zf-dies")))
  expect_identical(result$stop_reason, "finding")
  expect_length(result$findings, 1L)
  expect_identical(basename(result$findings[[1L]]$artifact), name)

  sidecar <- read_sidecar(file.path(out, name))
  expect_identical(sidecar$schema, "4")
  expect_identical(sidecar$kind, "crash")
  expect_identical(sidecar$engine, "libfuzzer")
  expect_null(sidecar$fingerprint)
  expect_identical(sidecar$sanitizer$kind, "signal")
  expect_identical(as.integer(sidecar$sanitizer$signal), 11L)
  expect_identical(sidecar$sanitizer$signal_name, "SIGSEGV")
  expect_identical(sidecar$sanitizer$options$ASAN_OPTIONS, given)
  # The re-run died the same bare way, so what the campaign saw stands.
  expect_identical(sidecar$sanitizer$log, "campaign")
  expect_true(file.exists(file.path(out, paste0(name, ".log"))))
  expect_identical(sidecar_missing_fields(sidecar), character(0))
})

test_that("minimize() refuses a bare signal recorded from a campaign", {
  skip_on_os("windows")
  harness <- test_path("fixtures", "harness-native-death.R")
  out <- tempfile("zufuzz-native-")
  fuzz_file(
    harness,
    corpus_with(charToRaw("zf-dies")),
    engine = "none",
    artifact_dir = out,
    # The options of the test above. With `handle_segv=0` alone the gcc-asan
    # leg recorded a sanitizer report here (2026-12-23): the image's
    # `detect_leaks=0` was replaced, see the top of this file.
    env = c(
      ZUFUZZ_TEST_EMULATE_ENGINE = "1",
      ASAN_OPTIONS = "detect_leaks=0:abort_on_error=1:handle_segv=0"
    ),
    quiet = TRUE
  )
  artifact <- file.path(
    out,
    paste0("crash-", bytes_digest(charToRaw("zf-dies")))
  )
  recorded <- read_sidecar(artifact)$sanitizer
  expect_identical(
    recorded$kind,
    "signal",
    info = paste(recorded$summary, recorded$message, recorded$log)
  )
  result <- minimize(harness, artifact)
  expect_match(result$refused, "bare SIGSEGV")
  expect_true(is.na(result$minimized))
})

test_that("a crash the engine left with no sidecar, and no log naming it, is re-run", {
  skip_on_os("windows")
  # The AFL import's case: an artifact and nothing else. Re-running it is
  # what describes it, and the fixture dies the same way every time.
  harness <- test_path("fixtures", "harness-native-death.R")
  dir <- tempfile("zufuzz-native-")
  dir.create(dir)
  bytes <- charToRaw("zf-again")
  name <- paste0("crash-", bytes_digest(bytes))
  writeBin(bytes, file.path(dir, name))
  describe_native_findings(
    name,
    dir,
    harness = harness,
    env = c(ASAN_OPTIONS = "detect_leaks=0:handle_segv=0"),
    engine = "afl"
  )
  sidecar <- read_sidecar(file.path(dir, name))
  expect_identical(sidecar$engine, "afl")
  expect_identical(sidecar$sanitizer$kind, "signal")
  expect_identical(sidecar$sanitizer$log, "re-run")
  expect_identical(
    sidecar$sanitizer$options$ASAN_OPTIONS,
    "detect_leaks=0:handle_segv=0"
  )
  expect_null(sidecar$fingerprint)
  # The re-run printed nothing (R's own handler is off), and its log says
  # so: every described death has one, empty when the process was silent.
  log <- file.path(dir, paste0(name, ".log"))
  expect_true(file.exists(log))
  expect_identical(readLines(log), character(0))
})

test_that("a crash with a report in the campaign's log is described from it, not re-run", {
  # A real libFuzzer + ASan log, captured in the image (fixtures/sanitizer/
  # image-captured.PROVENANCE): the campaign named the artifact after the
  # report, so the sidecar must carry that report's summary and fingerprint.
  log <- readLines(test_path(
    "fixtures",
    "sanitizer",
    "image-libfuzzer-asan.log"
  ))
  marker <- grep("Test unit written to ", log, value = TRUE)[[1L]]
  name <- basename(sub("^.*Test unit written to ", "", marker))
  dir <- tempfile("zufuzz-native-")
  dir.create(dir)
  # The input that crashed, captured with the log: the sidecar is named
  # by the input's SHA-1, as libFuzzer named the artifact.
  file.copy(
    test_path("fixtures", "sanitizer", "image-libfuzzer-asan.input"),
    file.path(dir, name)
  )
  describe_native_findings(
    name,
    dir,
    # No such harness: a re-run would fail, so a sidecar with a report can
    # only have come from the log.
    harness = tempfile("no-harness-"),
    env = c(ASAN_OPTIONS = "detect_leaks=0:abort_on_error=1"),
    engine = "libfuzzer",
    log = paste(log, collapse = "\n"),
    status = -6L
  )
  sidecar <- read_sidecar(file.path(dir, name))
  expected <- native_finding(artifact_log(log, name), -6L)
  expect_identical(sidecar$sanitizer$log, "campaign")
  expect_identical(sidecar$sanitizer$kind, "asan")
  expect_identical(sidecar$sanitizer$summary, expected$summary)
  expect_identical(sidecar$fingerprint, fingerprint_sanitizer(expected)$digest)
  expect_identical(sidecar$sanitizer$signal_name, "SIGABRT")
  expect_match(
    minimize(
      test_path("fixtures", "harness-error.R"),
      file.path(dir, name)
    )$refused,
    "sanitizer finding"
  )
})

test_that("the log segment is the report before the artifact, not what came after", {
  log <- c(
    "INFO: Seed: 1",
    "==1==ERROR: AddressSanitizer: one",
    "SUMMARY: AddressSanitizer: heap-buffer-overflow a.c:1 in one",
    "artifact_prefix='/d/'; Test unit written to /d/crash-aaaa",
    "==2==ERROR: AddressSanitizer: two",
    "SUMMARY: AddressSanitizer: heap-use-after-free b.c:2 in two",
    "artifact_prefix='/d/'; Test unit written to /d/crash-bbbb",
    "artifact_prefix='/d/'; Test unit written to /d/crash-bbbb",
    "trailing"
  )
  expect_identical(artifact_log(log, "crash-aaaa"), log[1:4])
  expect_identical(artifact_log(log, "crash-bbbb"), log[5:7])
  expect_null(artifact_log(log, "crash-cccc"))
  expect_null(artifact_log(character(0), "crash-aaaa"))
  # One string or many lines: the same segment.
  expect_identical(
    artifact_log(paste(log, collapse = "\n"), "crash-bbbb"),
    log[5:7]
  )
})

test_that("a sidecar that already describes its crash is left alone", {
  skip_on_os("windows")
  # The input dies by a signal when re-run, so only the check that the
  # sidecar already says what happened keeps it from being rewritten.
  harness <- test_path("fixtures", "harness-native-death.R")
  dir <- tempfile("zufuzz-native-")
  bytes <- charToRaw("zf-described")
  fp <- list(digest = "abc", classes = "simpleError", message = "m", call = "f")
  path <- write_artifact(
    bytes,
    new_sidecar(bytes, kind = "crash", fingerprint = fp),
    dir
  )
  before <- readLines(paste0(path, ".json"))
  describe_native_findings(
    basename(path),
    dir,
    harness = harness,
    env = character(0),
    engine = "none"
  )
  expect_identical(readLines(paste0(path, ".json")), before)
  expect_false(file.exists(paste0(path, ".log")))
})

test_that("a crash that does not die again keeps a sidecar, and says nothing it does not know", {
  skip_on_os("windows")
  harness <- test_path("fixtures", "harness-native-death.R")
  dir <- tempfile("zufuzz-native-")
  dir.create(dir)
  # Not "zf": the fixture reads it and exits 0.
  bytes <- charToRaw("lives")
  name <- paste0("crash-", bytes_digest(bytes))
  writeBin(bytes, file.path(dir, name))
  describe_native_findings(
    name,
    dir,
    harness = harness,
    env = character(0),
    engine = "afl"
  )
  sidecar <- read_sidecar(file.path(dir, name))
  expect_identical(sidecar$kind, "crash")
  expect_null(sidecar$fingerprint)
  expect_null(sidecar$sanitizer)
})

test_that("a native sidecar reads back as it was written", {
  native <- native_finding(
    readLines(test_path("fixtures", "sanitizer", "linux-clang-asan.log")),
    134L
  )
  record <- sanitizer_record(
    native,
    "re-run",
    list(ASAN_OPTIONS = "detect_leaks=0")
  )
  dir <- tempfile("zufuzz-native-")
  bytes <- charToRaw("round trip")
  path <- write_artifact(
    bytes,
    new_sidecar(
      bytes,
      kind = "crash",
      fingerprint = fingerprint_sanitizer(native),
      traceback = native$top_frames,
      sanitizer = record
    ),
    dir
  )
  back <- read_sidecar(path)$sanitizer
  for (field in names(record)) {
    expect_identical(back[[field]], record[[field]], info = field)
  }
  # A bare signal: its absent fields are null, not NA, "NA" or [].
  bare <- sanitizer_record(native_finding("", 139L), "campaign", list())
  path <- write_artifact(
    bytes,
    new_sidecar(bytes, kind = "crash", sanitizer = bare),
    tempfile("zufuzz-native-")
  )
  back <- read_sidecar(path)$sanitizer
  expect_null(back$category)
  expect_null(back$top_frames)
  expect_null(back$options)
  expect_identical(back$kind, "signal")
  expect_identical(back$signal, bare$signal)
})

test_that("minimize() says a sanitizer finding is not minimized here, and why a leak is not", {
  harness <- test_path("fixtures", "harness-error.R")
  refusal <- function(log, status) {
    native <- native_finding(
      readLines(test_path("fixtures", "sanitizer", log)),
      status
    )
    bytes <- charToRaw(log)
    path <- write_artifact(
      bytes,
      new_sidecar(
        bytes,
        kind = "crash",
        fingerprint = fingerprint_sanitizer(native),
        sanitizer = sanitizer_record(native, "campaign", list())
      ),
      tempfile("zufuzz-native-")
    )
    minimize(harness, path)$refused
  }
  # A report with a fingerprint the reducer cannot confirm by: refused, with
  # the reason, rather than "does not reproduce".
  expect_match(refusal("linux-gcc-asan.log", 134L), "sanitizer finding")
  expect_match(refusal("lsan-leak.log", 1L), "detect_leaks=0")
})

test_that("replay() runs under the options a native finding recorded", {
  skip_on_os("windows")
  harness <- test_path("fixtures", "harness-native-death.R")
  bytes <- charToRaw("zf-replayed")
  recorded <- list(
    ASAN_OPTIONS = "detect_leaks=0:handle_segv=0:zufuzz_recorded=1",
    UBSAN_OPTIONS = "halt_on_error=1:zufuzz_recorded=1",
    # A variable zufuzz never records is never given back.
    HOME = "/nonexistent"
  )
  path <- write_artifact(
    bytes,
    new_sidecar(
      bytes,
      kind = "crash",
      sanitizer = sanitizer_record(
        native_finding("", 139L),
        "campaign",
        recorded
      )
    ),
    tempfile("zufuzz-native-")
  )
  seen <- tempfile("zufuzz-env-")
  withr::local_envvar(
    ZUFUZZ_TEST_ENV_OUT = seen,
    ASAN_OPTIONS = "detect_leaks=1",
    UBSAN_OPTIONS = NA
  )
  result <- replay(harness, path)
  # The oracle is the child: it wrote what it ran under.
  env <- readLines(seen)
  expect_true(
    "ASAN_OPTIONS=detect_leaks=0:handle_segv=0:zufuzz_recorded=1" %in% env
  )
  expect_true("UBSAN_OPTIONS=halt_on_error=1:zufuzz_recorded=1" %in% env)
  expect_false("HOME=/nonexistent" %in% env)
  expect_identical(result$outcome, "signal")
  expect_identical(result$native$signal_name, "SIGSEGV")
})

test_that("a recorded preload that is not here is left out and reported", {
  skip_on_os("windows")
  harness <- test_path("fixtures", "harness-native-death.R")
  bytes <- charToRaw("zf-preload")
  gone <- file.path(tempfile("zufuzz-gone-"), "libzufuzz-preload.so")
  path <- write_artifact(
    bytes,
    new_sidecar(
      bytes,
      kind = "crash",
      sanitizer = sanitizer_record(
        native_finding("", 139L),
        "campaign",
        list(LD_PRELOAD = gone, ASAN_OPTIONS = "detect_leaks=0")
      )
    ),
    tempfile("zufuzz-native-")
  )
  seen <- tempfile("zufuzz-env-")
  withr::local_envvar(ZUFUZZ_TEST_ENV_OUT = seen, LD_PRELOAD = NA)
  result <- replay(harness, path)
  env <- readLines(seen)
  expect_true("LD_PRELOAD=" %in% env)
  expect_true("ASAN_OPTIONS=detect_leaks=0" %in% env)
  expect_true(any(grepl(gone, result$environment_mismatches, fixed = TRUE)))
  expect_true(any(grepl(
    "replayed without the preload",
    result$environment_mismatches,
    fixed = TRUE
  )))
})

test_that("only the sanitizer variables, and only set ones, are recorded", {
  env <- c(
    ASAN_OPTIONS = "detect_leaks=0",
    UBSAN_OPTIONS = "",
    LD_PRELOAD = "/x.so",
    HOME = "/home/someone",
    GITHUB_TOKEN = "secret"
  )
  expect_identical(
    options_in_effect(env),
    list(ASAN_OPTIONS = "detect_leaks=0", LD_PRELOAD = "/x.so")
  )
})
