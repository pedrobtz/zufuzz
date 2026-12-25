# Stage 4: fuzz()'s run-once mode.
#
# Run-once is the execution model that needs no engine, works on every
# platform, and *returns*. replay(), coverage reporting and the whole Windows
# story are built on it, so it gets tested directly rather than through them.

test_that("run-once runs every input and returns", {
  seen <- list()
  target <- function(data) {
    seen[[length(seen) + 1L]] <<- data
    invisible(NULL)
  }
  corpus <- corpus_of(as.raw(1:3), as.raw(4:5))

  result <- fuzz(
    target,
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  )

  expect_s3_class(result, "zufuzz_run")
  expect_identical(result$inputs, 2L)
  expect_length(result$findings, 0L)
  expect_identical(seen[[1L]], as.raw(1:3))
  expect_identical(seen[[2L]], as.raw(4:5))
})

test_that("a single file is an input, and a missing one warns", {
  path <- write_input(as.raw(1:2), tempfile("d-"), "only")
  result <- fuzz(
    function(data) NULL,
    args = path,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  )
  expect_identical(result$inputs, 1L)

  expect_warning(
    fuzz(
      function(data) NULL,
      args = "no-such-file",
      engine = "none",
      quiet = TRUE,
      artifact_dir = tempfile()
    ),
    "no such input"
  )
})

test_that("issue #159: a corpus runs in the same order in every locale", {
  dir <- tempfile("zufuzz-corpus-")
  dir.create(dir)
  # C collation puts "B" before "a"; most UTF-8 locales put "a" first.
  for (name in c("a", "B", "_c", "10", "9")) {
    writeBin(charToRaw(name), file.path(dir, name))
  }
  expected <- file.path(dir, c("10", "9", "B", "_c", "a"))
  expect_identical(collect_inputs(dir), expected)
  expect_identical(
    withr::with_locale(c(LC_COLLATE = "C"), collect_inputs(dir)),
    expected
  )
  # And a UTF-8 locale, where this platform has one by that name.
  for (loc in c("en_US.UTF-8", "C.UTF-8")) {
    ok <- suppressWarnings(
      nzchar(withr::with_locale(
        c(LC_COLLATE = loc),
        Sys.getlocale("LC_COLLATE")
      ))
    )
    if (ok) {
      expect_identical(
        withr::with_locale(c(LC_COLLATE = loc), collect_inputs(dir)),
        expected,
        info = loc
      )
    }
  }
})

test_that("engine flags are not treated as inputs", {
  corpus <- corpus_of(as.raw(1))
  result <- fuzz(
    function(data) NULL,
    args = c(corpus, "-max_len=64", "-runs=10"),
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  )
  expect_identical(result$inputs, 1L)
})

test_that("an escaped error becomes an artifact and a sidecar, and run-once continues", {
  artifacts <- tempfile("zufuzz-art-")
  corpus <- corpus_of(as.raw(c(0x01)), as.raw(c(0x02)), as.raw(c(0x03)))

  target <- function(data) {
    if (data[[1L]] == as.raw(0x02)) {
      stop("the fixture error")
    }
    invisible(NULL)
  }

  result <- suppressMessages(
    fuzz(
      target,
      args = corpus,
      engine = "none",
      quiet = TRUE,
      artifact_dir = artifacts
    )
  )

  # Run-once never kills the process: all three inputs ran.
  expect_identical(result$inputs, 3L)
  expect_length(result$findings, 1L)

  finding <- result$findings[[1L]]
  expect_true(file.exists(finding$artifact))
  expect_identical(readBin(finding$artifact, "raw", 10L), as.raw(0x02))

  sidecar <- read_sidecar(finding$artifact)
  expect_identical(sidecar$fingerprint, finding$fingerprint)
  expect_identical(basename(finding$artifact), sidecar$artifact)
})

test_that("issue #152: a condition stop() raises that is not an error is a finding", {
  corpus <- corpus_of(as.raw(1), as.raw(2))
  target <- function(data) {
    if (data[[1L]] == as.raw(1)) {
      stop(structure(
        class = c("fixture_condition", "condition"),
        list(message = "not an error", call = NULL)
      ))
    }
    invisible(NULL)
  }
  result <- suppressMessages(fuzz(
    target,
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  ))
  # The run went on to the second input and returned.
  expect_identical(result$inputs, 2L)
  expect_length(result$findings, 1L)
  side <- read_sidecar(result$findings[[1L]]$artifact)
  expect_identical(side$condition$classes, c("fixture_condition", "condition"))
  expect_identical(side$condition$message, "not an error")

  # A condition merely signalled, or a warning, is not one.
  quiet <- fuzz(
    function(data) {
      signalCondition(simpleCondition("just a signal"))
      invisible(NULL)
    },
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  )
  expect_length(quiet$findings, 0L)
})

test_that("the diagnostic names the finding", {
  artifacts <- tempfile()
  corpus <- corpus_of(as.raw(1))
  expect_message(
    fuzz(
      function(data) stop("boom"),
      args = corpus,
      engine = "none",
      quiet = TRUE,
      artifact_dir = artifacts
    ),
    "==zufuzz== Uncaught R error"
  )
})

test_that("before_each runs once per input and is not counted", {
  calls <- 0L
  corpus <- corpus_of(as.raw(1), as.raw(2), as.raw(3))
  fuzz(
    function(data) NULL,
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    before_each = function() calls <<- calls + 1L
  )
  expect_identical(calls, 3L)
})

test_that("rng_seed makes a sampling target reproducible", {
  corpus <- corpus_of(as.raw(1), as.raw(2), as.raw(3))
  draws <- function(seed) {
    got <- numeric(0)
    fuzz(
      function(data) got <<- c(got, runif(1)),
      args = corpus,
      engine = "none",
      quiet = TRUE,
      artifact_dir = tempfile(),
      rng_seed = seed
    )
    got
  }

  # Every input starts from the same state, so all three draws match...
  first <- draws(42L)
  expect_identical(first[[1L]], first[[2L]])
  expect_identical(first[[1L]], first[[3L]])
  # ...and the whole run repeats.
  expect_identical(draws(42L), first)
  expect_false(identical(draws(7L)[[1L]], first[[1L]]))
})

test_that("rng_seed leaves the caller's RNG state alone", {
  set.seed(99)
  before <- get(".Random.seed", envir = globalenv())

  corpus <- corpus_of(as.raw(1))
  fuzz(
    function(data) runif(1),
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    rng_seed = 1L
  )

  expect_identical(get(".Random.seed", envir = globalenv()), before)
})

test_that("gc_torture is enabled around the target and restored after", {
  corpus <- corpus_of(as.raw(1))
  inside <- NULL

  # zufuzz owns turning it on and putting it back; whether a missing PROTECT
  # then crashes is the target's business, and needs native fixtures that
  # deliberately misbehave (roadmap Stage 10, in the Docker image).
  fuzz(
    function(data) inside <<- gctorture(FALSE) || TRUE,
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    gc_torture = TRUE
  )
  expect_true(inside)

  expect_silent(fuzz(
    function(data) NULL,
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    gc_torture = 50L
  ))
})

test_that("coverage_out records what the corpus reached", {
  on.exit(uninstrument(), add = TRUE)

  classify <- function(x) {
    if (x > 0) "positive" else "negative"
  }
  instrument("classify")

  out <- tempfile(fileext = ".json")
  corpus <- corpus_of(as.raw(1))
  fuzz(
    function(data) classify(1),
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    coverage_out = out
  )

  expect_true(file.exists(out))
  report <- jsonlite::read_json(out, simplifyVector = TRUE)
  expect_identical(report$schema, sidecar_schema_version)
  expect_true(report$summary$reached > 0L)
  expect_true(report$summary$reached < report$summary$sites)
  expect_true(any(report$sites$kind == "if_true" & report$sites$hits > 0L))
  expect_true(any(report$sites$kind == "if_false" & report$sites$hits == 0L))
})

test_that("fuzz() validates its arguments", {
  expect_error(fuzz(42), "must be a function")
  expect_error(fuzz(function() NULL), "must take one argument")
  expect_error(
    fuzz(
      function(d) NULL,
      args = character(),
      engine = "none",
      before_each = 1
    ),
    "must be a function or NULL"
  )
})

test_that("a nested fuzz() is refused", {
  # Tested against the guard directly. Calling fuzz() from inside a target
  # would be caught by the same handler that catches the target's own errors
  # and reported as a finding, which is correct but tests the wrong thing.
  state$in_fuzz <- TRUE
  on.exit(state$in_fuzz <- FALSE, add = TRUE)
  expect_error(
    fuzz(function(d) NULL, args = character(), engine = "none"),
    "already running"
  )
})

test_that("a nested fuzz() inside a target surfaces as a finding, not a hang", {
  corpus <- corpus_of(as.raw(1))
  result <- suppressMessages(fuzz(
    function(data) fuzz(function(d) NULL, args = character(), engine = "none"),
    args = corpus,
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile()
  ))
  expect_length(result$findings, 1L)
})

test_that("the nested marker is cleared even when a run errors", {
  corpus <- corpus_of(as.raw(1))
  try(
    suppressMessages(fuzz(
      function(data) stop("boom"),
      args = corpus,
      engine = "none",
      quiet = TRUE,
      artifact_dir = tempfile()
    )),
    silent = TRUE
  )
  expect_false(isTRUE(state$in_fuzz))
})

test_that("an unavailable engine is refused with a message that says so", {
  skip_if(nzchar(Sys.getenv("__AFL_SHM_ID")), "a supervisor is attached")
  # afl is implemented, so the refusal names what is actually missing: a
  # supervisor. Running the handshake and returning silently would leave a
  # harness that appears to work and tests nothing.
  expect_error(
    fuzz(function(d) NULL, args = character(), engine = "afl"),
    "needs a supervisor"
  )
  # The companion is looked up by name; a name that is not installed stands
  # for the state CRAN checks this package in.
  local_mocked_bindings(companion_package = "zufuzz.no.such.companion")
  expect_error(
    fuzz(function(d) NULL, args = character(), engine = "libfuzzer"),
    "not available",
    class = "zufuzz_engine_unavailable"
  )
})

test_that("engine = \"libfuzzer\" hands the campaign to the companion", {
  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  on.exit(counter_thaw(), add = TRUE)
  dir <- tempfile("zf-artifacts-")

  out <- fuzz(
    function(d) NULL,
    args = c("corpus", "-runs=5", "-timeout=3"),
    max_len = 10,
    engine = "libfuzzer",
    artifact_dir = dir
  )

  expect_identical(out, "returned")
  # Design section 3: zufuzz's defaults first, then `args`, then the named
  # flags, so that explicit R arguments win; libFuzzer keeps the last value.
  expect_identical(
    rec$seen$args,
    c(
      paste0("-artifact_prefix=", dir, "/"),
      "-print_final_stats=1",
      "-timeout=25",
      "corpus",
      "-runs=5",
      "-timeout=3",
      "-max_len=10"
    )
  )
  # The sink is switched before the engine starts, so the probes wrap as
  # sancov counters do and the plan is frozen.
  expect_identical(rec$seen$sink, "libfuzzer")
  # testthat is not a script: no harness, so nothing to re-execute.
  expect_identical(rec$seen$harness, harness_path())
  expect_identical(rec$seen$wrapper, libfuzzer_wrapper_path(harness_path()))
  expect_true(dir.exists(dir))
  expect_false(isTRUE(state$in_fuzz))
})

test_that("the companion's run_input reports, writes and says so", {
  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  on.exit(counter_thaw(), add = TRUE)
  dir <- tempfile("zf-artifacts-")
  target <- function(data) {
    if (identical(data, charToRaw("zf"))) {
      stop("zufuzz test: magic input")
    }
    invisible(NULL)
  }
  fuzz(target, args = character(), engine = "libfuzzer", artifact_dir = dir)
  run_input <- rec$seen$run_input

  expect_false(run_input(charToRaw("ok")))
  expect_length(list.files(dir), 0L)

  bytes <- charToRaw("zf")
  expect_message(
    expect_true(run_input(bytes)),
    "==zufuzz== Uncaught R error"
  )
  # The name libFuzzer will give the same bytes: crash-<sha1>.
  sha1 <- digest::digest(bytes, algo = "sha1", serialize = FALSE)
  artifact <- file.path(dir, paste0("crash-", sha1))
  expect_identical(readBin(artifact, "raw", 16L), bytes)
  sidecar <- read_sidecar(artifact)
  expect_identical(sidecar$engine, "libfuzzer")
  expect_identical(sidecar$sha1, sha1)
  expect_identical(
    sidecar$extra$flags,
    c(
      paste0("-artifact_prefix=", dir, "/"),
      "-print_final_stats=1",
      "-timeout=25"
    )
  )
})

test_that("run_input honours the expected fingerprint", {
  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  on.exit(counter_thaw(), add = TRUE)
  withr::local_envvar(ZUFUZZ_EXPECT_FINGERPRINT = "not-this-one")
  dir <- tempfile("zf-artifacts-")
  fuzz(
    function(data) stop("zufuzz test: always"),
    args = character(),
    engine = "libfuzzer",
    artifact_dir = dir
  )
  # A different bug is a normal outcome, so the bridge returns rather than
  # aborting, and nothing is written.
  expect_false(rec$seen$run_input(as.raw(1)))
  expect_length(list.files(dir), 0L)
})

test_that("coverage_out reaches the companion as a writer of the run-once report", {
  # The libFuzzer sink stays attached after fuzz() returns here, so the
  # region is released first (#74).
  on.exit(clean_slate(), add = TRUE)
  classify <- function(x) {
    if (x > 0) "positive" else "negative"
  }
  instrument("classify")

  # The oracle: run-once's own report over one input.
  expected <- tempfile(fileext = ".json")
  fuzz(
    function(data) classify(1),
    args = corpus_of(as.raw(1)),
    engine = "none",
    quiet = TRUE,
    artifact_dir = tempfile(),
    coverage_out = expected
  )
  hits <- counter_hits()

  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  out <- file.path(tempfile("zf-cov-"), "nested", "coverage.json")
  fuzz(
    function(data) classify(1),
    args = character(),
    engine = "libfuzzer",
    artifact_dir = tempfile(),
    coverage_out = out
  )
  expect_true(is.function(rec$seen$coverage))
  # The companion passes the sums it kept; the region itself is libFuzzer's
  # and is zeroed before every input, so it must not be what is read.
  counter_reset()
  rec$seen$coverage(hits)

  expect_identical(
    jsonlite::read_json(out, simplifyVector = TRUE),
    jsonlite::read_json(expected, simplifyVector = TRUE)
  )
  # Renamed into place: no half-written report is left beside it.
  expect_identical(
    list.files(dirname(out), all.files = TRUE, no.. = TRUE),
    "coverage.json"
  )
})

test_that("without coverage_out the companion gets no coverage writer", {
  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  on.exit(counter_thaw(), add = TRUE)
  fuzz(
    function(data) NULL,
    args = character(),
    engine = "libfuzzer",
    artifact_dir = tempfile()
  )
  expect_true(rec$seen$called)
  expect_null(rec$seen$coverage)
})

test_that("an older companion is refused coverage_out, and used without it", {
  seen <- new.env()
  older <- function(run_input, args, harness, wrapper) {
    seen$called <- TRUE
    "returned"
  }
  local_mocked_bindings(companion_engine = function() older)
  on.exit(counter_thaw(), add = TRUE)
  dir <- tempfile("zf-artifacts-")
  expect_error(
    fuzz(
      function(data) NULL,
      args = character(),
      engine = "libfuzzer",
      artifact_dir = dir,
      coverage_out = tempfile(fileext = ".json")
    ),
    "cannot write coverage_out",
    class = "zufuzz_engine_unavailable"
  )
  # Refused before anything was written or started.
  expect_null(seen$called)
  expect_false(dir.exists(dir))

  expect_identical(
    fuzz(
      function(data) NULL,
      args = character(),
      engine = "libfuzzer",
      artifact_dir = dir
    ),
    "returned"
  )
  expect_true(seen$called)
})

test_that("coverage_out is refused where libFuzzer runs inputs elsewhere", {
  rec <- recording_engine()
  local_mocked_bindings(companion_engine = function() rec$engine)
  on.exit(counter_thaw(), add = TRUE)
  run <- function(args) {
    fuzz(
      function(data) NULL,
      args = args,
      engine = "libfuzzer",
      artifact_dir = tempfile(),
      coverage_out = tempfile(fileext = ".json")
    )
  }
  for (args in list(
    "-fork=1",
    "-jobs=2",
    "-merge=1",
    c("-fork=0", "-fork=2")
  )) {
    rec$seen$called <- NULL
    expect_error(
      run(args),
      "coverage_out cannot",
      class = "zufuzz_bad_argument"
    )
    expect_null(rec$seen$called)
  }
  # Off is off, and the last value is the one libFuzzer keeps.
  for (args in list("-fork=0", c("-jobs=4", "-jobs=0"), "-runs=10")) {
    rec$seen$called <- NULL
    expect_identical(run(args), "returned")
    expect_true(rec$seen$called)
  }
})

test_that("write_coverage() replaces an existing report", {
  on.exit(uninstrument(), add = TRUE)
  classify <- function(x) {
    if (x > 0) "positive" else "negative"
  }
  instrument("classify")
  out <- tempfile(fileext = ".json")
  writeLines("stale", out)
  n <- counter_size()
  write_coverage(out, rep(3L, n))
  report <- jsonlite::read_json(out, simplifyVector = TRUE)
  expect_true(all(report$sites$hits == 3L))
  expect_identical(report$summary$reached, report$summary$sites)
  expect_identical(
    list.files(dirname(out), pattern = "^\\.coverage-", all.files = TRUE),
    character()
  )
})

test_that("the re-exec wrapper is named by the SHA-1 of the harness path", {
  path <- "/some/where/harness.R"
  # SHA-1 of those 21 bytes, from `printf %s /some/where/harness.R | shasum`.
  expect_identical(
    libfuzzer_wrapper_path(path),
    file.path(".zufuzz", "bin", "2e389c5ba77ef4243f222d03b6b24bbf56c2aaee.sh")
  )
  expect_identical(libfuzzer_wrapper_path(NA_character_), NA_character_)
})

test_that("an installed package without the engine is refused", {
  # An older companion, or another package of that name: refused by class,
  # rather than failing later inside get(). The real lookup is exercised by
  # the companion's own suite, which installs both packages.
  expect_error(
    companion_engine("stats"),
    "does not provide",
    class = "zufuzz_engine_unavailable"
  )
})

test_that("auto resolves to none when no engine is present", {
  # No supervisor attached, which is the state this package is checked in.
  skip_if(nzchar(Sys.getenv("__AFL_SHM_ID")), "an AFL supervisor is attached")
  expect_identical(resolve_engine("auto"), "none")
})

test_that("auto notices an attached AFL supervisor", {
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
  # Discovery is by environment, which is how AFL's child protocol announces
  # itself. Stage 6 implements what happens next.
  expect_identical(resolve_engine("auto"), "afl")
})

test_that("a run prints its shape", {
  corpus <- corpus_of(as.raw(1))
  expect_output(
    fuzz(
      function(data) NULL,
      args = corpus,
      engine = "none",
      artifact_dir = tempfile()
    ),
    "zufuzz run"
  )
})

# -- campaign state comes back (#46, #72) ----------------------------------

test_that("issue #46: the caller's gctorture step comes back", {
  withr::defer(gctorture2(0L))
  for (gc in list(TRUE, 5L)) {
    gctorture2(1000L)
    with_torture(gc, NULL)
    expect_identical(gctorture2(0L), 1000L, info = format(gc))
  }
  # And off stays off.
  with_torture(5L, NULL)
  expect_identical(gctorture2(0L), 0L)
})

test_that("issue #72: a before_each that errors unwinds fuzz()'s state", {
  withr::defer(gctorture2(0L))
  had_seed <- exists(".Random.seed", envir = globalenv(), inherits = FALSE)
  saved <- if (had_seed) get(".Random.seed", envir = globalenv())
  withr::defer(
    if (had_seed) {
      assign(".Random.seed", saved, envir = globalenv())
    } else if (exists(".Random.seed", envir = globalenv(), inherits = FALSE)) {
      rm(".Random.seed", envir = globalenv())
    }
  )
  corpus <- corpus_of(as.raw(1))
  run <- function() {
    fuzz(
      function(data) NULL,
      args = corpus,
      engine = "none",
      quiet = TRUE,
      artifact_dir = tempfile(),
      before_each = function() stop("setup failed"),
      rng_seed = 1L,
      gc_torture = 5L
    )
  }

  # No seed before: none after.
  if (exists(".Random.seed", envir = globalenv(), inherits = FALSE)) {
    rm(".Random.seed", envir = globalenv())
  }
  gctorture2(1000L)
  expect_error(run(), "setup failed")
  expect_identical(gctorture2(0L), 1000L)
  expect_false(state$in_fuzz)
  expect_false(exists(".Random.seed", envir = globalenv(), inherits = FALSE))

  # A seed before: the same one after.
  set.seed(42)
  before <- get(".Random.seed", envir = globalenv())
  expect_error(run(), "setup failed")
  expect_false(state$in_fuzz)
  expect_identical(get(".Random.seed", envir = globalenv()), before)
})

# #150: the companion reads this before its first .Call, and an older zufuzz
# without it is read as 1, so the read below is the companion's own.
test_that("the companion interface is version 1, read as the companion does", {
  expect_identical(companion_api_version, 1L)
  expect_identical(
    get0(
      "companion_api_version",
      envir = asNamespace("zufuzz"),
      inherits = FALSE,
      ifnotfound = 1L
    ),
    1L
  )
  # What the companion gets from a zufuzz that predates the constant.
  expect_identical(
    get0(
      "companion_api_version",
      envir = asNamespace("stats"),
      inherits = FALSE,
      ifnotfound = 1L
    ),
    1L
  )
})
