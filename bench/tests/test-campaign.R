# How bench/lib.R starts an AFL++ campaign and decides it was solved.
# Neither needs an engine: the arguments are a value, and a finding is the
# sidecar zufuzz writes next to the artifact.

test_that("every AFL++ campaign carries an explicit per-input timeout", {
  # Without -t, afl-fuzz derives the timeout from its dry run: 20 ms after
  # a 1 ms dry run, while an R child that byte-compiles an instrumented
  # closure takes 20 ms or more on every input (bench.yaml run 51535463462:
  # 2992 of 3001 executions timed out, and the guided arm never moved).
  a <- afl_args(
    corpus = "in",
    out = "out",
    seed = 3,
    runs = 20000,
    seconds = 600,
    timeout_ms = 1000,
    target = c("Rscript", "--vanilla", "h.R")
  )
  target_at <- match("--", a)
  expect_false(is.na(target_at))
  flags <- a[seq_len(target_at - 1L)]
  expect_identical(flags[[match("-t", flags) + 1L]], "1000")
  expect_identical(flags[[match("-s", flags) + 1L]], "3")
  expect_identical(flags[[match("-E", flags) + 1L]], "20000")
  expect_identical(flags[[match("-V", flags) + 1L]], "600")
  expect_identical(a[-seq_len(target_at)], c("Rscript", "--vanilla", "h.R"))
  # No budget, no flag; a large budget is never written in scientific form.
  b <- afl_args("in", "out", 1, NULL, NULL, 1000, "t")
  expect_false(any(c("-E", "-V") %in% b))
  expect_identical(b[[match("-t", b) + 1L]], "1000")
  c2 <- afl_args("in", "out", 1, 1e6, NULL, 1000, "t")
  expect_identical(c2[[match("-E", c2) + 1L]], "1000000")
})

test_that("the configured AFL++ timeout is a whole number of milliseconds", {
  source(file.path("..", "config.R"), local = TRUE)
  t <- bench_config$afl_timeout_ms
  expect_true(is.numeric(t) && length(t) == 1L && t == round(t) && t > 20)
})

write_sidecar <- function(dir, name, message) {
  dir.create(dir, showWarnings = FALSE, recursive = TRUE)
  writeBin(as.raw(1:4), file.path(dir, name))
  jsonlite::write_json(
    list(
      schema = 3L,
      kind = "crash",
      condition = list(classes = c("simpleError", "error"), message = message)
    ),
    file.path(dir, paste0(name, ".json")),
    auto_unbox = TRUE
  )
}

test_that("a campaign is solved only by the planted finding", {
  dir <- withr::local_tempdir()
  expect_false(bench_reached(file.path(dir, "none")))
  write_sidecar(dir, "crash-aaaa", "missing value where TRUE/FALSE needed")
  expect_false(bench_reached(dir))
  write_sidecar(dir, "crash-bbbb", "zufuzz bench: reached the nested prefix")
  expect_true(bench_reached(dir))
})

test_that("a sidecar with no condition is not a solve", {
  dir <- withr::local_tempdir()
  writeLines(
    "{\"schema\": 3, \"kind\": \"crash\"}",
    file.path(dir, "crash-c.json")
  )
  writeLines("not json", file.path(dir, "crash-d.json"))
  expect_false(bench_reached(dir))
})

test_that("each guided budget's executions fit in its wall time", {
  # run_verdicts() counts a run that stops unsolved short of the execution
  # budget as censored, so an execution budget the guided arm cannot reach
  # in the wall-time budget leaves no equal-attempt verdict at all. The
  # guided arm's rate is the calibration's (bench/config.R), with a fifth
  # held back for start-up and for slower inputs later in a campaign.
  source(file.path("..", "config.R"), local = TRUE)
  for (engine in names(bench_config$guided)) {
    b <- bench_config$guided[[engine]]
    rate <- bench_config$calibrated_exec_per_sec[[engine]]
    expect_true(
      is.numeric(rate) && length(rate) == 1L && rate > 0,
      info = engine
    )
    expect_lte(b$execs, 0.8 * rate * b$seconds, label = engine)
  }
})
