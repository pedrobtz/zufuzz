# bench/analyse.R end to end, on results laid out as bench.yaml's jobs
# write them: metrics.csv carries the numbers the summary computes, and
# --compare passes a run against itself and fails a run moved outside the
# stated spread.

analyse <- function(...) {
  processx::run(
    file.path(R.home("bin"), "Rscript"),
    c("--vanilla", normalizePath(file.path("..", "analyse.R")), ...),
    error_on_status = FALSE
  )
}

fake_results <- function(dir, guided_execs = c(26217, 40000, 65000)) {
  for (e in c("libfuzzer", "afl")) {
    sub <- file.path(dir, paste0("guided-", e))
    dir.create(sub, recursive = TRUE)
    runs <- data.frame(
      engine = e,
      arm = rep(c("guided", "unguided"), each = 3),
      seed = rep(1:3, 2),
      solved = rep(c(TRUE, FALSE), each = 3),
      execs = c(guided_execs, 9e5, 9e5, 9e5),
      seconds = c(5, 8, 12, 61, 61, 61),
      status = rep(c(77L, 0L), each = 3),
      budget_execs = 2e5,
      budget_seconds = 60,
      peak_rss_mb = 90
    )
    utils::write.csv(runs, file.path(sub, "runs.csv"), row.names = FALSE)
    eng <- data.frame(
      engine = e,
      harness = "empty",
      arm = "instrumented",
      execs = 1e5,
      seconds = 10,
      exec_per_sec = 1e4,
      engine_exec_per_sec = 1e4,
      peak_rss_mb = 90,
      status = 0L,
      solved = FALSE
    )
    sub <- file.path(dir, paste0("engines-", e))
    dir.create(sub)
    utils::write.csv(eng, file.path(sub, "engines.csv"), row.names = FALSE)
    # Start-up growth in the first minute, then 1 MB.
    t <- seq(10, 120, by = 10)
    rss <- data.frame(
      engine = e,
      seconds = t,
      rss_mb = c(80, 85, rep(90, 7), 91, 91, 91)
    )
    utils::write.csv(rss, file.path(sub, "rss.csv"), row.names = FALSE)
  }
  dir
}

test_that("metrics.csv carries the summary's numbers", {
  dir <- fake_results(withr::local_tempdir())
  res <- analyse(dir)
  expect_identical(res$status, 0L, info = res$stderr)
  m <- utils::read.csv(file.path(dir, "metrics.csv"), stringsAsFactors = FALSE)
  value <- function(name) m$value[m$metric == name]
  expect_identical(value("libfuzzer/guided/solved_execs"), 3)
  expect_identical(value("libfuzzer/guided/median_execs"), 40000)
  expect_identical(value("afl/unguided/solved_execs"), 0)
  expect_identical(value("afl/unguided/median_execs"), Inf)
  expect_identical(value("afl/empty/instrumented/exec_per_sec"), 1e4)
  # First sample at or after 60 s is 90 MB, the last 91; the first
  # minute's start-up growth is not counted.
  expect_identical(value("libfuzzer/rss_growth"), 1)
})

test_that("--compare passes a run against itself and fails one outside the spread", {
  a <- fake_results(file.path(withr::local_tempdir(), "a"))
  expect_identical(analyse(a)$status, 0L)
  same <- analyse(paste0("--compare=", a, ",", a))
  expect_identical(same$status, 0L, info = same$stdout)
  expect_match(same$stdout, "within the stated spread")

  # The guided median moves from 40 000 to 48 000 executions: 20 %, past
  # the stated 10 %.
  b <- fake_results(
    file.path(withr::local_tempdir(), "b"),
    c(26217, 48000, 65000)
  )
  expect_identical(analyse(b)$status, 0L)
  moved <- analyse(paste0("--compare=", a, ",", b))
  expect_identical(moved$status, 1L)
  expect_match(
    moved$stdout,
    "libfuzzer/guided/median_execs | 40 000 | 48 000",
    fixed = TRUE
  )
})
