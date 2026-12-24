# Reading what the engines report. The `*.hand*` fixtures are written from
# the engines' sources (libFuzzer's FuzzerLoop.cpp and FuzzerDriver.cpp,
# AFL++'s describe_op() and write_stats_file()); the `*.captured*` ones are
# real output, captured by bench.yaml and checked against the same answers.

test_that("a libFuzzer finding gives the executions at the finding", {
  r <- parse_libfuzzer_log(read_fixture("libfuzzer-finding.hand.log"))
  expect_identical(r$execs, 26217)
  expect_identical(r$exec_per_sec, 4369)
  expect_identical(r$peak_rss_mb, 91)
  expect_identical(r$rss_mb, c(88, 89, 90))
  expect_identical(r$status_execs, c(2, 1024, 3110))
  expect_true(r$deadly)
  expect_identical(r$seed, 7)
})

test_that("a libFuzzer run to its budget gives the budget and its RSS series", {
  r <- parse_libfuzzer_log(read_fixture("libfuzzer-budget.hand.log"))
  expect_identical(r$execs, 200000)
  expect_identical(r$done_runs, 200000)
  expect_identical(r$rss_mb, c(88, 92, 95, 95))
  expect_false(r$deadly)
})

test_that("a log with no final statistics gives NA, not zero", {
  r <- parse_libfuzzer_log(c("INFO: Seed: 1", "Segmentation fault"))
  expect_identical(r$execs, NA_real_)
  expect_identical(r$rss_mb, numeric(0))
})

test_that("an AFL++ crash name gives its time and executions", {
  name <- "id:000000,sig:06,src:000003,time:41234,execs:51234,op:havoc,rep:2"
  r <- parse_afl_crash_name(name)
  expect_identical(r$time_ms, 41234)
  expect_identical(r$execs, 51234)
  # Several names: the earliest finding, by executions.
  r2 <- parse_afl_crash_name(c(
    "id:000001,sig:06,src:000004,time:52000,execs:60000,op:havoc,rep:4",
    name
  ))
  expect_identical(r2$execs, 51234)
  expect_identical(parse_afl_crash_name("README.txt")$execs, NA_real_)
})

test_that("fuzzer_stats is read as named numbers, the version as text", {
  s <- read_afl_stats(fixture("afl-fuzzer_stats.hand"))
  expect_identical(s$execs_done, 51234)
  expect_identical(s$execs_per_sec, 853.9)
  expect_identical(s$peak_rss_mb, 97)
  expect_identical(s$afl_version, "++4.09c")
  expect_null(read_afl_stats(fixture("no-such-file")))
})

# Real output: bench.yaml run 51531595525 (companion at COMPANION_REF,
# Ubuntu, R 4.6.2), the nested harness, seed 2 guided and seed 1 unguided.
test_that("a captured libFuzzer finding reads as the hand-written one does", {
  r <- parse_libfuzzer_log(read_fixture("libfuzzer-finding.captured.log"))
  expect_identical(r$execs, 11522)
  expect_identical(r$exec_per_sec, 11522)
  expect_identical(r$peak_rss_mb, 99)
  expect_identical(r$status_execs[[1L]], 2)
  expect_identical(length(r$rss_mb), 9L)
  expect_true(r$deadly)
  expect_identical(r$seed, 2)
  expect_identical(r$done_runs, NA_real_)
})

test_that("a captured libFuzzer run to its time budget gives its runs", {
  r <- parse_libfuzzer_log(read_fixture("libfuzzer-budget.captured.log"))
  expect_identical(r$execs, 5047611)
  expect_identical(r$done_runs, 5047611)
  expect_identical(r$exec_per_sec, 41715)
  expect_identical(tail(r$status_execs, 1L), 5047611)
  expect_false(r$deadly)
  expect_identical(r$seed, 1)
})
