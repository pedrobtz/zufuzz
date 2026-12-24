# bench/zutoml/: guided against unguided on zutoml under the companion
# (roadmap Stage 17). The `zutoml-*.captured.log` fixtures are real
# companion output, tools/targets/zutoml/harness.R from one seed (`a = 1`)
# for -runs=3000 with -seed=1, guided and unguided; the answers below were
# read off them by eye.
source(file.path("..", "zutoml", "lib.R"), local = TRUE)

# One campaign's row as bench/zutoml/compare.R writes it.
zrow <- function(
  arm = "guided",
  budget = "execs",
  status = 0L,
  execs = 15000,
  counters = 575,
  cov = 64,
  sites = 575,
  reached = 64,
  findings = 0,
  corpus = "one-seed",
  seed = 1L,
  reached_ids = "1 2 3",
  seconds = 50,
  instrumentation = "d1"
) {
  data.frame(
    corpus = corpus,
    budget = budget,
    arm = arm,
    seed = seed,
    status = status,
    execs = execs,
    seconds = seconds,
    counters = counters,
    cov = cov,
    sites = sites,
    reached = reached,
    findings = findings,
    reached_ids = reached_ids,
    instrumentation = instrumentation,
    budget_execs = 15000,
    budget_seconds = 60,
    stringsAsFactors = FALSE
  )
}

test_that("a guided companion log gives zutoml's counters and the last cov", {
  r <- libfuzzer_coverage(read_fixture("zutoml-guided.captured.log"))
  expect_identical(r$counters, 575)
  expect_identical(r$inited_cov, 46)
  expect_identical(r$cov, 64)
})

test_that("an unguided companion log gives the one entry counter", {
  r <- libfuzzer_coverage(read_fixture("zutoml-unguided.captured.log"))
  expect_identical(r$counters, 1)
  expect_identical(r$cov, 1)
})

test_that("a log without status lines gives NA, not zero", {
  r <- libfuzzer_coverage(c("INFO: Seed: 1", "Segmentation fault"))
  expect_identical(r$counters, NA_real_)
  expect_identical(r$cov, NA_real_)
})

test_that("a clean campaign of either arm has no problems", {
  expect_identical(campaign_problems(zrow()), character(0))
  expect_identical(
    campaign_problems(zrow(arm = "unguided", counters = 1, cov = 1)),
    character(0)
  )
  # A time budget has no execution floor.
  expect_identical(
    campaign_problems(zrow(budget = "seconds", execs = 900)),
    character(0)
  )
})

test_that("an arm that is not what it claims is a problem", {
  # Guided, but the engine saw the entry counter alone.
  expect_match(
    campaign_problems(zrow(counters = 1)),
    "loaded 1 counters, not the 575",
    all = FALSE
  )
  # Unguided, but the engine saw zutoml's sites.
  expect_match(
    campaign_problems(zrow(arm = "unguided", counters = 575, cov = 64)),
    "unguided arm loaded 575 counters",
    all = FALSE
  )
})

test_that("a guided cov that is not the replay's reach is a problem", {
  expect_match(
    campaign_problems(zrow(cov = 66, reached = 64)),
    "cov: 66 is not the 64 sites",
    all = FALSE
  )
  # After a finding libFuzzer stops, and the crashing input is not in the
  # corpus the replay reads: no such check.
  expect_identical(
    campaign_problems(zrow(cov = 66, reached = 64, findings = 1, status = 77L)),
    character(0)
  )
})

test_that("a campaign short of its execution budget, or that died, is a problem", {
  expect_match(
    campaign_problems(zrow(execs = 14000)),
    "14000 of its 15000 executions",
    all = FALSE
  )
  expect_match(
    campaign_problems(zrow(status = 1L)),
    "status 1 with no finding",
    all = FALSE
  )
  # NA is a problem, never a pass.
  expect_match(
    campaign_problems(zrow(execs = NA)),
    "no execution count",
    all = FALSE
  )
})

test_that("the summary is per corpus, budget and arm", {
  runs <- rbind(
    zrow(seed = 1L, reached = 64),
    zrow(seed = 2L, reached = 66),
    zrow(seed = 3L, reached = 65),
    zrow(arm = "unguided", seed = 1L, reached = 46, counters = 1, cov = 1),
    zrow(arm = "unguided", seed = 2L, reached = 47, counters = 1, cov = 1),
    zrow(arm = "unguided", seed = 3L, reached = 46, counters = 1, cov = 1)
  )
  s <- summarise_coverage(runs)
  expect_identical(nrow(s), 2L)
  g <- s[s$arm == "guided", ]
  expect_identical(g$runs, 3L)
  expect_identical(g$reached_median, 65)
  expect_identical(g$reached_min, 64)
  expect_identical(g$reached_max, 66)
  u <- s[s$arm == "unguided", ]
  expect_identical(u$reached_median, 46)
})

test_that("A12 is the chance a guided run reaches more, ties half", {
  runs <- rbind(
    zrow(seed = 1L, reached = 3),
    zrow(seed = 2L, reached = 3),
    zrow(arm = "unguided", seed = 1L, reached = 1, counters = 1, cov = 1),
    zrow(arm = "unguided", seed = 2L, reached = 3, counters = 1, cov = 1)
  )
  cmp <- compare_coverage(runs)
  # (3 > 1) + (3 == 3) / 2, twice, over four pairs.
  expect_identical(cmp$a12, 0.75)
  expect_identical(cmp$guided_median, 3)
  expect_identical(cmp$unguided_median, 2)
})

test_that("identical arms compare as a tie, with no evidence either way", {
  runs <- rbind(
    zrow(seed = 1L, reached = 69),
    zrow(seed = 2L, reached = 69),
    zrow(arm = "unguided", seed = 1L, reached = 69, counters = 1, cov = 1),
    zrow(arm = "unguided", seed = 2L, reached = 69, counters = 1, cov = 1)
  )
  cmp <- compare_coverage(runs)
  expect_identical(cmp$a12, 0.5)
  expect_true(is.na(cmp$p_mw) || cmp$p_mw >= 0.5)
})

test_that("the site gap names the sites one arm reached and the other never did", {
  runs <- rbind(
    zrow(seed = 1L, reached_ids = "1 2 3"),
    zrow(seed = 2L, reached_ids = "1 2"),
    zrow(arm = "unguided", seed = 1L, reached_ids = "1 4", counters = 1),
    zrow(arm = "unguided", seed = 2L, reached_ids = "", counters = 1)
  )
  labels <- data.frame(
    id = 1:4,
    label = c("f@entry@", "f@if_true@2", "g@entry@", "h@entry@")
  )
  gap <- site_gap(runs, labels)
  expect_identical(gap$only_guided, 2L)
  expect_identical(gap$only_unguided, 1L)
  expect_identical(gap$only_guided_sites, "f@if_true@2; g@entry@")
  expect_identical(gap$only_unguided_sites, "h@entry@")
})

test_that("runs measured under different instrumentation are refused", {
  runs <- rbind(zrow(), zrow(seed = 2L, instrumentation = "d2"))
  expect_error(summarise_coverage(runs), class = "bench_mixed_instrumentation")
})

test_that("every published number is a metric with a stated spread", {
  runs <- rbind(
    zrow(seed = 1L, reached = 64),
    zrow(arm = "unguided", seed = 1L, reached = 46, counters = 1, cov = 1)
  )
  m <- coverage_metrics(runs)
  expect_true("one-seed/execs/guided/reached_median" %in% m$metric)
  expect_true("one-seed/execs/a12" %in% m$metric)
  expect_identical(
    m$value[m$metric == "one-seed/execs/unguided/reached_median"],
    46
  )
  tol <- c(reached = 2, exec_per_sec = 0.3, a12 = 0.15)
  for (metric in m$metric) {
    expect_false(is.na(tolerance_for(metric, tol)), info = metric)
  }
})

test_that("a comparison missing a predeclared seed in any cell is refused", {
  full <- rbind(
    zrow(seed = 1L),
    zrow(seed = 2L),
    zrow(arm = "unguided", seed = 1L, counters = 1),
    zrow(arm = "unguided", seed = 2L, counters = 1)
  )
  expect_identical(check_complete(full, 1:2), invisible(full))
  expect_error(
    check_complete(full[-4L, ], 1:2),
    "one-seed/execs/unguided lacks seed 2",
    class = "bench_incomplete"
  )
  # A seed run twice is as wrong as one missing.
  expect_error(
    check_complete(rbind(full, zrow(seed = 2L)), 1:2),
    "one-seed/execs/guided has 3 runs",
    class = "bench_incomplete"
  )
  # Rows with problems do not count.
  bad <- full
  bad$problems <- c("", "", "", "short")
  expect_error(check_complete(bad, 1:2), "problems", class = "bench_incomplete")
})
