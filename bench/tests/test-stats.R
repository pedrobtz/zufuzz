# The statistics bench/analyse.R publishes. Each has a second opinion: a
# closed form, base R's own test, or a count done by hand.

test_that("a12 is the probability the first arm needs less, ties halved", {
  expect_identical(a12(c(1, 2, 3), c(4, 5, 6)), 1)
  expect_identical(a12(c(4, 5, 6), c(1, 2, 3)), 0)
  expect_identical(a12(c(1, 1), c(1, 1)), 0.5)
  # One pair of four is a tie, two are wins: (2 + 0.5) / 4.
  expect_identical(a12(c(1, 3), c(2, 3)), 0.625)
})

test_that("a12 agrees with wilcox.test's W, including ties and Inf", {
  withr::local_seed(12)
  for (i in 1:50) {
    x <- sample(c(1:20, Inf), sample(5:30, 1), replace = TRUE)
    y <- sample(c(1:20, Inf), sample(5:30, 1), replace = TRUE)
    w <- suppressWarnings(stats::wilcox.test(x, y, exact = FALSE))$statistic
    expect_equal(a12(x, y), 1 - unname(w) / (length(x) * length(y)))
  }
})

test_that("the median over all runs counts an unsolved run as past the budget", {
  # Design section 14: time to finding over all runs, not only successful
  # ones.
  expect_identical(median_all(c(10, 20, 30), c(TRUE, TRUE, TRUE)), 20)
  expect_identical(median_all(c(10, 20, 30), c(TRUE, TRUE, FALSE)), 20)
  expect_identical(median_all(c(10, 20, 30), c(TRUE, FALSE, FALSE)), Inf)
  # Even counts: the mean of the middle two, Inf when either is unsolved.
  expect_identical(median_all(c(10, 20, 30, 40), rep(TRUE, 4)), 25)
  expect_identical(
    median_all(c(10, 20, 30, 40), c(TRUE, TRUE, FALSE, FALSE)),
    Inf
  )
  expect_identical(
    median_all(c(10, 20, 30, 40), c(TRUE, TRUE, TRUE, FALSE)),
    25
  )
})

test_that("a run's verdicts are read at each budget separately", {
  runs <- data.frame(
    solved = c(TRUE, TRUE, TRUE, FALSE, FALSE),
    execs = c(100, 250, 100, 300, 150),
    seconds = c(5, 5, 50, 60, 60)
  )
  v <- run_verdicts(runs, budget_execs = 200, budget_seconds = 30)
  # Run 3 solved past the time budget, but at 100 executions: it counts at
  # equal attempts and not at equal wall time.
  expect_identical(v$by_execs, c(TRUE, FALSE, TRUE, FALSE, FALSE))
  expect_identical(v$by_seconds, c(TRUE, TRUE, FALSE, FALSE, FALSE))
  # Run 5 stopped unsolved before it had used the execution budget: its
  # equal-attempt verdict is unknown, and says so.
  expect_identical(v$censored_execs, c(FALSE, FALSE, FALSE, FALSE, TRUE))
})

test_that("a one-sided Fisher test on solved counts matches the hypergeometric", {
  # 25 of 30 against 3 of 30, guided better: P(X >= 25) for X the guided
  # arm's solved count under the hypergeometric with 28 solved in 60.
  expected <- stats::phyper(24, 28, 32, 30, lower.tail = FALSE)
  expect_equal(fisher_greater(25, 30, 3, 30), expected)
  expect_equal(fisher_greater(0, 30, 0, 30), 1)
})

test_that("summarise_arms gives one row per engine and arm", {
  runs <- data.frame(
    engine = rep(c("libfuzzer", "afl"), each = 4),
    arm = rep(rep(c("guided", "unguided"), each = 2), 2),
    seed = rep(1:2, 4),
    solved = c(TRUE, TRUE, FALSE, FALSE, TRUE, FALSE, FALSE, FALSE),
    execs = c(10, 20, 500, 500, 30, 400, 400, 400),
    seconds = c(1, 2, 60, 60, 3, 60, 60, 60),
    budget_execs = 100,
    budget_seconds = 30
  )
  s <- summarise_arms(runs)
  expect_identical(nrow(s), 4L)
  lf <- s[s$engine == "libfuzzer" & s$arm == "guided", ]
  expect_identical(lf$runs, 2L)
  expect_identical(lf$solved_execs, 2L)
  expect_identical(lf$median_execs, 15)
  af <- s[s$engine == "afl" & s$arm == "guided", ]
  expect_identical(af$solved_execs, 1L)
  expect_identical(af$median_execs, Inf)
})

test_that("summarise_arms counts AFL++ timeouts, and NA where none are known", {
  runs <- data.frame(
    engine = rep(c("libfuzzer", "afl"), each = 2),
    arm = "guided",
    seed = rep(1:2, 2),
    solved = TRUE,
    execs = c(10, 20, 30, 40),
    seconds = 1,
    budget_execs = 100,
    budget_seconds = 30,
    timeouts = c(NA, NA, 0, 3)
  )
  s <- summarise_arms(runs)
  expect_identical(s$timeouts[s$engine == "afl"], 3)
  expect_identical(s$timeouts[s$engine == "libfuzzer"], NA_real_)
  # Results written before the column existed still summarise.
  runs$timeouts <- NULL
  expect_identical(summarise_arms(runs)$timeouts, c(NA_real_, NA_real_))
})
