# The reproduction check: the stage's exit criterion is that a second run
# of each script gives the published numbers within the stated spread.

spread_case <- function(...) {
  data.frame(..., stringsAsFactors = FALSE)
}

test_that("a relative tolerance accepts inside it and refuses outside", {
  first <- spread_case(metric = "rate", value = 100)
  tol <- c(rate = 0.2)
  expect_true(
    within_spread(first, spread_case(metric = "rate", value = 119), tol)$ok
  )
  expect_true(
    within_spread(first, spread_case(metric = "rate", value = 120), tol)$ok
  )
  expect_false(
    within_spread(first, spread_case(metric = "rate", value = 121), tol)$ok
  )
  expect_false(
    within_spread(first, spread_case(metric = "rate", value = 79), tol)$ok
  )
})

test_that("an absolute tolerance is used for counts", {
  first <- spread_case(metric = "solved", value = 28)
  tol <- c(solved = 2)
  ok <- function(v) {
    within_spread(
      first,
      spread_case(metric = "solved", value = v),
      tol,
      absolute = "solved"
    )$ok
  }
  expect_true(ok(30))
  expect_true(ok(26))
  expect_false(ok(25))
  expect_false(ok(31))
})

test_that("Inf matches only Inf", {
  first <- spread_case(metric = "m", value = Inf)
  tol <- c(m = 0.5)
  expect_true(
    within_spread(first, spread_case(metric = "m", value = Inf), tol)$ok
  )
  expect_false(
    within_spread(first, spread_case(metric = "m", value = 1e9), tol)$ok
  )
  expect_false(
    within_spread(
      spread_case(metric = "m", value = 1e9),
      spread_case(metric = "m", value = Inf),
      tol
    )$ok
  )
})

test_that("a metric missing from the second run fails, and one with no tolerance is refused", {
  first <- spread_case(metric = c("a", "b"), value = c(1, 2))
  second <- spread_case(metric = "a", value = 1)
  res <- within_spread(first, second, c(a = 0.1, b = 0.1))
  expect_identical(res$ok, c(TRUE, FALSE))
  expect_error(
    within_spread(first, first, c(a = 0.1)),
    class = "bench_no_tolerance"
  )
})

test_that("the tolerance a metric uses is chosen by its family", {
  tol <- c(solved = 2, median_execs = 0.1, exec_per_sec = 0.25)
  expect_identical(
    tolerance_for("libfuzzer/guided/solved_execs", tol),
    "solved"
  )
  expect_identical(
    tolerance_for("afl/guided/median_execs", tol),
    "median_execs"
  )
  expect_identical(
    tolerance_for("afl/branchy/guided/exec_per_sec", tol),
    "exec_per_sec"
  )
  expect_identical(tolerance_for("nothing/like/this", tol), NA_character_)
})
