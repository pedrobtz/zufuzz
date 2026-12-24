# What bench/gate-b-packages.R decides from its own TSV line, and the
# defect gate-b.yaml plants to show the differential can fail (#64).

test_that("a Gate B line is read back field by field", {
  row <- gate_b_row("withr\t140\t1004\t28\t3\t0\t1.20\t1.35\t812")
  expect_identical(row$package, "withr")
  expect_identical(row$topics, 28L)
  expect_identical(row$unstable, 3L)
  expect_identical(row$mismatches, 0L)
  expect_identical(row$reached, 812L)
  # No topics: the script prints NA for what it could not count.
  empty <- gate_b_row("pkg\tNA\tNA\t0\tNA\tNA\tNA\tNA\tNA")
  expect_identical(empty$topics, 0L)
  expect_identical(empty$mismatches, NA_integer_)
})

test_that("the verdict needs compared topics, reached sites and the expected outcome", {
  ok <- gate_b_row("withr\t140\t1004\t28\t3\t0\t1.2\t1.3\t812")
  expect_identical(gate_b_verdict(ok, "same"), character(0))
  expect_match(gate_b_verdict(ok, "different"), "no difference")

  differs <- gate_b_row("withr\t140\t1004\t28\t3\t2\t1.2\t1.3\t812")
  expect_match(gate_b_verdict(differs, "same"), "2 of 25")
  expect_identical(gate_b_verdict(differs, "different"), character(0))

  # Nothing compared, or nothing instrumented ran: no answer either way.
  none <- gate_b_row("pkg\tNA\tNA\t0\tNA\tNA\tNA\tNA\tNA")
  expect_match(gate_b_verdict(none, "same"), "no documented examples")
  all_unstable <- gate_b_row("pkg\t5\t20\t3\t3\t0\t1\t1\t9")
  expect_match(gate_b_verdict(all_unstable, "same"), "reproducible")
  unreached <- gate_b_row("pkg\t5\t20\t3\t0\t0\t1\t1\t0")
  expect_match(gate_b_verdict(unreached, "same"), "no instrumented site")
  expect_error(gate_b_verdict(ok, "maybe"), class = "bench_usage")
})

test_that("the planted defect hides the value and changes nothing else", {
  f <- function(x) {
    if (x) "yes" else "no"
  }
  g <- make_invisible(f)
  expect_identical(formals(g), formals(f))
  expect_identical(environment(g), environment(f))
  expect_identical(g(TRUE), f(TRUE))
  expect_identical(withVisible(f(TRUE))$visible, TRUE)
  expect_identical(withVisible(g(TRUE))$visible, FALSE)
  # What the differential sees: an auto-printed call prints nothing.
  expect_identical(
    capture.output(print(withVisible(f(FALSE))$value)),
    "[1] \"no\""
  )
  expect_identical(
    utils::capture.output(withVisible(g(FALSE))$visible),
    "[1] FALSE"
  )
})
