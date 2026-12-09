# Helpers for the planner and transformer tests (see helper-launch.R for
# why they live here).

# paste0() recycles a zero-length argument to "", so an empty plan would
# render as "@" rather than as nothing. Guard it, or "no sites" and "one
# nameless site" become indistinguishable in every expectation below.
label <- function(kind, path) {
  if (!length(kind)) {
    return(character(0))
  }
  paste0(kind, "@", path)
}

sites_of <- function(fn) {
  p <- plan_function(fn)
  label(p$sites$kind, p$sites$path)
}

cmps_of <- function(fn) {
  p <- plan_function(fn)
  label(p$comparisons$fun, p$comparisons$path)
}

skips_of <- function(fn) {
  plan_function(fn)$skips$reason
}

instrumented_copy <- function(fn, sites = 512L) {
  counter_thaw()
  counter_alloc(sites)
  counter_reset()
  transform_function(fn, plan_function(fn, "f"), 0L)
}

# Value *and* visibility: R programs observe both, and `{ }` wrapping is
# exactly where visibility is easy to lose.
expect_same <- function(original, instrumented, ...) {
  a <- withVisible(original(...))
  b <- withVisible(instrumented(...))
  expect_identical(b$value, a$value)
  expect_identical(b$visible, a$visible)
}

teardown_counters <- function() {
  counter_thaw()
  counter_alloc(0)
}
