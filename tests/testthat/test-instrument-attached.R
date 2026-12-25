# The copies of a namespace's closures that live outside it (#135, #138).
#
# library() copies each export into package:<name>, and loading registers
# each S3 method on another package's generic in that generic's table, as a
# promise the first dispatch forces. instrument_package() rebinds each copy
# that is still the closure it replaced, as trace() and assignInNamespace()
# do, and uninstrument() puts back each copy that still holds the
# instrumented closure. The oracle throughout is identical() against the
# closure the namespace held before instrumenting, and the counters.

test_that("issue #135: an unqualified call after library() is counted", {
  ns <- local_zfattach()
  instrument_package("zfattach")

  expect_identical(classify(1), "pos")
  expect_identical(hits_of("zfattach:::classify"), 1L)
  # The qualified call reaches the same closure, and counts again.
  expect_identical(zfattach::classify(-1), "neg")
  expect_identical(hits_of("zfattach:::classify"), 2L)
  expect_identical(
    get("classify", envir = as.environment("package:zfattach")),
    get("classify", envir = ns)
  )
  expect_false(any(grepl("package:zfattach", instrumentation_report()$aliases)))
})

test_that("issue #135: after uninstrument, both bindings are the original and locked", {
  ns <- local_zfattach()
  pe <- as.environment("package:zfattach")
  original <- get("classify", envir = ns)
  instrument_package("zfattach")
  expect_false(identical(get("classify", envir = pe), original))

  uninstrument()
  expect_identical(get("classify", envir = ns), original)
  expect_identical(get("classify", envir = pe), original)
  expect_true(bindingIsLocked("classify", ns))
  expect_true(bindingIsLocked("classify", pe))
})

test_that("issue #135: attaching after instrumenting, then uninstrumenting, restores the original", {
  ns <- local_zfattach(attach = FALSE)
  original <- get("classify", envir = ns)
  instrument_package("zfattach")
  # library() now copies the instrumented closure.
  pe <- attach_zfattach()
  expect_identical(get("classify", envir = pe), get("classify", envir = ns))

  uninstrument()
  expect_identical(get("classify", envir = pe), original)
  expect_true(bindingIsLocked("classify", pe))
})

test_that("issue #135: a stale attached copy cannot write another plan's counters", {
  ns <- local_zfattach(attach = FALSE)
  instrument_package("zfattach")
  attach_zfattach()
  uninstrument()

  # A new plan reuses ids from 0. The copy library() took while classify()
  # was instrumented would write them if uninstrument() had left it.
  other <- function(x) {
    if (x) "a" else "b"
  }
  instrument("other")
  before <- counter_hits()
  expect_identical(classify(1), "pos")
  expect_identical(counter_hits(), before)
})

test_that("issue #135: detaching in between does not error, and re-attaching is restored", {
  ns <- local_zfattach()
  original <- get("classify", envir = ns)
  instrument_package("zfattach")
  detach_zfattach()
  expect_no_error(uninstrument())
  expect_identical(get("classify", envir = ns), original)

  # Detached, then attached again while instrumented: the new package env
  # holds the instrumented copy, and uninstrument() still finds it.
  instrument_package("zfattach")
  detach_zfattach()
  pe <- attach_zfattach()
  expect_identical(classify(1), "pos")
  expect_identical(hits_of("zfattach:::classify"), 1L)
  uninstrument()
  expect_identical(get("classify", envir = pe), original)
})

# Fails the namespace replacement of one binding, as #45's test fails a
# transform, after everything before it in the plan was replaced.
fail_replacing <- function(binding, code) {
  real <- replace_binding
  local_mocked_bindings(
    replace_binding = function(env, name, value) {
      if (identical(name, binding) && isNamespace(env)) {
        stop("mock replace failure")
      }
      real(env, name, value)
    }
  )
  expect_error(code, "mock replace failure")
}

test_that("issue #135: a partial failure rolls the attached bindings back", {
  ns <- local_zfattach()
  pe <- as.environment("package:zfattach")
  original <- get("classify", envir = ns)
  instrument("zfattach:::label")

  # The plan replaces functions in name order, so classify() and its
  # attached copy are replaced, then print.zfattach_obj fails: both must
  # hold the original again.
  fail_replacing(
    "print.zfattach_obj",
    instrument("zfattach:::classify", "zfattach:::print.zfattach_obj")
  )
  expect_identical(get("classify", envir = ns), original)
  expect_identical(get("classify", envir = pe), original)
  expect_true(bindingIsLocked("classify", pe))
  expect_identical(
    unname(instrumentation_report()$functions),
    "zfattach:::label"
  )

  # Re-instrumenting re-replaces an instrumented copy: a failure then puts
  # back the previous call's copy, in both places.
  instrument("zfattach:::classify")
  first <- get("classify", envir = ns)
  expect_identical(get("classify", envir = pe), first)
  fail_replacing(
    "print.zfattach_obj",
    instrument("zfattach:::print.zfattach_obj")
  )
  expect_identical(get("classify", envir = ns), first)
  expect_identical(get("classify", envir = pe), first)

  uninstrument()
  expect_identical(get("classify", envir = pe), original)
})

test_that("issue #135: an attached binding the user reassigned is left alone and reported", {
  ns <- local_zfattach()
  pe <- as.environment("package:zfattach")
  mine <- function(x) "mine"
  unlockBinding("classify", pe)
  assign("classify", mine, envir = pe)
  lockBinding("classify", pe)

  report <- instrument_package("zfattach")
  expect_identical(get("classify", envir = pe), mine)
  expect_true(any(grepl(
    "package:zfattach.*classify\\(\\).*not the namespace's",
    report$aliases
  )))

  uninstrument()
  expect_identical(get("classify", envir = pe), mine)
})

test_that("issue #135: a copy of the original on the search path is reported", {
  ns <- local_zfattach(attach = FALSE)
  copy <- list(classify = get("classify", envir = ns))
  attach(copy, name = "zfattach_copy", warn.conflicts = FALSE)
  withr::defer(detach("zfattach_copy", character.only = TRUE))

  report <- instrument_package("zfattach")
  expect_true(any(grepl(
    "zfattach_copy holds an uninstrumented classify()",
    report$aliases,
    fixed = TRUE
  )))
})

test_that("issue #138: an S3 method dispatched before instrumenting is counted", {
  obj <- structure(1, class = "zfattach_obj")
  for (dispatched_before in c(FALSE, TRUE)) {
    ns <- local_zfattach(attach = FALSE)
    original <- get("print.zfattach_obj", envir = ns)
    if (dispatched_before) {
      expect_output(print(obj), "zfattach_obj")
    }
    instrument_package("zfattach")
    expect_output(print(obj), "zfattach_obj")
    expect_identical(hits_of("zfattach:::print.zfattach_obj"), 1L)

    uninstrument()
    expect_identical(zfattach_s3_entry(), original)
    # Unload before the next round, so its load registers afresh.
    clean_slate()
    unloadNamespace("zfattach")
  }
})

test_that("issue #153: a namespace loaded again is instrumented afresh", {
  local_zfattach(attach = FALSE)
  instrument_package("zfattach")
  unloadNamespace("zfattach")
  ns <- loadNamespace("zfattach", lib.loc = zfattach_lib())
  report <- instrument_package("zfattach")
  expect_gt(report$n_sites, 0L)
  # The live namespace holds the probes the report counts.
  counter_reset()
  expect_identical(zfattach::classify(1), "pos")
  expect_identical(hits_of("zfattach:::classify"), 1L)
})
