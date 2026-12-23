# Helpers for test-compare.R (Stage 9, design section 5). They live here,
# not at the top of that file, so devtools::test(shuffle = TRUE) defines them
# before any test runs.

# The hints an expression gives, each as list(kind, site, a, b), with the
# recorder installed for exactly that evaluation.
hints_of <- function(fn, ...) {
  inst <- instrumented_copy(fn)
  .Call(C_zufuzz_cmp_record, TRUE)
  on.exit(.Call(C_zufuzz_cmp_record, FALSE), add = TRUE)
  try(inst(...), silent = TRUE)
  out <- .Call(C_zufuzz_cmp_record, FALSE)
  on.exit()
  lapply(out, function(h) {
    list(kind = h[[1L]], site = h[[2L]], a = h[[3L]], b = h[[4L]])
  })
}

bytes <- function(kind, site, a, b) {
  list(
    kind = cmp_kinds[[kind]],
    site = as.integer(site),
    a = if (is.raw(a)) a else charToRaw(a),
    b = if (is.raw(b)) b else charToRaw(b)
  )
}

int_hint <- function(site, a, b) {
  le <- function(x) writeBin(as.integer(c(x, if (x < 0) -1L else 0L)), raw())
  list(kind = cmp_kinds[["int"]], site = as.integer(site), a = le(a), b = le(b))
}

# Everything a call observably does: its value and visibility, or its
# error, and every warning and message on the way, each with its class,
# message and call as text.
observe <- function(f, ...) {
  conds <- list()
  keep <- function(c) {
    conds[[length(conds) + 1L]] <<- list(
      class = class(c),
      message = conditionMessage(c),
      # An error raised by `if`, `&&` or switch itself carries the
      # instrumented code as its call, as it has since Stage 3's probes;
      # the fingerprint reads it through unrewrite(), and so does this.
      call = paste(deparse(unrewrite(conditionCall(c))), collapse = " ")
    )
  }
  result <- tryCatch(
    withCallingHandlers(
      withVisible(f(...)),
      warning = function(w) {
        keep(w)
        invokeRestart("muffleWarning")
      },
      message = function(m) {
        keep(m)
        invokeRestart("muffleMessage")
      }
    ),
    error = function(e) {
      keep(e)
      NULL
    }
  )
  list(result = result, conditions = conds)
}

expect_unchanged <- function(fn, ...) {
  inst <- instrumented_copy(fn)
  # unrewrite() reads the probe kinds from the committed plan.
  state$plan <- new_plan(list(f = plan_function(fn, "f")))
  on.exit(state$plan <- NULL, add = TRUE)
  expect_identical(
    observe(inst, ...),
    observe(fn, ...),
    label = deparse(body(fn))
  )
}
