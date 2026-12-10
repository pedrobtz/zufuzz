# Comparison tracing (Stage 9, design section 5).
#
# Two claims, tested apart. A comparison site changes nothing the program
# can observe: the original closure is the reference for value, visibility,
# conditions, dispatch and the stack. And while a hook is installed, a site
# hands the engine exactly the operands the design's table names, and
# nothing when an operand cannot be read without evaluating it. The hook
# here is zufuzz's test recorder (C_zufuzz_cmp_record); the companion's
# tests run the same sites against libFuzzer.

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

# -- the rewrite ---------------------------------------------------------

test_that("each kind of comparison is rewritten to a site", {
  withr::defer(teardown_counters())
  fns <- list(
    function(x) if (x == "a") 1,
    function(x) if (x != "a") 1,
    function(x) if (identical(x, "a")) 1,
    function(x) if (x %in% c("a", "b")) 1,
    function(x) if (startsWith(x, "a")) 1,
    function(x) if (endsWith(x, "a")) 1,
    function(x) if (grepl("a", x, fixed = TRUE)) 1,
    function(x) if (regexpr("a", x, fixed = TRUE) > 0) 1,
    function(x) switch(x, a = 1, 2)
  )
  for (f in fns) {
    inst <- instrumented_copy(f)
    sites <- 0L
    walk <- function(e) {
      if (is_cmp_site(e)) {
        sites <<- sites + 1L
      }
      if (is.call(e)) {
        for (i in seq_along(e)) {
          el <- e[[i]]
          if (!missing(el)) walk(el)
        }
      }
    }
    walk(body(inst))
    expect_identical(sites, 1L, label = deparse(body(f)))
  }
})

test_that("compare = FALSE plants no comparison site", {
  withr::defer(clean_slate())
  f <- function(x) if (x == "zufuzz") 1 else 2
  instrument("f", compare = FALSE)
  expect_identical(instrumentation_report()$n_comparisons, 0L)
  expect_false(grepl("quote", paste(deparse(body(f)), collapse = "")))
  uninstrument()
  instrument("f")
  expect_identical(instrumentation_report()$n_comparisons, 1L)
})

test_that("compare must be TRUE or FALSE", {
  withr::defer(clean_slate())
  f <- function(x) x
  for (bad in list(NA, NULL, "yes", c(TRUE, FALSE), 1)) {
    expect_error(instrument("f", compare = bad), class = "zufuzz_bad_argument")
    expect_error(
      instrument_package("digest", compare = bad),
      class = "zufuzz_bad_argument"
    )
    expect_error(
      instrument_all(compare = bad),
      class = "zufuzz_bad_argument"
    )
  }
  expect_identical(instrumentation_report()$n_functions, 0L)
})

test_that("unrewrite() gives back the body as written", {
  withr::defer(clean_slate())
  # The oracle is the original body: every probe, site, brace and else the
  # rewrite added must come out again, over a fixture of every shape and
  # over every function of a real package.
  shapes <- function(x, y) {
    if (x == "a" && !(y %in% c("b", "c"))) {
      z <- switch(x, a = 1, b = , c = 2, 3)
    }
    while (identical(x, "q")) {
      break
    }
    for (i in 1:2) {
      if (startsWith(x, "p")) next
    }
    if (grepl("n", x, fixed = TRUE)) {
      "yes"
    }
    repeat {
      break
    }
    switch(y, k = "k", "other")
  }
  # Source references are attributes the rewrite does not keep.
  shapes <- utils::removeSource(shapes)
  original <- shapes
  instrument("shapes")
  expect_false(identical(body(shapes), body(original)))
  expect_identical(unrewrite(body(shapes)), body(original))

  uninstrument()
  ns <- asNamespace("digest")
  originals <- mget(ls(ns), envir = ns)
  originals <- Filter(function(f) is.function(f) && !is.primitive(f), originals)
  instrument_package("digest")
  for (nm in names(originals)) {
    now <- get(nm, envir = ns)
    expect_identical(
      unrewrite(body(now)),
      body(originals[[nm]]),
      label = paste0("digest:::", nm)
    )
  }
})

test_that("a planned site the transformer cannot find is a zufuzz bug", {
  withr::defer(teardown_counters())
  f <- function(x) if (x == "a") 1
  p <- plan_function(f, "f")
  p$comparisons <- rbind(
    p$comparisons,
    data.frame(fun = "==", path = "9.9")
  )
  expect_error(transform_function(f, p, 0L), "disagree")
})

# -- semantics: the original closure is the reference ---------------------

test_that("value and visibility are unchanged", {
  withr::defer(teardown_counters())
  f <- function(x) {
    if (x == "a") {
      invisible("A")
    } else if (x %in% c("b", "c")) {
      "BC"
    } else {
      NULL
    }
  }
  for (x in c("a", "b", "z")) {
    expect_same(f, instrumented_copy(f), x)
  }
  g <- function(x) switch(x, a = invisible(1), b = 2)
  for (x in c("a", "b", "z")) {
    expect_same(g, instrumented_copy(g), x)
  }
})

test_that("errors and warnings are the same, with the same calls", {
  withr::defer(teardown_counters())
  cases <- list(
    list(function(x) if (x == function() 1) 1, "a"),
    list(function(x) if (x == c(1, 2, 3) && TRUE) 1, c(1, 2)),
    list(function(x) if (x == "a") 1, character(0)),
    list(function(x) if (x == "a") 1, NA_character_),
    list(function(x) if (identical(x)) 1, "a"),
    list(function(x) if (x %in% quote(a)) 1, "a"),
    list(function(x) if (startsWith(x, 1)) 1, "a"),
    list(function(x) if (grepl(character(0), x, fixed = TRUE)) 1, "a"),
    list(function(x) switch(x, a = stop("arm a"), b = warning("arm b")), "a"),
    list(function(x) switch(x, a = stop("arm a"), b = warning("arm b")), "b"),
    list(function(x) switch(x, a = 1), c("a", "b")),
    list(
      function(x) {
        while (x == "a") {
          x <- stop("in loop")
        }
      },
      "a"
    ),
    list(function(x) if (missing_var == "a") 1, "a")
  )
  for (case in cases) {
    expect_unchanged(case[[1L]], case[[2L]])
  }
})

test_that("each operand is evaluated once, in order", {
  withr::defer(teardown_counters())
  make <- function() {
    log <- character(0)
    side <- function(tag, value) {
      log <<- c(log, tag)
      value
    }
    f <- function() {
      if (side("lhs", "a") == side("rhs", "a") && side("third", TRUE)) {
        1
      }
      switch(side("expr", "k"), k = side("arm", 2), 3)
      log
    }
    f
  }
  expect_identical(instrumented_copy(make())(), make()())
  expect_identical(make()(), c("lhs", "rhs", "third", "expr", "arm"))
})

test_that("return(), break and next in a switch arm act on the caller", {
  withr::defer(teardown_counters())
  f <- function(xs) {
    out <- character(0)
    for (x in xs) {
      switch(x, skip = next, stop = break, ret = return("returned"))
      out <- c(out, x)
    }
    out
  }
  for (xs in list(c("a", "skip", "b"), c("a", "stop", "b"), c("ret", "a"))) {
    expect_same(f, instrumented_copy(f), xs)
  }
})

test_that("an S4 == method dispatches, and sees the call as written", {
  withr::defer(teardown_counters())
  env <- new.env()
  seen <- new.env()
  methods::setClass("ZufuzzCmpS4", representation(v = "character"), where = env)
  withr::defer(methods::removeClass("ZufuzzCmpS4", where = env))
  methods::setMethod(
    "==",
    methods::signature("ZufuzzCmpS4", "character"),
    function(e1, e2) {
      seen$calls <- c(
        seen$calls,
        list(list(
          sys_call = sys.call(),
          parent_call = sys.call(-1L),
          sub = substitute(e1),
          nframe = sys.nframe()
        ))
      )
      e1@v == e2
    },
    where = env
  )
  withr::defer(methods::removeMethod(
    "==",
    methods::signature("ZufuzzCmpS4", "character"),
    where = env
  ))
  obj <- methods::new("ZufuzzCmpS4", v = "secret")
  f <- function(o, s) if (o == s) "match" else "no"

  # Called the same way, so the caller's own call is the same text.
  run <- function(fun, s) fun(obj, s)
  seen$calls <- list()
  a <- run(f, "secret")
  ref <- seen$calls
  seen$calls <- list()
  b <- run(instrumented_copy(f), "secret")
  expect_identical(b, a)
  expect_identical(a, "match")
  expect_identical(seen$calls, ref)
  expect_identical(run(instrumented_copy(f), "other"), "no")
})

test_that("an S3 Ops method sees the call and the operands as written", {
  withr::defer(teardown_counters())
  seen <- new.env()
  Ops.zufuzz_cmp_s3 <- function(e1, e2) {
    seen$sys_call <- sys.call()
    seen$sub <- substitute(e1)
    seen$parent <- sys.call(-1L)
    get(.Generic)(unclass(e1), unclass(e2))
  }
  registerS3method("Ops", "zufuzz_cmp_s3", Ops.zufuzz_cmp_s3)
  obj <- structure("v", class = "zufuzz_cmp_s3")
  f <- function(o) if (o == "v") "eq" else "ne"
  run <- function(fun) fun(obj)
  ref <- run(f)
  ref_seen <- as.list(seen)
  rm(list = ls(seen), envir = seen)
  expect_identical(run(instrumented_copy(f)), ref)
  expect_identical(as.list(seen)[names(ref_seen)], ref_seen)
})

test_that("the stack under a comparison is the uninstrumented stack", {
  withr::defer(teardown_counters())
  stack <- NULL
  probe_stack <- function(x) {
    stack <<- vapply(sys.calls(), function(c) deparse(c)[[1L]], "")
    x
  }
  f <- function(x) if (probe_stack(x) %in% c("a", "b")) 1
  run <- function(fun) fun("a")
  inst <- instrumented_copy(f)
  fun <- f
  run(fun)
  ref <- stack
  fun <- inst
  run(fun)
  # No frame for the site: the stack is the same, frame for frame.
  expect_identical(stack, ref)
})

# -- fingerprints ---------------------------------------------------------

test_that("fingerprints of instrumented and uninstrumented errors match", {
  withr::defer(teardown_counters())
  # Errors raised by the comparison itself, by `if` on what it returned,
  # by switch, and by code a comparison called: each fingerprints the same
  # with and without the rewrite.
  cases <- list(
    list(function(x) if (x == "a") "yes", NA_character_),
    list(function(x) if (x == "a") "yes", character(0)),
    list(function(x) if (x == function() 1) "yes", "a"),
    list(
      function(x) {
        if (x %in% c("p", "q")) {
          "p or q"
        }
        while (identical(x, "z")) {
          stop("zufuzz: stuck at ", x)
        }
      },
      "z"
    ),
    list(function(x) switch(x, a = stop("zufuzz: arm a"), "default"), "a"),
    list(function(x) switch(x, a = 1, 2), c("a", "b")),
    list(function(x) if (startsWith(x, "z")) stop("zufuzz: starts"), "zz")
  )
  for (case in cases) {
    f <- case[[1L]]
    inst <- instrumented_copy(f)
    # unrewrite() reads the probe kinds from the committed plan.
    state$plan <- new_plan(list(f = plan_function(f, "f")))
    run <- function(fun) invoke_target(function(b) fun(case[[2L]]), raw())
    ref <- run(f)
    got <- run(inst)
    state$plan <- NULL
    expect_identical(ref$kind, "error")
    expect_identical(got$fingerprint, ref$fingerprint, label = deparse(body(f)))
  }
})

# -- hints ----------------------------------------------------------------

test_that("two strings give a byte hint, whichever side is the literal", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(x) if (x == "zufuzz-secret") 1, "abc"),
    list(bytes("bytes", 0, "abc", "zufuzz-secret"))
  )
  expect_identical(
    hints_of(function(x) if ("zufuzz-secret" != x) 1, "abc"),
    list(bytes("bytes", 0, "zufuzz-secret", "abc"))
  )
  expect_identical(
    hints_of(function(x, y) if (identical(y = x, x = y)) 1, "p", "q"),
    list(bytes("bytes", 0, "q", "p"))
  )
  # Non-ASCII text goes as the bytes R holds.
  expect_identical(
    hints_of(function(x) if (x == "café") 1, "cafe"),
    list(bytes("bytes", 0, "cafe", charToRaw(enc2utf8("café"))))
  )
})

test_that("raw vectors give a byte hint under identical() only", {
  withr::defer(teardown_counters())
  magic <- as.raw(c(0x7a, 0x75, 0x66))
  f <- function(x) if (identical(x, as.raw(c(0x7a, 0x75, 0x66)))) 1
  # The literal is a call, not a value: no hint without evaluating it.
  expect_identical(hints_of(f, as.raw(1:3)), list())
  g <- function(x, m) if (identical(x, m)) 1
  expect_identical(
    hints_of(g, as.raw(1:3), magic),
    list(bytes("bytes", 0, as.raw(1:3), magic))
  )
})

test_that("whole numbers give an integer hint", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(n) if (n == 4242L) 1, 7L),
    list(int_hint(0, 7L, 4242L))
  )
  expect_identical(
    hints_of(function(n) if (n == -17) 1, 3),
    list(int_hint(0, 3, -17))
  )
  # Not whole, not finite, NA, a logical: none.
  for (v in list(2.5, Inf, NA_real_, NA_integer_, TRUE)) {
    expect_identical(hints_of(function(n) if (isTRUE(n == 1)) 1, v), list())
    expect_identical(hints_of(function(n) if (n == 1) 1, v), list())
  }
})

test_that("integer hints keep to int64_t's range", {
  .Call(C_zufuzz_cmp_record, TRUE)
  on.exit(.Call(C_zufuzz_cmp_record, FALSE))
  .Call(C_zufuzz_cmp_send, 3L, 0L, 2^63, 1)
  .Call(C_zufuzz_cmp_send, 3L, 0L, -2^63, 1)
  .Call(C_zufuzz_cmp_send, 3L, 0L, 2^62, -2^63 + 2^11)
  got <- .Call(C_zufuzz_cmp_record, FALSE)
  on.exit()
  # 2^63 is past the range; -2^63 is its first value.
  expect_length(got, 2L)
  expect_identical(got[[1L]][[3L]], as.raw(c(rep(0, 7), 0x80)))
  expect_identical(got[[2L]][[3L]], as.raw(c(rep(0, 7), 0x40)))
})

test_that("%in% gives one hint per table entry, up to the bound", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(x) if (x %in% c("alpha", NA, "beta")) 1, "q"),
    list(bytes("bytes", 0, "q", "alpha"), bytes("bytes", 0, "q", "beta"))
  )
  expect_identical(
    hints_of(function(n) if (n %in% c(5L, 6L)) 1, 1L),
    list(int_hint(0, 1L, 5L), int_hint(0, 1L, 6L))
  )
  # comparison_table_max - 1, the bound itself, and one past it.
  for (n in comparison_table_max + c(-1L, 0L, 1L)) {
    table <- sprintf("key-%03d", seq_len(n))
    got <- hints_of(function(x, t) if (x %in% t) 1, "q", table)
    expect_length(got, if (n <= comparison_table_max) n else 0L)
  }
})

test_that("a string switch gives one hint per named alternative", {
  withr::defer(teardown_counters())
  f <- function(x) switch(x, alpha = , beta = 1, gamma = 2, 3)
  expect_identical(
    hints_of(f, "q"),
    list(
      bytes("bytes", 0, "q", "alpha"),
      bytes("bytes", 0, "q", "beta"),
      bytes("bytes", 0, "q", "gamma")
    )
  )
  # A number selects by position: no hint.
  expect_identical(hints_of(f, 2), list())
  # EXPR is any expression; the hint is its value.
  g <- function(x) switch(toupper(x), ALPHA = 1, 2)
  expect_identical(hints_of(g, "q"), list(bytes("bytes", 0, "Q", "ALPHA")))
})

test_that("startsWith and endsWith compare the affix's bytes", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(x) if (startsWith(x, "zuf")) 1, "abcdef"),
    list(bytes("bytes", 0, "abc", "zuf"))
  )
  expect_identical(
    hints_of(function(x) if (endsWith(x, "fuzz")) 1, "abcdef"),
    list(bytes("bytes", 0, "cdef", "fuzz"))
  )
  expect_identical(
    hints_of(function(x) if (startsWith(x, "zufuzz")) 1, "ab"),
    list(bytes("bytes", 0, "ab", "zufuzz"))
  )
})

test_that("a fixed grepl or regexpr gives a memmem hint", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(x) if (grepl("needle", x, fixed = TRUE)) 1, "hay"),
    list(bytes("memmem", 0, "hay", "needle"))
  )
  expect_identical(
    hints_of(function(x) if (regexpr("pin", x, fixed = TRUE) > 0L) 1, "hay"),
    list(bytes("memmem", 0, "hay", "pin"))
  )
})

test_that("several sites in one condition give their own site ids", {
  withr::defer(teardown_counters())
  f <- function(a, b) if (a == "x1" || b == "y2") 1
  expect_identical(
    hints_of(f, "a", "b"),
    list(bytes("bytes", 0, "a", "x1"), bytes("bytes", 1, "b", "y2"))
  )
})

test_that("nothing is evaluated to make a hint", {
  withr::defer(teardown_counters())
  # A call operand.
  expect_identical(
    hints_of(function(x) if (substr(x, 1, 3) == "zuf") 1, "abcdef"),
    list()
  )
  # An active binding: read once by the comparison, never again.
  calls <- 0L
  env <- new.env()
  makeActiveBinding(
    "ab",
    function() {
      calls <<- calls + 1L
      "abc"
    },
    env
  )
  f <- function() if (ab == "zuf") 1
  environment(f) <- env
  expect_identical(hints_of(f), list())
  expect_identical(calls, 1L)
  # A `...` operand, and ..1.
  expect_identical(hints_of(function(...) if (..1 == "a") 1, "b"), list())
  # An `==` that is not base's.
  g <- local({
    `==` <- function(e1, e2) base::`==`(e1, e2)
    function(x) if (x == "zuf") 1
  })
  expect_identical(hints_of(g, "abc"), list())
  # A masked c(): the table is not read as a constant.
  h <- local({
    c <- function(...) base::c(...)
    function(x) if (x %in% c("zuf", "zufuzz")) 1
  })
  expect_identical(hints_of(h, "abc"), list())
  # Vectorised operands.
  expect_identical(
    hints_of(function(x) if (all(x == "zuf")) 1, c("a", "b")),
    list()
  )
  expect_identical(
    hints_of(function(x) if (any(x %in% c("zuf"))) 1, c("a", "b")),
    list()
  )
  # A classed operand.
  expect_identical(
    hints_of(function(x) if (x == "zuf") 1, factor("a")),
    list()
  )
})

test_that("an error in the comparison gives no hint", {
  withr::defer(teardown_counters())
  expect_identical(
    hints_of(function(x) if (x == "zuf") 1, character(0)),
    list()
  )
  expect_identical(
    hints_of(function(x) if (x == function() 1) 1, "abc"),
    list()
  )
})

test_that("a hint never signals, whatever it is given", {
  .Call(C_zufuzz_cmp_record, TRUE)
  on.exit(.Call(C_zufuzz_cmp_record, FALSE))
  rho <- environment()
  for (info in list(list(kind = 1), list(), NULL, list(kind = "=="))) {
    expect_silent(expect_identical(
      .Call(C_zufuzz_cmp, 0L, info, quote(1 == 1), rho),
      TRUE
    ))
  }
  expect_silent(cmp_hint(0L, list(kind = "%in%"), quote(x %in% y), rho, TRUE))
  .Call(C_zufuzz_cmp_record, FALSE)
  on.exit()
  expect_error(
    .Call(C_zufuzz_cmp, 0L, list(kind = "=="), quote(1 == 1), 1),
    "environment"
  )
  expect_error(.Call(C_zufuzz_cmp_send, 1L, 0L, "a", raw(1)), "raw")
  expect_error(.Call(C_zufuzz_cmp_send, 9L, 0L, raw(1), raw(1)), "kind")
  expect_error(.Call(C_zufuzz_cmp_send, 1L, -1L, raw(1), raw(1)), "site")
  expect_error(.Call(C_zufuzz_cmp_send, 3L, 0L, 1:2, 1), "number")
})

test_that("with no hook installed, a site only evaluates its call", {
  withr::defer(teardown_counters())
  expect_false(.Call(C_zufuzz_cmp_is_hooked))
  traced <- 0L
  local_mocked_bindings(
    cmp_hint = function(...) traced <<- traced + 1L
  )
  f <- function(x) if (x == "zuf") 1 else 2
  expect_identical(instrumented_copy(f)("abc"), 2)
  expect_identical(traced, 0L)
})
