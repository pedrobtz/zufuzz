# Stage 4: what makes two findings the same finding.
#
# The property that matters most is negative: a fingerprint must NOT depend on
# the input. Get that wrong and every input produces a new fingerprint, so
# nothing ever matches anything, minimization can never confirm progress, and
# replay can never say "confirmed".

test_that("a call is normalised to its function and arity", {
  expect_identical(normalize_call(quote(parse(text = x))), "parse/1")
  expect_identical(normalize_call(quote(f(a, b, c))), "f/3")
  expect_identical(normalize_call(quote(pkg::fn(a))), "pkg::fn/1")
  expect_identical(normalize_call(NULL), "")
})

test_that("the fingerprint does not depend on the input", {
  # The whole point. A call usually carries the offending value, so keeping it
  # verbatim would make every input its own finding.
  fail_on <- function(value) {
    tryCatch(stop("bad value: fixed message"), error = function(e) e)
  }
  a <- fingerprint_condition(fail_on("aaaa"))
  b <- fingerprint_condition(fail_on("bbbbbbbb"))
  expect_identical(a$digest, b$digest)
})

test_that("different defects fingerprint differently", {
  # Two stop() calls in one function: the call that signalled tells them
  # apart, not the message.
  target <- function(data) {
    if (data[[1L]] == as.raw(1)) stop("first") else stop("second")
  }
  a <- invoke_target(target, as.raw(1))$fingerprint
  b <- invoke_target(target, as.raw(2))$fingerprint
  expect_false(identical(a$digest, b$digest))

  typed <- condition_from(stop(structure(
    class = c("custom_error", "error", "condition"),
    list(message = "first", call = NULL)
  )))
  plain <- condition_from(stop("first"))
  # Same message, different class: a different defect.
  expect_false(identical(
    fingerprint_condition(typed)$digest,
    fingerprint_condition(plain)$digest
  ))
})

test_that("the fingerprint is stable across processes", {
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")

  script <- "
    lib <- Sys.getenv('ZUFUZZ_TEST_LIB'); if (nzchar(lib)) .libPaths(c(lib, .libPaths()))
    library(zufuzz)
    e <- tryCatch(stop('a stable message'), error = function(e) e)
    cat(zufuzz:::fingerprint_condition(e)$digest)
  "
  one <- run_rscript_expr(script)
  two <- run_rscript_expr(script)
  expect_true(nzchar(one))
  expect_identical(one, two)

  local <- fingerprint_condition(condition_from(stop(
    "a stable message"
  )))$digest
  expect_identical(one, local)
})

test_that("the traceback is bounded and marks its truncation", {
  calls <- lapply(seq_len(50), function(i) bquote(frame_.(i)()))
  tb <- bounded_traceback(calls, limit = 5L)
  expect_length(tb, 6L)
  expect_match(tb[[6L]], "45 more frame\\(s\\) not recorded")
})

test_that("zufuzz's own frames are stripped", {
  calls <- list(
    quote(run_one_input(x)),
    quote(user_function(y)),
    quote(fuzz(z))
  )
  expect_identical(strip_zufuzz_frames(calls), "user_function(y)")
})

test_that("the expected-fingerprint gate reads the environment", {
  old <- Sys.getenv("ZUFUZZ_EXPECT_FINGERPRINT", unset = NA)
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("ZUFUZZ_EXPECT_FINGERPRINT")
    } else {
      Sys.setenv(ZUFUZZ_EXPECT_FINGERPRINT = old)
    },
    add = TRUE
  )
  Sys.unsetenv("ZUFUZZ_EXPECT_FINGERPRINT")
  expect_null(expected_fingerprint())
  Sys.setenv(ZUFUZZ_EXPECT_FINGERPRINT = "abc123")
  expect_identical(expected_fingerprint(), "abc123")
})

test_that("a non-matching error is reported as normal, not as a finding", {
  old <- Sys.getenv("ZUFUZZ_EXPECT_FINGERPRINT", unset = NA)
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("ZUFUZZ_EXPECT_FINGERPRINT")
    } else {
      Sys.setenv(ZUFUZZ_EXPECT_FINGERPRINT = old)
    },
    add = TRUE
  )

  wanted_target <- function(data) stop("the one we want")
  other_target <- function(data) stop("a completely different problem")

  # Taken from a real invocation rather than computed here: the originating
  # call is part of a fingerprint's identity, so the same stop() raised from a
  # different function is legitimately a different finding.
  Sys.unsetenv("ZUFUZZ_EXPECT_FINGERPRINT")
  wanted <- invoke_target(wanted_target, raw(1))$fingerprint$digest
  expect_true(nzchar(wanted))

  Sys.setenv(ZUFUZZ_EXPECT_FINGERPRINT = wanted)

  # This is what stops a minimizer shrinking one bug into another and calling
  # it progress.
  suppressed <- invoke_target(other_target, raw(1))
  expect_identical(suppressed$kind, "normal")
  expect_true(nzchar(suppressed$suppressed))

  expect_identical(invoke_target(wanted_target, raw(1))$kind, "error")
})

test_that("a traceback starts at the target, not at whatever called zufuzz", {
  deep <- function(data) inner()
  inner <- function() innermost()
  innermost <- function() stop("down here")

  tb <- invoke_target(deep, raw(1))$traceback

  # Frames above zufuzz belong to the harness, testthat or an IDE. Twenty of
  # those in a sidecar bury the one frame anyone wants to see.
  expect_true(length(tb) > 0L)
  expect_true(length(tb) < 10L)
  expect_false(any(grepl("test_that|withCallingHandlers|tryCatch", tb)))
  expect_true(any(grepl("innermost", tb)))
})

# -- the message is not the defect (#50) ----------------------------------

test_that("issue #50: an input in the message does not split one defect", {
  target <- function(data) stop("bad value: ", rawToChar(data))
  a <- invoke_target(target, charToRaw("first input"))
  b <- invoke_target(target, charToRaw("another, longer input 12345"))
  expect_false(identical(
    conditionMessage(a$condition),
    conditionMessage(b$condition)
  ))
  expect_identical(a$fingerprint$digest, b$fingerprint$digest)
  # The message is still recorded, for the reader.
  expect_match(a$fingerprint$message, "first input", fixed = TRUE)
})

test_that("issue #50: one defect has one fingerprint in English and in French", {
  # A message R translates, with the input in it.
  lookup <- function(data) get(rawToChar(data), envir = emptyenv())
  # A message the target writes, with the input in it.
  refuse <- function(data) stop("bad value: ", rawToChar(data))

  for (target in list(lookup, refuse)) {
    runs <- list()
    for (lang in c("en", "fr")) {
      for (input in c("abc", "a much longer input")) {
        runs[[length(runs) + 1L]] <- withr::with_language(
          lang,
          invoke_target(target, charToRaw(input))
        )
      }
    }
    messages <- vapply(runs, function(r) conditionMessage(r$condition), "")
    digests <- vapply(runs, function(r) r$fingerprint$digest, "")
    expect_gte(length(unique(messages)), 2L)
    expect_length(unique(digests), 1L)
  }
})

test_that("issue #50: R's French messages are really in use for that test", {
  lookup <- function(data) get(rawToChar(data), envir = emptyenv())
  en <- withr::with_language("en", invoke_target(lookup, charToRaw("abc")))
  fr <- withr::with_language("fr", invoke_target(lookup, charToRaw("abc")))
  skip_if(
    identical(conditionMessage(en$condition), conditionMessage(fr$condition)),
    "this R has no French translations"
  )
  expect_false(identical(
    conditionMessage(en$condition),
    conditionMessage(fr$condition)
  ))
})

test_that("the signalling call is the site, whoever signals", {
  inner <- function(x) stop("from inner")
  outer <- function(data) inner(data)
  internal <- function(data) log(rawToChar(data))
  expect_identical(
    invoke_target(outer, as.raw(1))$fingerprint$site,
    "stop(\"from inner\")"
  )
  # An error raised inside base R is sited at the call the target made.
  expect_identical(
    invoke_target(internal, charToRaw("x"))$fingerprint$site,
    "log(rawToChar(data))"
  )
  # A call that carries a value rather than code keeps only its shape.
  spliced <- function(data) eval(bquote(stop(.(rawToChar(data)))))
  a <- invoke_target(spliced, charToRaw("one"))$fingerprint
  b <- invoke_target(spliced, charToRaw("two"))$fingerprint
  expect_identical(a$digest, b$digest)
})

test_that("a site holding a function literal is read, not a crash", {
  # site_shape() used to rebuild the literal's formals as NULL, and deparse()
  # then failed with "badly formed function expression" (found in Stage 9).
  # vapply() raises the error itself, so its call, literal and all, is the
  # site.
  target <- function(data) vapply(1:2, function(i) "a", 1)
  got <- invoke_target(target, as.raw(1))$fingerprint
  expect_identical(got$site, "vapply(1:2, function(i) \"a\", 1)")
})

# -- the traceback cap (#82) -----------------------------------------------

test_that("the traceback keeps 20 frames and marks the 21st", {
  calls <- function(n) {
    lapply(seq_len(n), function(i) as.call(list(as.name(paste0("frame_", i)))))
  }
  expect_identical(bounded_traceback(calls(19)), sprintf("frame_%d()", 1:19))
  expect_identical(bounded_traceback(calls(20)), sprintf("frame_%d()", 1:20))
  tb <- bounded_traceback(calls(21))
  expect_length(tb, 21L)
  expect_identical(tb[1:20], sprintf("frame_%d()", 1:20))
  expect_match(tb[[21L]], "^\\.\\.\\. 1 more frame\\(s\\) not recorded$")
})

test_that("a real traceback of 19, 20 and 21 frames straddles the cap", {
  recurse <- function(n) if (n == 0) stop("bottom") else recurse(n - 1)
  # test_one_input, recurse(k) .. recurse(0) and stop(): k + 3 frames.
  for (frames in 19:21) {
    k <- frames - 3L
    tb <- invoke_target(function(data) recurse(k), raw(1))$traceback
    expect_length(tb, min(frames, 20L) + (frames > 20L))
    expect_identical(any(grepl("more frame", tb, fixed = TRUE)), frames > 20L)
    expect_identical(
      tb[[min(frames, 20L)]] == "stop(\"bottom\")",
      frames <= 20L
    )
  }
})

# -- locale (#158) -----------------------------------------------------------

test_that("issue #158: a non-ASCII constant gives one site in every locale", {
  skip_if_not(l10n_info()[["UTF-8"]], "this session is not in a UTF-8 locale")
  call <- quote(stop("valeur caf\u00e9 invalide \u2603"))
  utf8 <- site_text(call)
  c_locale <- withr::with_locale(c(LC_CTYPE = "C"), site_text(call))
  expect_identical(c_locale, utf8)
  # ASCII, so no locale can write it differently.
  expect_true(all(utf8ToInt(utf8) < 128L))
  # An ASCII site is written as before.
  expect_identical(site_text(quote(stop("plain"))), "stop(\"plain\")")
})

test_that("issue #158: a finding made in a UTF-8 locale replays under LC_ALL=C", {
  skip_without_install()
  skip_if_not(l10n_info()[["UTF-8"]], "this session is not in a UTF-8 locale")
  found <- make_finding_run("harness-locale.R", as.raw(1))
  expect_false(is.na(found$artifact))
  withr::local_envvar(LC_ALL = "C")
  result <- replay(harness("harness-locale.R"), found$artifact)
  expect_identical(result$outcome, "error")
  expect_true(result$confirmed)
})

test_that("issue #158: a different locale is reported as an environment mismatch", {
  recorded <- capture_environment()
  recorded$locale <- "xx_XX.FAKE"
  expect_match(
    environment_mismatches(recorded),
    "^locale: recorded xx_XX.FAKE, now ",
    all = FALSE
  )
})
