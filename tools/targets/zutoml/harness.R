# zutoml under zufuzz (roadmap Stage 16, design 14 "First real target").
#
# Every input is a TOML document, as bytes. Two of design 14's three oracles
# run here, on every input; the third, Python's tomllib, runs over the
# corpus after the campaign (reference.py), since a Python process per input
# would dominate the budget.
#
# validate: toml_validate(x) is TRUE exactly when toml_parse(x) returns
#   without a zutoml_parse_error or zutoml_limit_error, under both TOML
#   versions zutoml reads. The one allowed difference is zutoml's own: valid
#   TOML that R cannot hold (zutoml_unrepresentable) validates and does not
#   parse. TOML 1.1.0 only relaxes 1.0.0, so a document valid under 1.0.0 is
#   valid under 1.1.0.
# roundtrip: for v = toml_parse(x), toml_emit(v) is valid TOML 1.0.0 (what
#   the emitter promises to write), toml_parse() of it gives v back, and
#   emitting that again gives the same text. "Gives v back" is up to two
#   things the emitter does by design: a whole double is written as an
#   integer, and a table's own values come before its sub-tables. So the
#   comparison reads an integer as the double it equals and a table's keys
#   in sorted order; every value, type class and attribute else is compared
#   with identical(). Local times parse as difftime, the form the emitter
#   writes back as a time (zutoml's own round-trip tests do the same).
#
# A failed oracle is an R error of class zutoml_target_oracle, with the
# oracle's name as a subclass, and a message with no input-dependent text,
# so that one defect has one fingerprint. Any other R error that escapes
# zutoml (anything not a zutoml_error) is a finding as it stands.
#
#   Rscript tools/targets/zutoml/harness.R <file-or-dir>...   # run-once
#   (under AFL++ or the companion through tools/targets/zutoml/run.R, and
#   under the companion through bench/zutoml/compare.R)
#
# ZUTOML_COVERAGE_OUT, when set, is where a run-once pass writes its
# coverage report (zutoml's R sites reached).
# ZUTOML_ENGINE is fuzz()'s engine: "auto" (the default) under afl-fuzz and
#   in run-once, "libfuzzer" for the zufuzz.libfuzzer companion.
# ZUTOML_ARM: "guided" (the default) instruments zutoml's R code, with its
#   comparison sites; "unguided" instruments only entry() below, so the
#   engine sees one constant counter and nothing of zutoml (roadmap Stage
#   17, the unguided baseline). The oracles run on every input either way.
Sys.setenv(TZ = "UTC")
library(zufuzz)
library(zutoml)
arm <- Sys.getenv("ZUTOML_ARM", "guided")
if (!arm %in% c("guided", "unguided")) {
  stop("harness.R: ZUTOML_ARM must be guided or unguided, not ", arm)
}
if (identical(arm, "guided")) {
  instrument_package("zutoml")
}

oracle_fail <- function(oracle, ...) {
  stop(structure(
    class = c(
      paste0("zutoml_target_oracle_", oracle),
      "zutoml_target_oracle",
      "error",
      "condition"
    ),
    list(message = paste0("oracle ", oracle, ": ", ...), call = NULL)
  ))
}

# The value up to the two emitter choices above.
canonical <- function(x) {
  if (is.list(x) && !is.data.frame(x)) {
    out <- lapply(x, canonical)
    if (!is.null(names(x))) {
      out <- out[order(names(x), method = "radix")]
    }
    return(out)
  }
  if (is.integer(x) && !is.object(x)) {
    a <- attributes(x)
    x <- as.double(x)
    attributes(x) <- a
  }
  x
}

# "accept", or the class family that refused it.
outcome <- function(expr) {
  tryCatch(
    {
      force(expr)
      "accept"
    },
    zutoml_parse_error = function(e) "parse_error",
    zutoml_limit_error = function(e) "limit_error",
    zutoml_unrepresentable = function(e) "unrepresentable"
  )
}

check_validate <- function(data, version) {
  valid <- toml_validate(data, version = version)
  parsed <- outcome(toml_parse(data, version = version))
  refused <- parsed %in% c("parse_error", "limit_error")
  if (!identical(valid, !refused)) {
    oracle_fail(
      "validate",
      "toml_validate() is ",
      valid,
      " but toml_parse() gave ",
      parsed,
      " (TOML ",
      version,
      ")"
    )
  }
  valid
}

test_one_input <- function(data) {
  valid_10 <- check_validate(data, "1.0.0")
  valid_11 <- check_validate(data, "1.1.0")
  if (valid_10 && !valid_11) {
    oracle_fail("validate", "valid TOML 1.0.0 is refused as TOML 1.1.0")
  }

  v <- tryCatch(
    toml_parse(data, local_time = "difftime"),
    zutoml_error = function(e) NULL
  )
  if (is.null(v)) {
    return(invisible())
  }
  text <- tryCatch(toml_emit(v), zutoml_error = function(e) e)
  if (inherits(text, "error")) {
    oracle_fail(
      "roundtrip",
      "toml_emit() refused a parsed document: ",
      class(text)[[1L]]
    )
  }
  if (!toml_validate(text, version = "1.0.0")) {
    oracle_fail("roundtrip", "toml_emit() wrote text that is not TOML 1.0.0")
  }
  back <- tryCatch(
    toml_parse(text, local_time = "difftime"),
    zutoml_error = function(e) e
  )
  if (inherits(back, "error")) {
    oracle_fail(
      "roundtrip",
      "toml_parse() refused toml_emit()'s text: ",
      class(back)[[1L]]
    )
  }
  if (!identical(canonical(back), canonical(v))) {
    oracle_fail("roundtrip", "toml_parse(toml_emit(v)) is not v")
  }
  if (!identical(toml_emit(back), text)) {
    oracle_fail("roundtrip", "emitting the parsed emission changed the text")
  }
  invisible()
}

# run.R sets this for a sanitized campaign. Without the runtime mapped the
# campaign would run, find less, and look clean, so it does not start.
if (
  nzchar(Sys.getenv("ZUTOML_REQUIRE_SANITIZER")) &&
    !isTRUE(zufuzz:::sanitizer_status()$sanitized)
) {
  message(
    "harness.R: ZUTOML_REQUIRE_SANITIZER is set, but no sanitizer ",
    "runtime is mapped into this R"
  )
  quit(save = "no", status = 3L)
}

# The engine's view of the target in the unguided arm: one site, reached by
# every input.
entry <- function(data) test_one_input(data)
if (identical(arm, "unguided")) {
  instrument("entry")
}

coverage_out <- Sys.getenv("ZUTOML_COVERAGE_OUT", "")
fuzz(
  entry,
  engine = Sys.getenv("ZUTOML_ENGINE", "auto"),
  coverage_out = if (nzchar(coverage_out)) coverage_out,
  quiet = TRUE
)
