# Self harness: the R provider's guarantees (#54, #40).
#
# The C core is fuzzed against LLVM by tools/fdp/harness.cpp; this is the R
# face over it. A call chosen by the first bytes, with arguments that may be
# NA, infinite, fractional or out of range, either is refused with
# zufuzz_bad_argument -- and only when the documentation says it is -- or
# returns what the documentation promises: in range, never NA, of the
# right type and length, and the cursor accounted for.
library(zufuzz)
here <- dirname(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
))
source(file.path(here, "self.R"))

p <- self_copy(c("fuzzed_data_provider", "clamp_count", "decode_string"))

# Arguments where the documented refusals and limits lie.
arg <- function(ctl) {
  switch(
    ctl$consume_int_in_range(1, 12),
    NA_real_,
    Inf,
    -Inf,
    NaN,
    -2147483648,
    2147483647,
    -2147483647,
    0.5,
    3e9,
    ctl$consume_int(),
    ctl$consume_int_in_range(-20, 20),
    ctl$consume_double(TRUE)
  )
}

refused <- function(expr) {
  tryCatch(
    {
      force(expr)
      FALSE
    },
    zufuzz_bad_argument = function(e) TRUE
  )
}

whole_int <- function(x) {
  is.finite(x) && x == floor(x) && x >= -2147483647 && x <= 2147483647
}

test_one_input <- function(data) {
  ctl <- fuzzed_data_provider(utils::head(data, 64L))
  input <- data[-seq_len(min(64L, length(data)))]
  fdp <- p$fuzzed_data_provider(input)

  for (k in seq_len(ctl$consume_int_in_range(1, 12))) {
    before <- fdp$remaining_bytes()
    check(
      before + fdp$consumed_bytes() == length(input),
      "the cursor lost bytes"
    )
    m <- ctl$consume_int_in_range(1, 10)
    a <- arg(ctl)
    b <- arg(ctl)
    if (m == 1L) {
      if (whole_int(a) && whole_int(b)) {
        v <- fdp$consume_int_in_range(a, b)
        check(
          is.integer(v) && !is.na(v) && v >= min(a, b) && v <= max(a, b),
          "consume_int_in_range(",
          a,
          ", ",
          b,
          ") = ",
          v
        )
      } else {
        check(
          refused(fdp$consume_int_in_range(a, b)),
          "bounds ",
          a,
          ", ",
          b,
          " not refused"
        )
      }
    } else if (m == 2L) {
      if (is.finite(a) && is.finite(b)) {
        v <- fdp$consume_number_in_range(a, b)
        check(
          is.double(v) && !is.na(v) && v >= min(a, b) && v <= max(a, b),
          "consume_number_in_range(",
          a,
          ", ",
          b,
          ") = ",
          v
        )
      } else {
        check(
          refused(fdp$consume_number_in_range(a, b)),
          "range ",
          a,
          ", ",
          b,
          " not refused"
        )
      }
    } else if (m == 3L) {
      bits <- ctl$consume_int_in_range(-1, 34)
      if (bits >= 1 && bits <= 32) {
        v <- fdp$consume_int(bits)
        check(
          is.integer(v) && !is.na(v) && (bits == 32 || (v >= 0 && v < 2^bits)),
          "consume_int(",
          bits,
          ") = ",
          v
        )
      } else {
        check(refused(fdp$consume_int(bits)), "bits ", bits, " not refused")
      }
    } else if (m == 4L) {
      if (is.na(a)) {
        check(refused(fdp$consume_bytes(a)), "an NA count not refused")
      } else {
        v <- fdp$consume_bytes(a)
        want <- if (a <= 0) 0 else min(floor(a), before)
        check(
          is.raw(v) && length(v) == want,
          "consume_bytes(",
          a,
          ") took ",
          length(v)
        )
      }
    } else if (m == 5L) {
      enc <- c("utf8", "ascii", "bytes")[ctl$consume_int_in_range(1, 3)]
      if (is.na(a)) {
        check(
          refused(fdp$consume_string(a, enc)),
          "an NA string length not refused"
        )
      } else {
        v <- fdp$consume_string(a, enc)
        check(
          is.character(v) &&
            length(v) == 1L &&
            !is.na(v) &&
            (enc != "utf8" || validUTF8(v)) &&
            (enc != "ascii" || all(charToRaw(v) < as.raw(0x80))),
          "consume_string(",
          a,
          ", ",
          enc,
          ") = ",
          deparse(v)
        )
      }
    } else if (m == 6L) {
      special <- ctl$consume_bool()
      v <- fdp$consume_double(special)
      check(
        is.double(v) && length(v) == 1L && (special || is.finite(v)),
        "consume_double = ",
        v
      )
    } else if (m == 7L) {
      v <- fdp$consume_probability()
      check(
        is.double(v) && !is.na(v) && v >= 0 && v < 1,
        "consume_probability() = ",
        v
      )
    } else if (m == 8L) {
      v <- fdp$consume_bool()
      check(
        is.logical(v) && length(v) == 1L && !is.na(v),
        "consume_bool() = ",
        v
      )
    } else if (m == 9L) {
      n <- ctl$consume_int_in_range(-2, 40)
      v <- fdp$consume_int_list(n, bits = 32L)
      check(
        is.integer(v) && length(v) == max(0L, n) && !anyNA(v),
        "consume_int_list(",
        n,
        ") = ",
        deparse(v)
      )
    } else {
      v <- fdp$consume_remaining_bytes()
      check(
        length(v) == before && fdp$remaining_bytes() == 0,
        "consume_remaining_bytes()"
      )
      fdp$reset()
      check(
        fdp$remaining_bytes() == length(input),
        "reset() left ",
        fdp$remaining_bytes()
      )
    }
  }
}

fuzz(test_one_input, quiet = TRUE)
