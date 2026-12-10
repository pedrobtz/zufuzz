# Classed conditions.
#
# Every refusal zufuzz raises on purpose carries a class, so a caller can
# catch it without matching message text: the specific class first, then
# `zufuzz_error` (or `zufuzz_warning`). Native code raises the same ones
# through zufuzz_abort(), on its error paths only.
#
#   zufuzz_bad_argument        an argument the call cannot honour
#   zufuzz_invalid_provider    a data provider whose native state is gone
#   zufuzz_alloc_error         native memory for a provider or the counter
#                              region could not be allocated
#   zufuzz_input_too_large     an AFL input past afl_input_cap
#   zufuzz_engine_unavailable  engine = "libfuzzer" without the companion
#   zufuzz_map_wrap            more sites than the AFL map has slots (warning)
#   zufuzz_region_in_use       uninstrument() while the libFuzzer engine holds
#                              the counter region (#74)

zufuzz_abort <- function(message, class) {
  stop(errorCondition(message, class = c(class, "zufuzz_error"), call = NULL))
}

zufuzz_warn <- function(message, class) {
  warning(warningCondition(
    message,
    class = c(class, "zufuzz_warning"),
    call = NULL
  ))
}

# Every `timeout` and `time_limit` is in seconds: one positive number, or Inf
# where no limit makes sense. Checked in one place so each function refuses
# the same things with the same class (#81).
check_seconds <- function(x, name, allow_inf = FALSE) {
  if (
    !is.numeric(x) ||
      length(x) != 1L ||
      is.na(x) ||
      x <= 0 ||
      (!allow_inf && !is.finite(x))
  ) {
    zufuzz_abort(
      sprintf(
        "zufuzz: `%s` must be one positive number of seconds%s",
        name,
        if (allow_inf) ", or Inf" else ""
      ),
      "zufuzz_bad_argument"
    )
  }
  invisible(as.double(x))
}

# A run budget: one positive whole number, or Inf.
check_runs <- function(x, name = "runs") {
  if (
    !is.numeric(x) ||
      length(x) != 1L ||
      is.na(x) ||
      x < 1 ||
      (is.finite(x) && x != floor(x))
  ) {
    zufuzz_abort(
      sprintf("zufuzz: `%s` must be a positive whole number, or Inf", name),
      "zufuzz_bad_argument"
    )
  }
  invisible(as.double(x))
}

# TRUE or FALSE, and nothing else.
check_flag <- function(x, name) {
  if (!is.logical(x) || length(x) != 1L || is.na(x)) {
    zufuzz_abort(
      sprintf("zufuzz: `%s` must be TRUE or FALSE", name),
      "zufuzz_bad_argument"
    )
  }
  invisible(x)
}
