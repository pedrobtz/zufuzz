# Classed conditions.
#
# Every refusal zufuzz raises on purpose carries a class, so a caller can
# catch it without matching message text: the specific class first, then
# `zufuzz_error` (or `zufuzz_warning`). Native code raises the same ones
# through zufuzz_abort(), on its error paths only.
#
#   zufuzz_bad_argument        an argument the call cannot honour
#   zufuzz_invalid_provider    a data provider whose native state is gone
#   zufuzz_input_too_large     an AFL input past afl_input_cap
#   zufuzz_map_wrap            more sites than the AFL map has slots (warning)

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
