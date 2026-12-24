# The toy harness the smoke workflow fuzzes. Deliberately easy: the point is
# that the machinery still works end to end, not that the search is clever.
#
# One file for both engines, as a real harness would be.
# ZUFUZZ_SMOKE_ENGINE is fuzz()'s engine: "auto" (the default) is the AFL++
# worker under afl-fuzz and run-once without it; "libfuzzer" is the
# zufuzz.libfuzzer companion's in-process engine.
library(zufuzz)

decode <- function(data) {
  if (length(data) >= 1L && data[[1L]] == as.raw(0x7a)) {
    if (length(data) >= 2L && data[[2L]] == as.raw(0x66)) {
      stop("zufuzz smoke: reached the guarded branch")
    }
    return("first byte")
  }
  "neither"
}
instrument("decode")

fuzz(
  function(data) decode(data),
  engine = Sys.getenv("ZUFUZZ_SMOKE_ENGINE", "auto"),
  quiet = TRUE
)
