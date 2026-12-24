# Guided against unguided (bench/guided.R): Gate B's nested prefix. Four
# nested branches, one byte each, so coverage leads an engine through
# "zufz" a byte at a time; unguided, the four bytes together are a 1 in
# 2^32 draw. Every comparison's operand is a call (data[[i]]), so no
# comparison hint helps: this is coverage guidance alone.
#
# ZUFUZZ_BENCH_ARM: "guided" instruments classify() and entry(); "unguided"
# instruments entry() alone, so the map holds one constant counter. Both
# engines see the same program, and AFL++ still has a non-zero map (it
# refuses to start on an all-zero one, R/fuzz.R run_afl_worker()).
# ZUFUZZ_BENCH_ENGINE is fuzz()'s engine: "auto" under afl-fuzz,
# "libfuzzer" for the zufuzz.libfuzzer companion.
library(zufuzz)

classify <- function(data) {
  if (length(data) >= 1L && data[[1L]] == as.raw(0x7a)) {
    if (length(data) >= 2L && data[[2L]] == as.raw(0x75)) {
      if (length(data) >= 3L && data[[3L]] == as.raw(0x66)) {
        if (length(data) >= 4L && data[[4L]] == as.raw(0x7a)) {
          stop("zufuzz bench: reached the nested prefix")
        }
      }
    }
  }
  invisible(NULL)
}
entry <- function(data) classify(data)

arm <- Sys.getenv("ZUFUZZ_BENCH_ARM", "guided")
stopifnot(arm %in% c("guided", "unguided"))
if (identical(arm, "guided")) {
  instrument("classify", "entry")
} else {
  instrument("entry")
}

fuzz(
  function(data) entry(data),
  engine = Sys.getenv("ZUFUZZ_BENCH_ENGINE", "auto"),
  quiet = TRUE
)
