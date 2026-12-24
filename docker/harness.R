# The image's harness (docker/verify-image.R): an instrumented R branch in
# front of one of the native fixture's defects. One file for every
# configuration, as a real harness would be:
#
#   ZUFUZZ_DOCKER_ENGINE  fuzz()'s engine: "auto" (the default) is the AFL++
#                         worker under afl-fuzz and run-once without it;
#                         "libfuzzer" is the companion's in-process engine
#   ZUFUZZ_DOCKER_TARGET  "consume" (the heap overflow behind "ZUFZ") or
#                         "recurse" (the unbounded recursion behind "ZUSO")
library(zufuzz)
library(zufuzzasan)

# Branches, so that AFL++ finds the map non-empty and libFuzzer has R sites.
route <- function(data) {
  if (length(data) >= 4L && data[[1L]] == as.raw(0x5a)) {
    if (data[[2L]] == as.raw(0x55)) {
      return("prefix")
    }
    return("first byte")
  }
  "neither"
}
instrument("route")

target <- switch(
  Sys.getenv("ZUFUZZ_DOCKER_TARGET", "consume"),
  consume = zufuzzasan::consume,
  recurse = zufuzzasan::recurse,
  stop("ZUFUZZ_DOCKER_TARGET must be consume or recurse")
)

fuzz(
  function(data) {
    route(data)
    target(data)
  },
  engine = Sys.getenv("ZUFUZZ_DOCKER_ENGINE", "auto"),
  quiet = TRUE
)
