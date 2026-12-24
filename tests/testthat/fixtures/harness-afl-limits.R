# Fixture for the afl-fuzz flags test (#65): records the address-space
# limit the process runs under, read from /proc/self/limits, to the file
# ZUFUZZ_TEST_LIMITS names. afl-fuzz sets its -m as RLIMIT_AS before it
# starts the target, so this is the limit as the target received it.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

out <- Sys.getenv("ZUFUZZ_TEST_LIMITS")
if (nzchar(out) && file.exists("/proc/self/limits")) {
  writeLines(readLines("/proc/self/limits"), out)
}

shape <- function(data) {
  if (length(data) > 4L) "long" else "short"
}
instrument("shape")

fuzz(function(data) invisible(shape(data)), engine = "auto", quiet = TRUE)
