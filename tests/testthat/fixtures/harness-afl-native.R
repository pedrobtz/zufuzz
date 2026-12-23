# Fixture harness for a real campaign whose finding is a native death: on the
# nested "zf" prefix the target raises SIGSEGV, as a crash in compiled code
# would, and leaves no R error and no report. It is harness-afl.R with the
# error replaced by the signal, so the campaign that finds one finds the
# other.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

classify <- function(data) {
  if (length(data) >= 1L && data[[1L]] == as.raw(0x7a)) {
    if (length(data) >= 2L && data[[2L]] == as.raw(0x66)) {
      # SIGSEGV is 11 on Linux, macOS and the BSDs.
      tools::pskill(Sys.getpid(), 11L)
      Sys.sleep(10)
    }
    return("first byte only")
  }
  "neither"
}
instrument("classify")

fuzz(function(data) classify(data), engine = "auto", quiet = TRUE)
