# Fixture: kills its own R process on an input beginning with "zf" (#208),
# the way a native crash or a fatal sanitizer report ends a target, and
# raises an R error on an input that is exactly "boom", so a test can tell
# that the batch went on past the death. SIGKILL, so no handler of R's or of
# a sanitizer's runs and nothing is written after it; on Windows pskill()
# terminates the process and the signal is ignored.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  if (length(data) >= 2L && identical(as.integer(data[1:2]), c(122L, 102L))) {
    tools::pskill(Sys.getpid(), tools::SIGKILL)
    Sys.sleep(30)
  }
  if (identical(data, charToRaw("boom"))) {
    stop("zufuzz fixture: the input after the death")
  }
  invisible(NULL)
}

fuzz(target, engine = "none", quiet = TRUE)
