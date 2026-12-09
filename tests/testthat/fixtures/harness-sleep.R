# Fixture: each input takes ZUFUZZ_TEST_SLEEP seconds, and an input that is
# exactly "zf" then raises an error. Used to straddle the timeouts and time
# budgets of replay(), minimize() and fuzz_file() (#81).
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

pause <- as.numeric(Sys.getenv("ZUFUZZ_TEST_SLEEP", unset = "0"))

target <- function(data) {
  Sys.sleep(pause)
  if (identical(data, charToRaw("zf"))) {
    stop("zufuzz fixture: a slow defect")
  }
  invisible(NULL)
}
# AFL aborts on an all-zero map after its dry run, so the target is
# instrumented; run-once does not mind.
instrument("target")

fuzz(target, engine = "auto", quiet = TRUE)
