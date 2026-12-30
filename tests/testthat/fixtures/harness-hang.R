# Fixture: never returns on an input beginning with "zf" (#205), and raises
# an R error on an input that is exactly "boom", so a test can tell that the
# batch went on past the hang. Any other input returns at once.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  if (length(data) >= 2L && identical(as.integer(data[1:2]), c(122L, 102L))) {
    repeat {
      Sys.sleep(1)
    }
  }
  if (identical(data, charToRaw("boom"))) {
    stop("zufuzz fixture: the input after the hang")
  }
  invisible(NULL)
}

fuzz(target, engine = "none", quiet = TRUE)
