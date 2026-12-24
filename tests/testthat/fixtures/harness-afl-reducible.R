# Fixture for minimize(accelerate = TRUE) under afl-tmin (#66): fails
# whenever the marker appears anywhere in the input, like
# harness-reducible.R, but with engine = "auto", so under afl-tmin it is a
# worker that reads its input from stdin, and run by replay() it runs once.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  text <- rawToChar(data[data != as.raw(0)])
  Encoding(text) <- "UTF-8"
  if (!isTRUE(validUTF8(text))) {
    text <- ""
  }
  if (grepl("zf", text, fixed = TRUE)) {
    stop("zufuzz fixture: marker present")
  }
  invisible(NULL)
}
instrument("target")

fuzz(target, engine = "auto", quiet = TRUE)
