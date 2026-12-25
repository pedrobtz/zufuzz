# Fixture: an error raised by a call with a non-ASCII string constant
# (#158). The source stays ASCII; the parsed string is UTF-8 in any locale,
# and deparse() writes it differently in a UTF-8 locale and in C.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  if (length(data) >= 1L && data[[1L]] == as.raw(1)) {
    stop("valeur caf\u00e9 invalide \u2603")
  }
  invisible(NULL)
}

fuzz(target, engine = "none", quiet = TRUE)
