# Fixture: harness-error.R's target, run with an artifact_dir of its own
# (#155). Under fuzz_file(), replay() and minimize() its findings must still
# land where ZUFUZZ_ARTIFACT_DIR says, or none of the three can see them.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  if (length(data) >= 2L && identical(as.integer(data[1:2]), c(122L, 102L))) {
    stop("zufuzz fixture: magic prefix reached")
  }
  invisible(NULL)
}

fuzz(
  target,
  engine = "none",
  quiet = TRUE,
  artifact_dir = Sys.getenv("ZUFUZZ_FIXTURE_OWN_DIR", unset = "my-findings")
)
