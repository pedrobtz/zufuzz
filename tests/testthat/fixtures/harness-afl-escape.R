# Fixture: an AFL worker whose child fails in a way tryCatch(error =) does
# not see (#152). ZUFUZZ_ESCAPE_MODE picks it:
#   - "condition": the target calls stop() with a condition that is not an
#     error, which a tryCatch(error =) does not catch;
#   - "before_each": before_each() fails before the target runs.
# Either way the child must die of SIGABRT and never reach R's exit path,
# which would delete the fork server's tempdir() (#39).
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

tempdir_file <- Sys.getenv("ZUFUZZ_MOCK_TEMPDIR")
if (nzchar(tempdir_file)) {
  writeLines(tempdir(), tempdir_file)
}

shape <- function(data) {
  if (length(data) > 2L) "long" else "short"
}
instrument("shape")
zufuzz:::counter_attach("afl", raw(64))

mode <- Sys.getenv("ZUFUZZ_ESCAPE_MODE")
fuzz(
  function(data) {
    shape(data)
    writeBin(data, tempfile("child-"))
    if (identical(mode, "condition")) {
      stop(structure(
        class = c("fixture_condition", "condition"),
        list(message = "not an error", call = NULL)
      ))
    }
    NULL
  },
  before_each = if (identical(mode, "before_each")) {
    function() stop("the fixture's setup failed")
  },
  engine = "afl",
  quiet = TRUE
)
