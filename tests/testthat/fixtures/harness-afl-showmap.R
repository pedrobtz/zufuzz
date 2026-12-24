# Fixture for the edge-map test (#56): straight-line code with one branch
# and no loop, so the sites an input runs are hit once each, in the order of
# their ids. Run-once, ZUFUZZ_TEST_COVERAGE names where the counters'
# report goes; under afl-showmap, ZUFUZZ_TEST_SHM_RECORD names where the
# shared-memory id the supervisor gave goes. No comparison site: `>` is not
# one, so no probe other than the counters' writes the map.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

record <- Sys.getenv("ZUFUZZ_TEST_SHM_RECORD")
if (nzchar(record)) {
  writeLines(Sys.getenv("__AFL_SHM_ID"), record)
}

route <- function(data) {
  n <- length(data)
  kind <- "none"
  if (n > 1L) {
    kind <- "long"
  } else {
    kind <- "short"
  }
  paste(kind, n)
}
instrument("route")

coverage <- Sys.getenv("ZUFUZZ_TEST_COVERAGE")
fuzz(
  function(data) invisible(route(data)),
  engine = "auto",
  quiet = TRUE,
  coverage_out = if (nzchar(coverage)) coverage
)
