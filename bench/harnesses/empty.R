# Per-execution cost of an engine (bench/engines.R): a target that does
# nothing. One probe, at entry, because AFL++ refuses a target whose map
# stays all zero; both arms are this same program.
library(zufuzz)

entry <- function(data) invisible(NULL)
instrument("entry")

fuzz(
  function(data) entry(data),
  engine = Sys.getenv("ZUFUZZ_BENCH_ENGINE", "auto"),
  quiet = TRUE
)
