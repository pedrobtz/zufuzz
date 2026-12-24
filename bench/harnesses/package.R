# Per-execution cost and sustained RSS on one real package
# (bench/engines.R): jsonlite::fromJSON() over the input as text, with all
# of jsonlite's R code instrumented. Invalid JSON is the expected outcome
# of most inputs, so a parse error is caught: the measurement is the cost
# of running inputs, not of findings. ZUFUZZ_BENCH_ARM as in nested.R:
# "unguided" instruments entry() alone.
library(zufuzz)
# instrument_package() selects loaded namespaces only.
loadNamespace("jsonlite")

entry <- function(data) {
  text <- rawToChar(data[data != as.raw(0L)])
  tryCatch(jsonlite::fromJSON(text), error = function(e) NULL)
  invisible(NULL)
}

arm <- Sys.getenv("ZUFUZZ_BENCH_ARM", "guided")
stopifnot(arm %in% c("guided", "unguided"))
if (identical(arm, "guided")) {
  instrument_package("jsonlite")
  instrument("entry")
} else {
  instrument("entry")
}

fuzz(
  function(data) entry(data),
  engine = Sys.getenv("ZUFUZZ_BENCH_ENGINE", "auto"),
  quiet = TRUE
)
