# Per-execution cost of an engine on a thin .Call wrapper (bench/engines.R):
# jsonlite::base64_dec(), a type check in front of one .Call. jsonlite is
# one of zufuzz's Imports, so it is installed wherever zufuzz is.
# ZUFUZZ_BENCH_ARM as in nested.R: "unguided" instruments entry() alone.
library(zufuzz)

# Most inputs are not base64, and the error that says so is the expected
# outcome: the measurement is the cost of running inputs, not of findings.
entry <- function(data) {
  tryCatch(jsonlite::base64_dec(data), error = function(e) NULL)
  invisible(NULL)
}

arm <- Sys.getenv("ZUFUZZ_BENCH_ARM", "guided")
stopifnot(arm %in% c("guided", "unguided"))
if (identical(arm, "guided")) {
  instrument("jsonlite::base64_dec", "entry")
} else {
  instrument("entry")
}

fuzz(
  function(data) entry(data),
  engine = Sys.getenv("ZUFUZZ_BENCH_ENGINE", "auto"),
  quiet = TRUE
)
