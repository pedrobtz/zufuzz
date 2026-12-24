# Per-execution cost of an engine on branch-heavy R (bench/engines.R): a
# byte-wise decoder where nearly every statement is a probe site, the
# worst case of bench/overhead.R's probe row. ZUFUZZ_BENCH_ARM as in
# nested.R: "unguided" instruments entry() alone.
library(zufuzz)

decode <- function(data) {
  total <- 0L
  for (b in as.integer(data)) {
    if (b %% 2L == 0L) {
      total <- total + b
    } else if (b %% 3L == 0L) {
      total <- total - b
    } else if (b > 200L) {
      total <- total * 2L
    } else {
      total <- total + 1L
    }
    # Both ways: unbounded below, `total * 2L` overflows to NA.
    if (total > 1000L || total < -1000L) {
      total <- total %% 1000L
    }
  }
  total
}
entry <- function(data) decode(data)

arm <- Sys.getenv("ZUFUZZ_BENCH_ARM", "guided")
stopifnot(arm %in% c("guided", "unguided"))
if (identical(arm, "guided")) {
  instrument("decode", "entry")
} else {
  instrument("entry")
}

fuzz(
  function(data) entry(data),
  engine = Sys.getenv("ZUFUZZ_BENCH_ENGINE", "auto"),
  quiet = TRUE
)
