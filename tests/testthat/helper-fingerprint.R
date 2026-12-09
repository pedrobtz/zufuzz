# Helpers for the fingerprint and sanitizer tests (see helper-launch.R for
# why they live here).

condition_from <- function(expr) {
  tryCatch(expr, error = function(e) e)
}

log_fixture <- function(name) {
  readLines(test_path("fixtures", "sanitizer", name), warn = FALSE)
}

# The real in-process capture with its package frame renamed and moved: how
# two defects in one package differ (#43).
renamed_report <- function(symbol, file = "consume.c", line = 21L) {
  gsub(
    "C_consume /home/runner/work/zufuzz/zufuzz/docker/fixture/zufuzzasan/src/consume.c:21",
    sprintf(
      "%s /home/runner/work/zufuzz/zufuzz/docker/fixture/zufuzzasan/src/%s:%d",
      symbol,
      file,
      line
    ),
    log_fixture("asan-glibc-fortified.log"),
    fixed = TRUE
  )
}
