#!/usr/bin/env Rscript
# Guided against unguided (roadmap Stage 12, Gate C): bench/harnesses/
# nested.R under one engine, each predeclared seed once per arm, at equal
# wall time and, read from the same runs, at equal executions
# (bench/config.R says why that is the same as an execution budget).
#
#   Rscript bench/guided.R --engine=libfuzzer --out=DIR [--seeds=1:30]
#   Rscript bench/guided.R --engine=afl --out=DIR [--seeds=1:30]
#
# Writes DIR/runs.csv, one row per campaign, every seed whether it solved
# or not, DIR/manifest.json, and each campaign's log under DIR/logs/.
# Needs zufuzz, and the engine: afl-fuzz on PATH, or the zufuzz.libfuzzer
# companion. Linux; the analysis is bench/analyse.R.

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
source(file.path(script_dir, "lib.R"))
source(file.path(script_dir, "config.R"))

opts <- bench_options(list(
  engine = NA_character_,
  out = NA_character_,
  seeds = NA_character_,
  execs = NA_character_,
  seconds = NA_character_
))
engine <- opts$engine
if (!engine %in% c("libfuzzer", "afl") || is.na(opts$out)) {
  bench_abort(
    "usage: guided.R --engine=libfuzzer|afl --out=DIR [--seeds=1:30]",
    "bench_usage"
  )
}
budget <- bench_config$guided[[engine]]
if (!is.na(opts$execs)) {
  budget$execs <- as.numeric(opts$execs)
}
if (!is.na(opts$seconds)) {
  budget$seconds <- as.numeric(opts$seconds)
}
seeds <- if (is.na(opts$seeds)) bench_config$seeds else parse_seeds(opts$seeds)

suppressMessages(library(zufuzz))
harness <- file.path(script_dir, "harnesses", "nested.R")
out <- opts$out
dir.create(file.path(out, "logs"), recursive = TRUE, showWarnings = FALSE)
write_manifest(
  out,
  bench_manifest(list(
    script = "guided.R",
    engine = engine,
    seeds = seeds,
    budget_execs = budget$execs,
    budget_seconds = budget$seconds,
    afl_timeout_ms = if (identical(engine, "afl")) bench_config$afl_timeout_ms,
    seed_input = "aaaa"
  ))
)

run_one <- function(arm, seed) {
  if (identical(engine, "libfuzzer")) {
    r <- run_libfuzzer_campaign(harness, seed, arm, seconds = budget$seconds)
    peak <- r$parsed$peak_rss_mb
    timeouts <- NA_real_
  } else {
    r <- run_afl_campaign(
      harness,
      seed,
      arm,
      seconds = budget$seconds,
      timeout_ms = bench_config$afl_timeout_ms
    )
    peak <- r$stats$peak_rss_mb %||% NA_real_
    timeouts <- r$timeouts
  }
  writeLines(
    r$log,
    file.path(out, "logs", sprintf("%s-%s-%02d.log", engine, arm, seed))
  )
  unlink(r$dir, recursive = TRUE)
  data.frame(
    engine = engine,
    arm = arm,
    seed = seed,
    solved = r$solved,
    execs = r$execs,
    seconds = round(r$seconds, 3),
    status = r$status,
    budget_execs = budget$execs,
    budget_seconds = budget$seconds,
    peak_rss_mb = peak,
    timeouts = timeouts,
    stringsAsFactors = FALSE
  )
}

rows <- list()
for (seed in seeds) {
  for (arm in c("guided", "unguided")) {
    row <- run_one(arm, seed)
    cat(sprintf(
      "%-9s %-8s seed %2d: %-8s %9.0f execs %8.1f s\n",
      engine,
      arm,
      seed,
      if (row$solved) "solved" else "unsolved",
      row$execs,
      row$seconds
    ))
    rows[[length(rows) + 1L]] <- row
    # Written after every campaign, so a cancelled job keeps what it ran.
    utils::write.csv(
      do.call(rbind, rows),
      file.path(out, "runs.csv"),
      row.names = FALSE
    )
  }
}

runs <- do.call(rbind, rows)
if (anyNA(runs$execs)) {
  cat("\nbench: some campaigns reported no execution count; see logs/\n")
  quit(save = "no", status = 1L)
}
print(summarise_arms(runs))
print(compare_arms(runs))
