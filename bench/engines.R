#!/usr/bin/env Rscript
# Per-execution cost per engine, in-process (the zufuzz.libfuzzer
# companion) against worker (AFL++), and sustained-run RSS (roadmap Stage
# 12, design section 14). bench/overhead.R measures the probe, the provider
# and the run-once loop with no engine; this measures what an execution
# costs under each engine, on four harnesses (bench/harnesses/: empty,
# branch-heavy R, a thin .Call wrapper, one real package), with the target
# instrumented and without.
#
#   Rscript bench/engines.R --engine=libfuzzer --out=DIR
#   Rscript bench/engines.R --engine=afl --out=DIR
#
# Writes DIR/engines.csv (one row per harness and arm), DIR/rss.csv (the
# target process's RSS sampled through a long run) and DIR/manifest.json.

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
source(file.path(script_dir, "lib.R"))
source(file.path(script_dir, "config.R"))

opts <- bench_options(list(
  engine = NA_character_,
  out = NA_character_,
  execs = NA_character_,
  rss_seconds = NA_character_
))
engine <- opts$engine
if (!engine %in% c("libfuzzer", "afl") || is.na(opts$out)) {
  bench_abort(
    "usage: engines.R --engine=libfuzzer|afl --out=DIR",
    "bench_usage"
  )
}
cfg <- bench_config$engines
execs <- if (is.na(opts$execs)) cfg$execs[[engine]] else as.numeric(opts$execs)
rss_seconds <- if (is.na(opts$rss_seconds)) {
  bench_config$rss$seconds
} else {
  as.numeric(opts$rss_seconds)
}

suppressMessages(library(zufuzz))
out <- opts$out
dir.create(file.path(out, "logs"), recursive = TRUE, showWarnings = FALSE)
write_manifest(
  out,
  bench_manifest(list(
    script = "engines.R",
    engine = engine,
    execs = execs,
    max_len = cfg$max_len,
    rss_seconds = rss_seconds,
    afl_timeout_ms = if (identical(engine, "afl")) bench_config$afl_timeout_ms,
    seed_input = "aaaa"
  ))
)

harness_path <- function(name) {
  file.path(script_dir, "harnesses", paste0(name, ".R"))
}

# -- per-execution cost --------------------------------------------------

rows <- list()
for (h in cfg$harnesses) {
  arms <- if (identical(h, "empty")) "guided" else c("guided", "unguided")
  for (arm in arms) {
    if (identical(engine, "libfuzzer")) {
      r <- run_libfuzzer_campaign(
        harness_path(h),
        seed = 1,
        arm = arm,
        runs = execs,
        extra = paste0("-max_len=", cfg$max_len)
      )
      engine_rate <- r$parsed$exec_per_sec
      peak <- r$parsed$peak_rss_mb
      timeouts <- NA_real_
    } else {
      r <- run_afl_campaign(
        harness_path(h),
        seed = 1,
        arm = arm,
        runs = execs,
        timeout_ms = bench_config$afl_timeout_ms
      )
      engine_rate <- r$stats$execs_per_sec %||% NA_real_
      peak <- r$stats$peak_rss_mb %||% NA_real_
      timeouts <- r$timeouts
    }
    writeLines(
      r$log,
      file.path(out, "logs", sprintf("%s-%s-%s.log", engine, h, arm))
    )
    unlink(r$dir, recursive = TRUE)
    row <- data.frame(
      engine = engine,
      harness = h,
      arm = if (identical(arm, "guided")) "instrumented" else "entry-only",
      execs = r$execs,
      seconds = round(r$seconds, 3),
      exec_per_sec = round(r$execs / r$seconds, 1),
      engine_exec_per_sec = engine_rate,
      peak_rss_mb = peak,
      timeouts = timeouts,
      status = r$status,
      solved = r$solved,
      stringsAsFactors = FALSE
    )
    cat(sprintf(
      "%-9s %-8s %-12s %8.0f execs %7.1f s %9.1f exec/s\n",
      engine,
      h,
      row$arm,
      row$execs,
      row$seconds,
      row$exec_per_sec
    ))
    rows[[length(rows) + 1L]] <- row
    utils::write.csv(
      do.call(rbind, rows),
      file.path(out, "engines.csv"),
      row.names = FALSE
    )
  }
}

# -- sustained-run RSS ---------------------------------------------------

# The package harness, instrumented, for rss_seconds, sampling the RSS of
# the process that runs the target every 10 seconds: under the companion
# the Rscript itself, which runs every input; under AFL++ the fork server,
# the R process every child is forked from.
target_rss_mb <- function(proc) {
  h <- ps::ps_handle(proc$get_pid())
  if (identical(engine, "afl")) {
    kids <- tryCatch(ps::ps_children(h), error = function(e) list())
    if (!length(kids)) {
      return(NA_real_)
    }
    # The fork server is afl-fuzz's oldest child; the others are inputs.
    started <- vapply(
      kids,
      function(k) as.numeric(ps::ps_create_time(k)),
      numeric(1)
    )
    h <- kids[[which.min(started)]]
  }
  tryCatch(ps::ps_memory_info(h)[["rss"]] / 2^20, error = function(e) NA_real_)
}

d <- campaign_dir(list(charToRaw("{\"a\": [1, 2]}")))
child_env <- c(
  Sys.getenv(),
  ZUFUZZ_BENCH_ARM = "guided",
  ZUFUZZ_ARTIFACT_DIR = d$artifacts,
  R_NO_SEGV_HANDLER = "1"
)
if (identical(engine, "libfuzzer")) {
  child_env[["ZUFUZZ_BENCH_ENGINE"]] <- "libfuzzer"
  cmd <- rscript()
  args <- c(
    "--vanilla",
    normalizePath(harness_path("package")),
    d$corpus,
    "-seed=1",
    paste0("-max_total_time=", rss_seconds),
    paste0("-max_len=", cfg$max_len)
  )
} else {
  child_env[["ZUFUZZ_BENCH_ENGINE"]] <- "auto"
  child_env[c("AFL_SKIP_BIN_CHECK", "AFL_NO_UI", "AFL_SKIP_CPUFREQ")] <- "1"
  cmd <- Sys.which("afl-fuzz")
  args <- afl_args(
    d$corpus,
    file.path(d$wd, "afl"),
    seed = 1,
    runs = NULL,
    seconds = rss_seconds,
    timeout_ms = bench_config$afl_timeout_ms,
    target = c(rscript(), "--vanilla", normalizePath(harness_path("package")))
  )
}
proc <- processx::process$new(
  cmd,
  args,
  wd = d$wd,
  env = child_env,
  stdout = file.path(out, "logs", sprintf("%s-rss.log", engine)),
  stderr = "2>&1",
  cleanup_tree = TRUE
)
started <- Sys.time()
samples <- list()
while (proc$is_alive()) {
  proc$wait(10000)
  t <- as.numeric(difftime(Sys.time(), started, units = "secs"))
  if (proc$is_alive()) {
    samples[[length(samples) + 1L]] <- data.frame(
      engine = engine,
      seconds = round(t, 1),
      rss_mb = round(target_rss_mb(proc), 2)
    )
  }
  if (t > rss_seconds * 3 + 120) {
    proc$kill_tree()
  }
}
series <- do.call(rbind, samples)
utils::write.csv(series, file.path(out, "rss.csv"), row.names = FALSE)
unlink(d$wd, recursive = TRUE)

print(do.call(rbind, rows))
cat("\nRSS of the target process (MB):\n")
print(summary(series$rss_mb))
if (nrow(series) < 3L || anyNA(series$rss_mb)) {
  cat("bench: the RSS series is too short or incomplete\n")
  quit(save = "no", status = 1L)
}
