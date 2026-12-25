#!/usr/bin/env Rscript
# Fuzzes zufuzz with zufuzz (#54; fuzz.yaml's `self` job): each harness in
# this directory under AFL++, with a fixed seed, for ZUFUZZ_SELF_SECONDS
# (default 60), from its seeds in corpus/<name>/.
#
# A harness's oracle that fails is an R error, which AFL records as a
# crash and fuzz_file() reports as a `finding`: this script then prints it
# and exits 1. A campaign that never started (`infrastructure`) fails too,
# since it would otherwise look like a clean run, and so does a `budget`
# whose campaign ran fewer than ZUFUZZ_SELF_MIN_EXECS inputs (default 100,
# read from AFL's fuzzer_stats), which would pass having tested nothing
# (#169). Needs zufuzz installed and afl-fuzz on PATH.
#
#   Rscript tools/fuzz/run-self.R            # every harness
#   Rscript tools/fuzz/run-self.R draw       # one
library(zufuzz)

here <- dirname(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
))
names <- commandArgs(trailingOnly = TRUE)
if (!length(names)) {
  names <- c("sanitizer", "provider", "draw")
}
seconds <- as.numeric(Sys.getenv("ZUFUZZ_SELF_SECONDS", "60"))
min_execs <- as.numeric(Sys.getenv("ZUFUZZ_SELF_MIN_EXECS", "100"))

# execs_done from every fuzzer_stats under an AFL output directory, summed;
# 0 when there is none, which is itself a campaign that ran nothing.
afl_execs_done <- function(out_dir) {
  files <- list.files(
    out_dir,
    pattern = "^fuzzer_stats$",
    recursive = TRUE,
    full.names = TRUE
  )
  total <- 0
  for (f in files) {
    line <- grep("^execs_done\\s*:", readLines(f, warn = FALSE), value = TRUE)
    if (length(line)) {
      total <- total + as.numeric(sub("^execs_done\\s*:\\s*", "", line[[1L]]))
    }
  }
  total
}

if (!engine_available("afl")) {
  cat("==self== afl-fuzz is not on PATH\n")
  quit(save = "no", status = 1L)
}

failed <- character(0)
for (name in names) {
  harness <- file.path(here, sprintf("harness-%s.R", name))
  corpus <- file.path(here, "corpus", name)
  cat(sprintf("\n==self== %s: %g s under AFL++\n", name, seconds))
  artifact_dir <- file.path(".zufuzz", "artifacts", name)
  result <- fuzz_file(
    harness,
    corpus = corpus,
    engine = "afl",
    time_limit = seconds,
    seed = 1,
    artifact_dir = artifact_dir,
    quiet = TRUE
  )
  execs <- afl_execs_done(file.path(artifact_dir, "afl"))
  cat(sprintf(
    "==self== %s: %s, %.0f executions\n",
    name,
    result$stop_reason,
    execs
  ))
  if (identical(result$stop_reason, "finding")) {
    cat("  artifact: ", result$finding$artifact, "\n", sep = "")
    cat("  ", result$finding$message %||% "", "\n", sep = "")
    out <- replay(harness, result$finding$artifact)
    cat(out$stderr %||% "", "\n")
    failed <- c(failed, name)
  } else if (!identical(result$stop_reason, "budget")) {
    cat(result$stderr, "\n")
    failed <- c(failed, name)
  } else if (execs < min_execs) {
    cat(sprintf(
      "==self== %s: fewer than %.0f executions; the oracle was barely run\n",
      name,
      min_execs
    ))
    failed <- c(failed, name)
  }
}

if (length(failed)) {
  cat("\n==self== failed:", paste(failed, collapse = ", "), "\n")
  quit(save = "no", status = 1L)
}
cat("\n==self== ok: no oracle failed\n")
