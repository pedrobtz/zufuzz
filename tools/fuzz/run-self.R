#!/usr/bin/env Rscript
# Fuzzes zufuzz with zufuzz (#54; fuzz.yaml's `self` job): each harness in
# this directory under AFL++, with a fixed seed, for ZUFUZZ_SELF_SECONDS
# (default 60), from its seeds in corpus/<name>/.
#
# A harness's oracle that fails is an R error, which AFL records as a
# crash and fuzz_file() reports as a `finding`: this script then prints it
# and exits 1. A campaign that never started (`infrastructure`) fails too,
# since it would otherwise look like a clean run. Needs zufuzz installed and
# afl-fuzz on PATH.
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
if (!engine_available("afl")) {
  cat("==self== afl-fuzz is not on PATH\n")
  quit(save = "no", status = 1L)
}

failed <- character(0)
for (name in names) {
  harness <- file.path(here, sprintf("harness-%s.R", name))
  corpus <- file.path(here, "corpus", name)
  cat(sprintf("\n==self== %s: %g s under AFL++\n", name, seconds))
  result <- fuzz_file(
    harness,
    corpus = corpus,
    engine = "afl",
    time_limit = seconds,
    seed = 1,
    artifact_dir = file.path(".zufuzz", "artifacts", name),
    quiet = TRUE
  )
  cat(sprintf("==self== %s: %s\n", name, result$stop_reason))
  if (identical(result$stop_reason, "finding")) {
    cat("  artifact: ", result$finding$artifact, "\n", sep = "")
    cat("  ", result$finding$message %||% "", "\n", sep = "")
    out <- replay(harness, result$finding$artifact)
    cat(out$stderr %||% "", "\n")
    failed <- c(failed, name)
  } else if (!identical(result$stop_reason, "budget")) {
    cat(result$stderr, "\n")
    failed <- c(failed, name)
  }
}

if (length(failed)) {
  cat("\n==self== failed:", paste(failed, collapse = ", "), "\n")
  quit(save = "no", status = 1L)
}
cat("\n==self== ok: no oracle failed\n")
