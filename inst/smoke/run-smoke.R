#!/usr/bin/env Rscript
# Bounded, seeded, and it fails loudly rather than passing quietly.
#
#   Rscript inst/smoke/run-smoke.R afl        # AFL++ (the default)
#   Rscript inst/smoke/run-smoke.R libfuzzer  # the zufuzz.libfuzzer companion
#
# The failure mode worth guarding against is not "the campaign found nothing".
# It is "the campaign never started" -- a harness that cannot speak the
# protocol, an engine that aborted, or a harness that fell back to run-once
# -- which without these checks looks exactly like a clean run.
library(zufuzz)

engine <- commandArgs(trailingOnly = TRUE)[1L]
if (is.na(engine)) {
  engine <- "afl"
}
if (!engine %in% c("afl", "libfuzzer")) {
  stop("run-smoke.R: the engine must be afl or libfuzzer, not ", engine)
}

harness <- system.file("smoke", "harness.R", package = "zufuzz")
stopifnot(nzchar(harness))

corpus <- tempfile("smoke-corpus-")
dir.create(corpus, recursive = TRUE)
# Seeded one byte from the guarded branch, so the run is quick and its
# outcome does not depend on the mutator getting lucky.
writeBin(charToRaw("za"), file.path(corpus, "seed"))

cat("engines available:\n")
print(engines())

artifact_dir <- file.path(".zufuzz", "artifacts", engine)

result <- if (identical(engine, "afl")) {
  fuzz_file(
    harness,
    corpus = corpus,
    engine = "afl",
    time_limit = 60,
    seed = 1,
    artifact_dir = artifact_dir,
    quiet = FALSE
  )
} else {
  # The companion is not an engine fuzz_file() launches: the harness's own
  # fuzz() hands the process to it, so the launcher runs the script as it
  # would run it once, and libFuzzer reads the corpus, -seed and -runs.
  if (!requireNamespace("zufuzz.libfuzzer", quietly = TRUE)) {
    cat("\n==smoke== the zufuzz.libfuzzer companion is not installed\n")
    quit(save = "no", status = 1L)
  }
  fuzz_file(
    harness,
    corpus = corpus,
    engine = "none",
    runs = 100000,
    time_limit = 300,
    seed = 1,
    artifact_dir = artifact_dir,
    env = c(ZUFUZZ_SMOKE_ENGINE = "libfuzzer"),
    quiet = FALSE
  )
}

if (identical(result$stop_reason, "infrastructure")) {
  cat("\n==smoke== the campaign never started:\n", result$stderr, "\n")
  quit(save = "no", status = 1L)
}
if (!identical(result$stop_reason, "finding")) {
  cat("\n==smoke== expected a finding, got", result$stop_reason, "\n")
  cat(result$stderr, "\n")
  quit(save = "no", status = 1L)
}

# A finding the harness made by running its inputs once would pass both
# checks above; the sidecar names the engine that actually ran the input.
found_by <- result$finding$sidecar$engine
if (!identical(found_by, engine)) {
  cat(
    "\n==smoke== the finding came from engine",
    format(found_by),
    "rather than",
    engine,
    "\n"
  )
  quit(save = "no", status = 1L)
}

# And the finding has to survive a fresh, uninstrumented process.
confirmation <- replay(harness, result$finding$artifact)
cat(
  "\nreplay:",
  confirmation$outcome,
  if (isTRUE(confirmation$confirmed)) "(confirmed)" else "(NOT confirmed)",
  "\n"
)
if (!isTRUE(confirmation$confirmed)) {
  quit(save = "no", status = 1L)
}

cat("\n==smoke== ok:", engine, "\n")
