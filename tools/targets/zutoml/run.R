#!/usr/bin/env Rscript
# One seeded campaign over zutoml (roadmap Stage 16; targets.yaml), and what
# it found, in four steps:
#
# 1. seeds: harness.R once over the seed corpus, in run-once mode. AFL++
#    skips a seed that crashes and records nothing for it, so a defect the
#    seeds already reach is found here.
# 2. campaign: harness.R under AFL++ with a fixed seed (-s) and execution
#    budget (-E), the TOML dictionary, and the sanitizer options when this R
#    has a sanitizer runtime (the sanitized worker path, design 10).
# 3. coverage: harness.R once more over the seeds and AFL's queue, with
#    ZUTOML_COVERAGE_OUT set: the sites of zutoml's R code the corpus reaches.
# 4. reference: reference.py over the same corpus, tomllib against zutoml.
#
# Everything lands in --out: summary.json (the numbers and every finding,
# by oracle), coverage.json, reference.json, and the artifacts.
#
#   Rscript tools/targets/zutoml/run.R --out=DIR [--seed=1] [--execs=20000]
#     [--expect=none|validate|roundtrip|reference] [--same-as=SUMMARY]
#
# --expect=none (the default) fails on any finding not in known-findings.tsv
# and on any reference disagreement. A planted build (planted/) names the
# oracle that must catch it, and fails if that oracle stays silent.
# --same-as fails unless this campaign's fingerprints equal those of an
# earlier summary.json: two runs with one -s and -E find the same.
library(zufuzz)

here <- dirname(normalizePath(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
)))
opt <- function(name, default = NULL) {
  hit <- grep(paste0("^--", name, "="), commandArgs(TRUE), value = TRUE)
  if (length(hit)) sub("^[^=]*=", "", hit[[1L]]) else default
}
say <- function(...) cat("==zutoml== ", ..., "\n", sep = "")

out <- opt("out") %||% stop("--out= is required", call. = FALSE)
seed <- as.integer(opt("seed", "1"))
execs <- as.numeric(opt("execs", "20000"))
expect <- opt("expect", "none")
same_as <- opt("same-as")
stopifnot(expect %in% c("none", "validate", "roundtrip", "reference"))
dir.create(out, recursive = TRUE, showWarnings = FALSE)
out <- normalizePath(out)

harness <- file.path(here, "harness.R")
seeds <- file.path(here, "corpus")
dict <- file.path(here, "toml.dict")

# The sanitized worker path as sanitizer.yaml runs it: zutoml built with
# ASan and UBSan (install-zutoml.sh), and the ASan runtime, named by
# ZUTOML_ASAN_RUNTIME, preloaded into every R that runs the harness -- by
# LD_PRELOAD in run-once and replay(), by AFL_PRELOAD under AFL++, so that
# afl-fuzz itself stays unsanitized. ZUTOML_REQUIRE_SANITIZER makes the
# harness refuse to start without the runtime mapped, so a campaign that
# quietly was not sanitized fails instead of passing. AFL++ refuses
# ASAN_OPTIONS without symbolize=0; replay() runs outside AFL, symbolized,
# for the frames a native finding's fingerprint uses.
# Both internal until the stage that exports them.
sanitizer_options <- zufuzz:::sanitizer_options
runtime <- Sys.getenv("ZUTOML_ASAN_RUNTIME")
sanitized <- nzchar(runtime)
san_env <- character(0)
afl_env <- c(
  # Explicit, though AFL++ 4 skips a crashing seed anyway: step 1 has
  # recorded it.
  AFL_SKIP_CRASHES = "1"
)
if (sanitized) {
  if (!file.exists(runtime)) {
    stop("ZUTOML_ASAN_RUNTIME does not exist: ", runtime, call. = FALSE)
  }
  san_env <- c(
    sanitizer_options(),
    ZUTOML_REQUIRE_SANITIZER = "1"
  )
  san_env[["UBSAN_OPTIONS"]] <- paste0(
    san_env[["UBSAN_OPTIONS"]],
    ":abort_on_error=1"
  )
  afl_env <- c(
    afl_env,
    san_env,
    AFL_PRELOAD = runtime
  )
  afl_env[["ASAN_OPTIONS"]] <- paste0(afl_env[["ASAN_OPTIONS"]], ":symbolize=0")
  san_env <- c(san_env, LD_PRELOAD = runtime)
}
say(
  "R ",
  R.version$major,
  ".",
  R.version$minor,
  if (sanitized) {
    paste0(", runtime preloaded: ", runtime)
  } else {
    ", NOT sanitized"
  },
  "; zutoml ",
  format(utils::packageVersion("zutoml")),
  "; seed ",
  seed,
  ", ",
  format(execs, scientific = FALSE),
  " executions; expect ",
  expect
)

# 1. The seeds, once each.
seeds_run <- fuzz_file(
  harness,
  corpus = seeds,
  engine = "none",
  artifact_dir = file.path(out, "artifacts"),
  env = san_env,
  quiet = TRUE
)
say(
  "seeds: ",
  seeds_run$stop_reason,
  ", ",
  length(seeds_run$findings),
  " finding(s)"
)
if (identical(seeds_run$stop_reason, "infrastructure")) {
  cat(seeds_run$stderr, "\n")
  quit(save = "no", status = 1L)
}

# 2. The campaign.
started <- Sys.time()
campaign <- fuzz_file(
  harness,
  corpus = seeds,
  engine = "afl",
  runs = execs,
  seed = seed,
  dict = dict,
  timeout = 10,
  memory = "none",
  artifact_dir = file.path(out, "artifacts"),
  env = afl_env,
  quiet = TRUE
)
say(
  "campaign: ",
  campaign$stop_reason,
  " after ",
  round(as.numeric(difftime(Sys.time(), started, units = "secs"))),
  " s"
)
if (identical(campaign$stop_reason, "infrastructure")) {
  cat(campaign$stderr, "\n")
  quit(save = "no", status = 1L)
}
afl_dir <- file.path(out, "artifacts", "afl", "default")
stats_file <- file.path(afl_dir, "fuzzer_stats")
stats <- if (file.exists(stats_file)) {
  kv <- strsplit(readLines(stats_file), "\\s*:\\s*")
  stats <- stats::setNames(
    lapply(kv, function(p) paste(p[-1L], collapse = ":")),
    vapply(kv, `[[`, "", 1L)
  )
  stats
} else {
  list()
}
num <- function(x) suppressWarnings(as.numeric(x %||% NA))
for (k in c(
  "execs_done",
  "run_time",
  "corpus_count",
  "bitmap_cvg",
  "edges_found",
  "total_edges",
  "stability",
  "slowest_exec_ms",
  "saved_crashes",
  "saved_hangs",
  "cycles_done",
  "afl_version"
)) {
  say("afl ", k, ": ", stats[[k]] %||% "-")
}
queue <- file.path(afl_dir, "queue")

# 3. Coverage of zutoml's R code by the seeds and the queue.
coverage_file <- file.path(out, "coverage.json")
old <- Sys.getenv("ZUTOML_COVERAGE_OUT")
Sys.setenv(ZUTOML_COVERAGE_OUT = coverage_file)
cover_run <- fuzz_file(
  harness,
  corpus = seeds,
  args = if (dir.exists(queue)) queue,
  engine = "none",
  artifact_dir = file.path(out, "coverage-artifacts"),
  env = san_env,
  quiet = TRUE
)
Sys.setenv(ZUTOML_COVERAGE_OUT = old)
coverage <- if (file.exists(coverage_file)) {
  jsonlite::read_json(coverage_file)$summary
} else {
  list(sites = NA, reached = NA, proportion = NA)
}
say(
  "coverage: ",
  coverage$reached,
  " of ",
  coverage$sites,
  " sites of zutoml's R code"
)

# 4. tomllib over the same corpus.
reference_file <- file.path(out, "reference.json")
reference_status <- system2(
  "python3",
  c(
    "-I",
    file.path(here, "reference.py"),
    "--report",
    reference_file,
    "--rscript",
    file.path(R.home("bin"), "Rscript"),
    seeds,
    if (dir.exists(queue)) queue
  )
)
reference <- if (file.exists(reference_file)) {
  jsonlite::read_json(reference_file)
} else {
  list()
}

if (length(san_env)) {
  # replay() runs its child with this process's environment.
  do.call(Sys.setenv, as.list(san_env))
}

# Every finding of steps 1 and 2, by oracle. A native crash or a hang has no
# R condition; replay() reads its sanitizer report for the fingerprint.
# The coverage pass re-runs the seeds, so its findings are step 1's again.
findings <- c(seeds_run$findings, campaign$findings)
describe <- function(f) {
  cond <- f$sidecar$condition
  classes <- unlist(cond$classes)
  fp <- f$fingerprint
  message <- cond$message %||% NA_character_
  if (is.null(cond)) {
    r <- replay(harness, f$artifact, timeout = 120)
    fp <- r$fingerprint %||% NA_character_
    message <- paste("replay:", r$outcome)
    classes <- r$outcome
  }
  oracle <- if ("zutoml_target_oracle_validate" %in% classes) {
    "validate"
  } else if ("zutoml_target_oracle_roundtrip" %in% classes) {
    "roundtrip"
  } else {
    "other"
  }
  list(
    artifact = basename(f$artifact),
    kind = f$kind,
    oracle = oracle,
    fingerprint = fp,
    class = classes[[1L]] %||% NA_character_,
    message = message
  )
}
described <- lapply(findings, describe)
fingerprints <- sort(unique(vapply(
  described,
  function(d) d$fingerprint %||% NA_character_,
  ""
)))

known_file <- file.path(here, "known-findings.tsv")
known <- if (file.exists(known_file)) {
  utils::read.delim(known_file, colClasses = "character")$fingerprint
} else {
  character(0)
}

summary <- list(
  zutoml = format(utils::packageVersion("zutoml")),
  r = paste(R.version$major, R.version$minor, sep = "."),
  sanitized = sanitized,
  runtime = if (sanitized) runtime,
  seed = seed,
  executions_budget = execs,
  expect = expect,
  campaign = list(
    stop_reason = campaign$stop_reason,
    execs_done = num(stats$execs_done),
    execs_per_sec = num(stats$execs_per_sec),
    run_time = num(stats$run_time),
    corpus_count = num(stats$corpus_count),
    seeds = length(list.files(seeds)),
    saved_crashes = num(stats$saved_crashes),
    saved_hangs = num(stats$saved_hangs),
    bitmap_cvg = stats$bitmap_cvg %||% NA,
    afl_version = stats$afl_version %||% NA
  ),
  coverage = coverage,
  reference = list(
    exit = reference_status,
    counts = reference$counts,
    categories = reference$categories,
    failures = length(reference$failures %||% list())
  ),
  fingerprints = as.list(fingerprints),
  findings = described
)
jsonlite::write_json(
  summary,
  file.path(out, "summary.json"),
  auto_unbox = TRUE,
  pretty = TRUE,
  null = "null",
  na = "null"
)

say(
  "executions: ",
  format(summary$campaign$execs_done, scientific = FALSE),
  " (",
  summary$campaign$execs_per_sec,
  "/s); queue: ",
  summary$campaign$corpus_count,
  " from ",
  summary$campaign$seeds,
  " seeds"
)
for (d in described) {
  say(
    "finding [",
    d$oracle,
    "] ",
    substr(d$fingerprint, 1, 12),
    " ",
    d$artifact,
    ": ",
    d$message
  )
}

failed <- character(0)
if (
  !identical(campaign$stop_reason, "finding") &&
    !identical(campaign$stop_reason, "budget")
) {
  failed <- c(failed, paste("campaign ended:", campaign$stop_reason))
}
if (
  is.na(summary$campaign$execs_done) ||
    summary$campaign$execs_done < execs
) {
  failed <- c(failed, "the campaign stopped before its -E budget")
}
oracles <- vapply(described, `[[`, "", "oracle")
if (identical(expect, "none")) {
  unknown <- setdiff(fingerprints, known)
  if (length(unknown)) {
    failed <- c(
      failed,
      paste(length(unknown), "finding(s) not in known-findings.tsv")
    )
  }
  if (!identical(reference_status, 0L)) {
    failed <- c(failed, "reference.py found disagreements with tomllib")
  }
} else if (identical(expect, "reference")) {
  # Exit 1 is a disagreement; 2 is a replay that did not run.
  caught <- identical(reference_status, 1L) &&
    isTRUE((reference$categories$value %||% 0) > 0)
  if (!caught) {
    failed <- c(
      failed,
      "the planted value defect was not caught by reference.py"
    )
  }
} else if (!expect %in% oracles) {
  failed <- c(
    failed,
    paste("the planted defect was not caught by the", expect, "oracle")
  )
}

if (!is.null(same_as)) {
  before <- unlist(jsonlite::read_json(same_as)$fingerprints)
  if (!identical(sort(as.character(before)), fingerprints)) {
    failed <- c(failed, "the fingerprints differ from the earlier run's")
  } else {
    say("same fingerprints as ", same_as, " (", length(fingerprints), ")")
  }
}

if (length(failed)) {
  say("FAILED: ", paste(failed, collapse = "; "))
  quit(save = "no", status = 1L)
}
say("ok")
