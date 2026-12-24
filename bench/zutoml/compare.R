#!/usr/bin/env Rscript
# Guided against unguided on a real package (roadmap Stage 17, Gate C):
# Stage 16's zutoml harness (tools/targets/zutoml/harness.R) under the
# zufuzz.libfuzzer companion, with comparison tracing, against the unguided
# baseline, for every predeclared seed, corpus and budget of
# bench/zutoml/config.R.
#
#   Rscript bench/zutoml/compare.R --out=DIR [--seeds=1:30]
#     [--corpus=toml-test|one-seed] [--budget=execs|seconds]
#     [--execs=N] [--seconds=S]   # a trial at smaller budgets
#
# The guided arm instruments zutoml's R code; the unguided arm instruments
# only the harness's entry(), so libFuzzer sees one constant counter. Both
# run the same oracles on every input, with the same dictionary and flags.
# After each campaign, the corpus it leaves is run once with zutoml
# instrumented and ZUTOML_COVERAGE_OUT set: the sites of zutoml's R code
# that the arm discovered, measured the same way for both.
#
# Writes DIR/runs.csv (one row per campaign), DIR/sites.csv (zutoml's
# sites, by the ids runs.csv's reached_ids use), DIR/manifest.json and each
# campaign's log under DIR/logs/. Exits 1 if any campaign has a problem
# (campaign_problems()). Needs zufuzz, zutoml and the companion; the
# analysis is bench/zutoml/analyse.R.

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
source(file.path(script_dir, "..", "lib.R"))
source(file.path(script_dir, "lib.R"))
source(file.path(script_dir, "config.R"))

opts <- bench_options(list(
  out = NA_character_,
  seeds = NA_character_,
  corpus = NA_character_,
  budget = NA_character_,
  execs = NA_character_,
  seconds = NA_character_
))
if (is.na(opts$out)) {
  bench_abort(
    "usage: compare.R --out=DIR [--seeds=1:30] [--corpus=...] [--budget=...]",
    "bench_usage"
  )
}
cfg <- zutoml_config
# Smaller budgets for a trial run; the published runs use config.R's.
if (!is.na(opts$execs)) {
  cfg$budgets$execs <- as.numeric(opts$execs)
}
if (!is.na(opts$seconds)) {
  cfg$budgets$seconds <- as.numeric(opts$seconds)
}
seeds <- if (is.na(opts$seeds)) cfg$seeds else parse_seeds(opts$seeds)
corpora <- if (is.na(opts$corpus)) cfg$corpora else opts$corpus
budgets <- if (is.na(opts$budget)) names(cfg$budgets) else opts$budget
stopifnot(
  all(corpora %in% cfg$corpora),
  all(budgets %in% names(cfg$budgets))
)

target <- normalizePath(file.path(
  script_dir,
  "..",
  "..",
  "tools",
  "targets",
  "zutoml"
))
harness <- file.path(target, "harness.R")
dict <- file.path(target, "toml.dict")
corpus_dirs <- c(
  "toml-test" = file.path(target, "corpus"),
  "one-seed" = file.path(script_dir, "one-seed")
)
read_seeds <- function(dir) {
  files <- sort(list.files(dir, full.names = TRUE))
  lapply(files, function(f) readBin(f, "raw", file.size(f)))
}

suppressMessages(library(zufuzz))
if (!requireNamespace("zufuzz.libfuzzer", quietly = TRUE)) {
  bench_abort(
    "bench: the zufuzz.libfuzzer companion is not installed",
    "bench_no_engine"
  )
}
out <- opts$out
dir.create(file.path(out, "logs"), recursive = TRUE, showWarnings = FALSE)
write_manifest(
  out,
  bench_manifest(list(
    script = "zutoml/compare.R",
    engine = "libfuzzer",
    seeds = seeds,
    corpora = corpora,
    budgets = budgets,
    budget_execs = cfg$budgets$execs,
    budget_seconds = cfg$budgets$seconds,
    zutoml = as.character(utils::packageVersion("zutoml")),
    zutoml_ref = Sys.getenv("ZUTOML_REF", NA_character_)
  ))
)

# The run-once pass over a corpus, guided: what it reaches of zutoml.
measure <- function(corpus, wd) {
  report <- file.path(wd, "coverage.json")
  run <- processx::run(
    rscript(),
    c("--vanilla", harness, corpus),
    wd = wd,
    env = c(
      Sys.getenv(),
      ZUTOML_ARM = "guided",
      ZUTOML_ENGINE = "none",
      ZUTOML_COVERAGE_OUT = report,
      ZUFUZZ_ARTIFACT_DIR = file.path(wd, "replay-artifacts"),
      R_NO_SEGV_HANDLER = "1"
    ),
    error_on_status = FALSE,
    timeout = 1800,
    cleanup_tree = TRUE
  )
  if (!file.exists(report)) {
    return(NULL)
  }
  cov <- jsonlite::read_json(report, simplifyVector = TRUE)
  sites <- cov$sites
  list(
    sites = cov$summary$sites,
    reached = cov$summary$reached,
    instrumentation = cov$instrumentation,
    reached_ids = paste(sort(sites$id[sites$hits > 0]), collapse = " "),
    labels = data.frame(
      id = sites$id,
      label = paste0(sites[["function"]], "@", sites$kind, "@", sites$path),
      stringsAsFactors = FALSE
    ),
    status = run$status
  )
}

findings_in <- function(dir) {
  found <- list.files(dir, pattern = "^(crash|timeout|oom)-[0-9a-f]+$")
  fps <- vapply(
    file.path(dir, paste0(found, ".json")),
    function(f) {
      if (!file.exists(f)) {
        return(NA_character_)
      }
      jsonlite::read_json(f)$fingerprint %||% NA_character_
    },
    character(1)
  )
  list(
    n = length(found),
    fingerprints = paste(sort(unique(fps)), collapse = " ")
  )
}

run_one <- function(corpus, budget, arm, seed) {
  r <- run_libfuzzer_campaign(
    harness,
    seed = seed,
    arm = arm,
    runs = if (identical(budget, "execs")) cfg$budgets$execs,
    seconds = if (identical(budget, "seconds")) cfg$budgets$seconds,
    seed_inputs = read_seeds(corpus_dirs[[corpus]]),
    extra = paste0("-dict=", dict),
    env = c(ZUTOML_ENGINE = "libfuzzer", ZUTOML_ARM = arm)
  )
  name <- sprintf("%s-%s-%s-%02d", corpus, budget, arm, seed)
  writeLines(r$log, file.path(out, "logs", paste0(name, ".log")))
  lf <- libfuzzer_coverage(r$log)
  m <- measure(file.path(r$dir, "corpus"), r$dir)
  f <- findings_in(file.path(r$dir, "artifacts"))
  if (!file.exists(file.path(out, "sites.csv")) && !is.null(m)) {
    utils::write.csv(m$labels, file.path(out, "sites.csv"), row.names = FALSE)
  }
  row <- data.frame(
    corpus = corpus,
    budget = budget,
    arm = arm,
    seed = seed,
    status = r$status,
    execs = r$execs,
    seconds = round(r$seconds, 3),
    exec_per_sec = round(r$execs / r$seconds, 1),
    counters = lf$counters,
    inited_cov = lf$inited_cov,
    cov = lf$cov,
    sites = m$sites %||% NA_real_,
    reached = m$reached %||% NA_real_,
    corpus_files = length(list.files(file.path(r$dir, "corpus"))),
    findings = f$n,
    fingerprints = f$fingerprints,
    peak_rss_mb = r$parsed$peak_rss_mb,
    reached_ids = m$reached_ids %||% NA_character_,
    instrumentation = m$instrumentation %||% NA_character_,
    budget_execs = cfg$budgets$execs,
    budget_seconds = cfg$budgets$seconds,
    stringsAsFactors = FALSE
  )
  problems <- campaign_problems(row)
  if (is.null(m)) {
    problems <- c(problems, "the coverage pass wrote no report")
  }
  row$problems <- paste(problems, collapse = "; ")
  unlink(r$dir, recursive = TRUE)
  row
}

rows <- list()
for (seed in seeds) {
  for (corpus in corpora) {
    for (budget in budgets) {
      for (arm in c("guided", "unguided")) {
        row <- run_one(corpus, budget, arm, seed)
        cat(sprintf(
          "%-9s %-7s %-8s seed %2d: %3.0f of %3.0f sites, %6.0f execs %6.1f s%s\n",
          corpus,
          budget,
          arm,
          seed,
          row$reached,
          row$sites,
          row$execs,
          row$seconds,
          if (nzchar(row$problems)) paste0("  PROBLEM: ", row$problems) else ""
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
  }
}

runs <- do.call(rbind, rows)
if (any(nzchar(runs$problems))) {
  cat("\nbench: some campaigns have problems; see runs.csv and logs/\n")
  quit(save = "no", status = 1L)
}
print(summarise_coverage(runs))
print(compare_coverage(runs))
