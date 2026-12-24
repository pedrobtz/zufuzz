#!/usr/bin/env Rscript
# One seeded campaign over zutoml (roadmap Stages 16 and 17; targets.yaml),
# and what it found, in four steps:
#
# 1. seeds: harness.R once over the seed corpus, in run-once mode. AFL++
#    skips a seed that crashes and records nothing for it, so a defect the
#    seeds already reach is found here.
# 2. campaign: harness.R under AFL++ with a fixed seed (-s) and execution
#    budget (-E), the TOML dictionary, and the sanitizer options when this R
#    has a sanitizer runtime (the sanitized worker path, design 10). With
#    --engine=libfuzzer, under the zufuzz.libfuzzer companion instead, with
#    comparison tracing, -seed and -runs, over a copy of the seeds that
#    libFuzzer adds its corpus to.
# 3. coverage: harness.R once more over the seeds and AFL's queue (the
#    companion's corpus), with ZUTOML_COVERAGE_OUT set: the sites of
#    zutoml's R code the corpus reaches.
# 4. reference: reference.py over the same corpus, tomllib against zutoml.
#
# Everything lands in --out: summary.json (the numbers and every finding,
# by oracle), coverage.json, reference.json, and the artifacts.
#
#   Rscript tools/targets/zutoml/run.R --out=DIR [--seed=1] [--execs=12000]
#     [--engine=afl|libfuzzer] [--expect=none|validate|roundtrip|reference]
#     [--same-as=SUMMARY]
#
# The companion runs zutoml unsanitized (ZUTOML_ASAN_RUNTIME unset): its
# in-process path needs the preload configuration, and Stage 16's campaign
# is the sanitized one (design 14). libFuzzer ends a campaign at its first
# finding, so a planted run under it stops there rather than at -runs.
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
# Every step runs the guided harness, whatever the caller's environment
# says: bench/zutoml/compare.R is where the unguided arm runs.
Sys.setenv(ZUTOML_ARM = "guided")

# What run.R reads of a companion campaign, in fuzzer_stats' names where
# AFL++ has one: libFuzzer's final statistics (-print_final_stats=1, which
# zufuzz always passes) and its last status line. NA where the log has none.
libfuzzer_stats <- function(log, queue, seeds) {
  lines <- strsplit(paste(log, collapse = "\n"), "\n", fixed = TRUE)[[1L]]
  stat <- function(name) {
    hit <- grep(paste0("^stat::", name, ":"), lines, value = TRUE)
    if (length(hit)) sub("^stat::[a-z_]+:[[:space:]]*", "", hit[[1L]])
  }
  status <- grep("^#[0-9]+\t", lines, value = TRUE)
  cov <- regmatches(status, regexpr("cov: [0-9]+", status))
  counters <- regmatches(
    lines,
    regexpr("[0-9]+ inline 8-bit counters", lines)
  )
  list(
    execs_done = stat("number_of_executed_units"),
    execs_per_sec = stat("average_exec_per_sec"),
    new_units_added = stat("new_units_added"),
    peak_rss_mb = stat("peak_rss_mb"),
    corpus_count = length(list.files(queue)),
    counters = if (length(counters)) sub(" .*$", "", counters[[1L]]),
    cov = if (length(cov)) sub("cov: ", "", cov[[length(cov)]]),
    seeds = length(list.files(seeds))
  )
}

out <- opt("out") %||% stop("--out= is required", call. = FALSE)
seed <- as.integer(opt("seed", "1"))
execs <- as.numeric(opt("execs", "12000"))
expect <- opt("expect", "none")
same_as <- opt("same-as")
engine <- opt("engine", "afl")
stopifnot(
  expect %in% c("none", "validate", "roundtrip", "reference"),
  engine %in% c("afl", "libfuzzer")
)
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
if (sanitized && identical(engine, "libfuzzer")) {
  stop(
    "run.R: the companion runs zutoml unsanitized; unset ZUTOML_ASAN_RUNTIME",
    call. = FALSE
  )
}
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
  "; engine ",
  engine,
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
if (identical(engine, "afl")) {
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
} else {
  # The companion is not an engine fuzz_file() launches: the harness's own
  # fuzz() hands the process to it, and libFuzzer reads the corpus, -seed,
  # -runs and -dict (inst/smoke/run-smoke.R does the same).
  queue <- file.path(out, "corpus")
  dir.create(queue, showWarnings = FALSE)
  file.copy(list.files(seeds, full.names = TRUE), queue)
  campaign <- fuzz_file(
    harness,
    corpus = queue,
    engine = "none",
    runs = execs,
    seed = seed,
    dict = dict,
    timeout = 10,
    # Not step 1's directory: a seed that fails there fails here first, and
    # libFuzzer's crash-<sha1> would overwrite step 1's, so fuzz_file()
    # would see no new finding in a process that died of one.
    artifact_dir = file.path(out, "artifacts", "libfuzzer"),
    env = c(san_env, ZUTOML_ENGINE = "libfuzzer"),
    quiet = TRUE
  )
}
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
if (identical(engine, "afl")) {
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
  queue <- file.path(afl_dir, "queue")
} else {
  writeLines(campaign$stderr, file.path(out, "libfuzzer.log"))
  stats <- libfuzzer_stats(campaign$stderr, queue, seeds)
}
num <- function(x) suppressWarnings(as.numeric(x %||% NA))
shown <- if (identical(engine, "afl")) {
  c(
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
  )
} else {
  names(stats)
}
for (k in shown) {
  say(engine, " ", k, ": ", stats[[k]] %||% "-")
}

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
  engine = engine,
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
    afl_version = stats$afl_version %||% NA,
    counters = num(stats$counters),
    cov = num(stats$cov)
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
# libFuzzer ends at its first finding (exit 77); AFL++ goes on to -E.
stopped_at_finding <- identical(engine, "libfuzzer") &&
  identical(campaign$stop_reason, "finding")
if (
  !stopped_at_finding &&
    (is.na(summary$campaign$execs_done) ||
      summary$campaign$execs_done < execs)
) {
  failed <- c(failed, "the campaign stopped before its -E budget")
}
if (identical(engine, "libfuzzer")) {
  # The companion saw zutoml's sites, and the coverage pass measures what
  # libFuzzer saw: its last `cov:` is the sites the corpus reaches.
  if (!identical(summary$campaign$counters, as.numeric(coverage$sites))) {
    failed <- c(
      failed,
      paste0(
        "libFuzzer loaded ",
        summary$campaign$counters,
        " counters, not zutoml's ",
        coverage$sites,
        " sites"
      )
    )
  }
  if (
    !stopped_at_finding &&
      !identical(summary$campaign$cov, as.numeric(coverage$reached))
  ) {
    failed <- c(
      failed,
      paste0(
        "libFuzzer's cov: ",
        summary$campaign$cov,
        " is not the ",
        coverage$reached,
        " sites the corpus reaches"
      )
    )
  }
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
} else if (identical(engine, "libfuzzer")) {
  # Step 1 catches it in run-once; the companion's campaign must catch it
  # too, in an input its own engine ran.
  by_companion <- vapply(
    campaign$findings,
    function(f) {
      classes <- unlist(f$sidecar$condition$classes)
      identical(f$sidecar$engine, "libfuzzer") &&
        paste0("zutoml_target_oracle_", expect) %in% classes
    },
    logical(1)
  )
  if (!any(by_companion)) {
    failed <- c(
      failed,
      paste(
        "the companion's campaign did not catch it with the",
        expect,
        "oracle"
      )
    )
  }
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
