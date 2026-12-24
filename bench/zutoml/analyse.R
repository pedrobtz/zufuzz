#!/usr/bin/env Rscript
# The analysis of bench/zutoml/compare.R's results (roadmap Stage 17).
#
#   Rscript bench/zutoml/analyse.R DIR
#     Reads every runs.csv and sites.csv under DIR (targets.yaml's matrix
#     jobs write one directory each), refuses an incomplete comparison
#     (check_complete()), prints the tables as Markdown, and writes
#     DIR/metrics.csv: one value per published number.
#
#   Rscript bench/zutoml/analyse.R --compare=FIRST,SECOND
#     The reproduction check: every metric of FIRST/metrics.csv against
#     SECOND/metrics.csv, within bench/zutoml/config.R's stated spread.
#     Exits 1 if any metric is outside it.

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
source(file.path(script_dir, "..", "lib.R"))
source(file.path(script_dir, "lib.R"))
source(file.path(script_dir, "config.R"))

read_all <- function(dir, name) {
  files <- list.files(
    dir,
    pattern = paste0("^", name, "$"),
    recursive = TRUE,
    full.names = TRUE
  )
  if (!length(files)) {
    return(NULL)
  }
  lapply(files, utils::read.csv, stringsAsFactors = FALSE)
}

cli <- commandArgs(trailingOnly = TRUE)
compare <- grep("^--compare=", cli, value = TRUE)
if (length(compare)) {
  dirs <- strsplit(sub("^--compare=", "", compare), ",", fixed = TRUE)[[1L]]
  stopifnot(length(dirs) == 2L)
  first <- utils::read.csv(file.path(dirs[[1L]], "metrics.csv"))
  second <- utils::read.csv(file.path(dirs[[2L]], "metrics.csv"))
  res <- within_spread(
    first,
    second,
    zutoml_config$tolerances,
    absolute = zutoml_config$absolute
  )
  cat("## Reproduction\n\n")
  md_table(res)
  cat(sprintf(
    "%d of %d metrics within the stated spread\n",
    sum(res$ok),
    nrow(res)
  ))
  quit(save = "no", status = if (all(res$ok)) 0L else 1L)
}

if (length(cli) != 1L) {
  bench_abort(
    "usage: analyse.R DIR | analyse.R --compare=FIRST,SECOND",
    "bench_usage"
  )
}
dir <- cli[[1L]]
runs <- read_all(dir, "runs.csv")
if (is.null(runs)) {
  bench_abort(sprintf("bench: no runs.csv under %s", dir), "bench_usage")
}
runs <- do.call(rbind, runs)
runs$problems[is.na(runs$problems)] <- ""
runs$reached_ids[is.na(runs$reached_ids)] <- ""
check_complete(runs, zutoml_config$seeds)

# Every job measured the same sites, or the ids in reached_ids disagree.
labels <- read_all(dir, "sites.csv")
for (l in labels[-1L]) {
  if (!identical(l, labels[[1L]])) {
    bench_abort(
      "bench: the jobs' sites.csv differ",
      "bench_mixed_instrumentation"
    )
  }
}
labels <- labels[[1L]]

cat("## zutoml under the companion: sites of zutoml's R code reached\n\n")
md_table(summarise_coverage(runs))
cat("## Guided against unguided\n\n")
md_table(compare_coverage(runs))
cat("## Sites one arm reached and the other never did\n\n")
gap <- site_gap(runs, labels)
md_table(gap[c("corpus", "budget", "only_guided", "only_unguided")])
for (i in seq_len(nrow(gap))) {
  for (side in c("only_guided", "only_unguided")) {
    sites <- gap[[paste0(side, "_sites")]][[i]]
    if (nzchar(sites)) {
      cat(sprintf(
        "- %s, %s, %s: %s\n",
        gap$corpus[[i]],
        gap$budget[[i]],
        sub("_", " ", side),
        sites
      ))
    }
  }
}
cat("\n")

utils::write.csv(
  coverage_metrics(runs),
  file.path(dir, "metrics.csv"),
  row.names = FALSE
)
