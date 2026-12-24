#!/usr/bin/env Rscript
# The analysis of bench/guided.R, bench/engines.R and bench/overhead.R
# results (roadmap Stage 12).
#
#   Rscript bench/analyse.R DIR
#     Reads every runs.csv, engines.csv, rss.csv and overhead.csv under DIR
#     (the matrix jobs of bench.yaml write one directory each), prints the
#     tables, and writes DIR/metrics.csv: one value per published number.
#
#   Rscript bench/analyse.R --compare=FIRST,SECOND
#     The reproduction check: every metric of FIRST/metrics.csv against
#     SECOND/metrics.csv, within bench/config.R's stated spread. Exits 1 if
#     any metric is outside it.

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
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
  do.call(rbind, lapply(files, utils::read.csv, stringsAsFactors = FALSE))
}

# The RSS a run grew by: its last sample against its first sample at or
# after 60 seconds, once libraries, the corpus and the JIT have settled.
rss_growth <- function(series) {
  warm <- series[series$seconds >= 60, ]
  if (nrow(warm) < 2L) {
    return(NA_real_)
  }
  warm$rss_mb[[nrow(warm)]] - warm$rss_mb[[1L]]
}

md_table <- function(df, digits = 3) {
  fmt <- function(x) {
    if (is.numeric(x)) {
      ifelse(
        is.infinite(x),
        "> budget",
        formatC(signif(x, digits), format = "fg", big.mark = " ")
      )
    } else {
      as.character(x)
    }
  }
  cells <- vapply(df, fmt, character(nrow(df)))
  if (is.null(dim(cells))) {
    cells <- matrix(cells, nrow = 1L)
  }
  lines <- c(
    paste("|", paste(names(df), collapse = " | "), "|"),
    paste("|", paste(rep("---", ncol(df)), collapse = " | "), "|"),
    apply(cells, 1L, function(r) paste("|", paste(r, collapse = " | "), "|"))
  )
  cat(lines, sep = "\n")
  cat("\n")
}

metrics_of <- function(dir) {
  out <- list()
  add <- function(metric, value) {
    out[[length(out) + 1L]] <<- data.frame(metric = metric, value = value)
  }

  runs <- read_all(dir, "runs.csv")
  if (!is.null(runs)) {
    s <- summarise_arms(runs)
    cat("## Guided against unguided\n\n")
    md_table(s)
    cmp <- compare_arms(runs)
    if (!is.null(cmp)) {
      md_table(cmp)
    }
    for (i in seq_len(nrow(s))) {
      key <- paste0(s$engine[[i]], "/", s$arm[[i]], "/")
      add(paste0(key, "solved_execs"), s$solved_execs[[i]])
      add(paste0(key, "solved_seconds"), s$solved_seconds[[i]])
      add(paste0(key, "median_execs"), s$median_execs[[i]])
      add(paste0(key, "median_seconds"), s$median_seconds[[i]])
    }
  }

  eng <- read_all(dir, "engines.csv")
  if (!is.null(eng)) {
    cat("## Per-execution cost\n\n")
    md_table(eng[c(
      "engine",
      "harness",
      "arm",
      "execs",
      "seconds",
      "exec_per_sec",
      "engine_exec_per_sec",
      "peak_rss_mb"
    )])
    for (i in seq_len(nrow(eng))) {
      add(
        paste(
          eng$engine[[i]],
          eng$harness[[i]],
          eng$arm[[i]],
          "exec_per_sec",
          sep = "/"
        ),
        eng$exec_per_sec[[i]]
      )
    }
  }

  rss <- read_all(dir, "rss.csv")
  if (!is.null(rss)) {
    cat("## Sustained-run RSS (MB)\n\n")
    rows <- lapply(unique(rss$engine), function(e) {
      r <- rss[rss$engine == e, ]
      data.frame(
        engine = e,
        samples = nrow(r),
        seconds = max(r$seconds),
        first = r$rss_mb[[1L]],
        at_60s = r$rss_mb[r$seconds >= 60][1L],
        last = r$rss_mb[[nrow(r)]],
        peak = max(r$rss_mb),
        growth = rss_growth(r)
      )
    })
    tab <- do.call(rbind, rows)
    md_table(tab)
    for (i in seq_len(nrow(tab))) {
      add(paste0(tab$engine[[i]], "/rss_growth"), tab$growth[[i]])
    }
  }

  ovh <- read_all(dir, "overhead.csv")
  if (!is.null(ovh)) {
    cat("## Overhead (bench/overhead.R)\n\n")
    md_table(ovh)
    for (i in seq_len(nrow(ovh))) {
      add(ovh$metric[[i]], ovh$value[[i]])
    }
  }

  do.call(rbind, out)
}

cli <- commandArgs(trailingOnly = TRUE)
compare <- grep("^--compare=", cli, value = TRUE)
if (length(compare)) {
  dirs <- strsplit(sub("^--compare=", "", compare), ",", fixed = TRUE)[[1L]]
  stopifnot(length(dirs) == 2L)
  first <- utils::read.csv(
    file.path(dirs[[1L]], "metrics.csv"),
    stringsAsFactors = FALSE
  )
  second <- utils::read.csv(
    file.path(dirs[[2L]], "metrics.csv"),
    stringsAsFactors = FALSE
  )
  res <- within_spread(
    first,
    second,
    bench_config$tolerances,
    absolute = bench_config$absolute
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
m <- metrics_of(cli[[1L]])
utils::write.csv(m, file.path(cli[[1L]], "metrics.csv"), row.names = FALSE)
