# Shared by bench/zutoml/compare.R and bench/zutoml/analyse.R, and tested
# by bench/tests/test-zutoml.R. Needs bench/lib.R sourced first (a12(),
# bench_abort(), tolerance_for()).
#
# The comparison's unit is one campaign: a corpus, a budget (equal
# executions or equal wall time), an arm and a seed. Its outcome is the
# sites of zutoml's R code that the corpus it leaves behind reaches, read by
# a run-once pass with zutoml instrumented (coverage_out), whichever arm
# made it.

# What the companion's libFuzzer says about the counters it was given and
# the coverage it saw: the `N inline 8-bit counters` of its module line, and
# `cov:` of its first (INITED) and last status line. NA when the log has
# none, never 0.
libfuzzer_coverage <- function(lines) {
  lines <- unlist(strsplit(paste(lines, collapse = "\n"), "\n", fixed = TRUE))
  counters <- regmatches(lines, regexpr("[0-9]+ inline 8-bit counters", lines))
  status <- grep("^#[0-9]+\t", lines, value = TRUE)
  cov <- as.numeric(sub(
    "^.*cov: ([0-9]+).*$",
    "\\1",
    grep("cov: [0-9]+", status, value = TRUE)
  ))
  inited <- grep("\tINITED ", status, value = TRUE)
  list(
    counters = if (length(counters)) {
      as.numeric(sub(" .*$", "", counters[[1L]]))
    } else {
      NA_real_
    },
    inited_cov = if (length(inited)) {
      as.numeric(sub("^.*cov: ([0-9]+).*$", "\\1", inited[[1L]]))
    } else {
      NA_real_
    },
    cov = if (length(cov)) cov[[length(cov)]] else NA_real_
  )
}

# Why one campaign's row cannot be counted, or character(0). Each check
# keeps the comparison honest about one thing:
# - the arm is what it claims: guided gave libFuzzer every site of zutoml,
#   unguided the one entry counter;
# - the measurement agrees with the engine: a guided campaign's last cov:
#   is the reach of the corpus it left (unless a finding stopped it, whose
#   input libFuzzer keeps out of the corpus);
# - the campaign ran its budget: an execution budget fully, and a process
#   that exited non-zero did so for a finding.
campaign_problems <- function(row) {
  problems <- character(0)
  add <- function(...) problems <<- c(problems, paste0(...))
  finding <- isTRUE(row$findings > 0)
  if (is.na(row$execs)) {
    add("the campaign reported no execution count")
  } else if (
    identical(row$budget, "execs") && !finding && row$execs < row$budget_execs
  ) {
    add(
      "the campaign ran ",
      format(row$execs, scientific = FALSE),
      " of its ",
      format(row$budget_execs, scientific = FALSE),
      " executions"
    )
  }
  if (!identical(as.integer(row$status), 0L) && !finding) {
    add("the campaign exited with status ", row$status, " with no finding")
  }
  if (identical(row$arm, "guided")) {
    if (!isTRUE(row$counters == row$sites)) {
      add(
        "the guided arm loaded ",
        row$counters,
        " counters, not the ",
        row$sites,
        " sites of zutoml"
      )
    } else if (!finding && !isTRUE(row$cov == row$reached)) {
      add(
        "libFuzzer's cov: ",
        row$cov,
        " is not the ",
        row$reached,
        " sites its corpus reaches"
      )
    }
  } else if (!isTRUE(row$counters == 1)) {
    add(
      "the unguided arm loaded ",
      row$counters,
      " counters, not the one entry counter"
    )
  }
  problems
}

# Coverage counts compare only within one instrumentation of one zutoml:
# the coverage report's digest says which.
check_instrumentation <- function(runs) {
  digests <- unique(runs$instrumentation)
  if (length(digests) != 1L || is.na(digests)) {
    bench_abort(
      sprintf(
        "bench: the runs were measured under %d instrumentations, not one",
        length(digests)
      ),
      "bench_mixed_instrumentation"
    )
  }
  invisible(runs)
}

cells <- function(runs) {
  unique(runs[c("corpus", "budget")])
}

# One row per corpus, budget and arm.
summarise_coverage <- function(runs) {
  check_instrumentation(runs)
  keys <- unique(runs[c("corpus", "budget", "arm")])
  rows <- lapply(seq_len(nrow(keys)), function(i) {
    r <- runs[
      runs$corpus == keys$corpus[[i]] &
        runs$budget == keys$budget[[i]] &
        runs$arm == keys$arm[[i]],
    ]
    data.frame(
      corpus = keys$corpus[[i]],
      budget = keys$budget[[i]],
      arm = keys$arm[[i]],
      runs = nrow(r),
      sites = r$sites[[1L]],
      reached_median = stats::median(r$reached),
      reached_min = min(r$reached),
      reached_max = max(r$reached),
      execs_median = stats::median(r$execs),
      seconds_median = stats::median(r$seconds),
      exec_per_sec = stats::median(r$execs / r$seconds),
      findings = sum(r$findings),
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

# Guided against unguided at one budget: A12, the chance that a guided run
# reaches more sites than an unguided one (ties half), and the one-sided
# Mann-Whitney p-value for "guided reaches more". NA where every value is
# tied, since there is then nothing to rank.
compare_coverage <- function(runs) {
  check_instrumentation(runs)
  k <- cells(runs)
  rows <- lapply(seq_len(nrow(k)), function(i) {
    r <- runs[runs$corpus == k$corpus[[i]] & runs$budget == k$budget[[i]], ]
    g <- r$reached[r$arm == "guided"]
    u <- r$reached[r$arm == "unguided"]
    if (!length(g) || !length(u)) {
      return(NULL)
    }
    p <- if (length(unique(c(g, u))) == 1L) {
      NA_real_
    } else {
      suppressWarnings(
        stats::wilcox.test(g, u, alternative = "greater", exact = FALSE)
      )$p.value
    }
    data.frame(
      corpus = k$corpus[[i]],
      budget = k$budget[[i]],
      guided_median = stats::median(g),
      unguided_median = stats::median(u),
      # a12() is "the first needs less"; more sites is better.
      a12 = a12(-g, -u),
      p_mw = p,
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

ids_of <- function(x) {
  x <- trimws(x[!is.na(x)])
  ids <- unlist(strsplit(x[nzchar(x)], " ", fixed = TRUE))
  sort(unique(as.integer(ids)))
}

# The sites some run of one arm reached and no run of the other did, per
# corpus and budget, as counts and as "function@kind@path" labels.
site_gap <- function(runs, labels) {
  k <- cells(runs)
  label <- function(ids) {
    paste(labels$label[match(ids, labels$id)], collapse = "; ")
  }
  rows <- lapply(seq_len(nrow(k)), function(i) {
    r <- runs[runs$corpus == k$corpus[[i]] & runs$budget == k$budget[[i]], ]
    g <- ids_of(r$reached_ids[r$arm == "guided"])
    u <- ids_of(r$reached_ids[r$arm == "unguided"])
    og <- setdiff(g, u)
    ou <- setdiff(u, g)
    data.frame(
      corpus = k$corpus[[i]],
      budget = k$budget[[i]],
      only_guided = length(og),
      only_unguided = length(ou),
      only_guided_sites = label(og),
      only_unguided_sites = label(ou),
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

# Every published number, as bench/analyse.R's metrics.csv: the medians of
# reach and rate per arm, and A12 per corpus and budget.
coverage_metrics <- function(runs) {
  s <- summarise_coverage(runs)
  cmp <- compare_coverage(runs)
  out <- list()
  add <- function(metric, value) {
    out[[length(out) + 1L]] <<- data.frame(metric = metric, value = value)
  }
  for (i in seq_len(nrow(s))) {
    key <- paste(s$corpus[[i]], s$budget[[i]], s$arm[[i]], sep = "/")
    add(paste0(key, "/reached_median"), s$reached_median[[i]])
    add(paste0(key, "/exec_per_sec"), s$exec_per_sec[[i]])
  }
  for (i in seq_len(nrow(cmp))) {
    add(paste(cmp$corpus[[i]], cmp$budget[[i]], "a12", sep = "/"), cmp$a12[[i]])
  }
  do.call(rbind, out)
}

# Every predeclared seed once in every corpus, budget and arm, and no row
# with a problem: a comparison that dropped its awkward runs is not one.
check_complete <- function(runs, seeds) {
  fail <- function(...) {
    bench_abort(paste0("bench: ", ...), "bench_incomplete")
  }
  if (!is.null(runs$problems)) {
    bad <- !is.na(runs$problems) & nzchar(runs$problems)
    if (any(bad)) {
      fail(sum(bad), " campaign(s) have problems: ", runs$problems[bad][[1L]])
    }
  }
  keys <- unique(runs[c("corpus", "budget", "arm")])
  for (i in seq_len(nrow(keys))) {
    cell <- paste(keys$corpus[[i]], keys$budget[[i]], keys$arm[[i]], sep = "/")
    s <- runs$seed[
      runs$corpus == keys$corpus[[i]] &
        runs$budget == keys$budget[[i]] &
        runs$arm == keys$arm[[i]]
    ]
    if (length(s) != length(seeds)) {
      missing <- setdiff(seeds, s)
      if (length(missing)) {
        fail(cell, " lacks seed ", paste(missing, collapse = ", "))
      }
      fail(cell, " has ", length(s), " runs for ", length(seeds), " seeds")
    }
    if (!setequal(s, seeds)) {
      fail(cell, " lacks seed ", paste(setdiff(seeds, s), collapse = ", "))
    }
  }
  invisible(runs)
}
