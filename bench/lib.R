# Shared by bench/guided.R, bench/engines.R and bench/analyse.R, and tested
# by bench/tests/ (`Rscript -e 'testthat::test_dir("bench/tests")'`).
#
# Three parts: running one campaign under each engine (processx, a fresh
# directory per campaign), reading what the engine reported, and the
# statistics the analysis publishes. Base R, processx and jsonlite only.

`%||%` <- function(a, b) if (is.null(a)) b else a

bench_abort <- function(message, class) {
  stop(structure(
    class = c(class, "bench_error", "error", "condition"),
    list(message = message, call = NULL)
  ))
}

# -- reading the engines -------------------------------------------------

# libFuzzer's stderr: the status lines (`#N  <event> ... rss: NMb`), the
# final statistics -print_final_stats=1 prints on every exit path (budget,
# crash, timeout), and `Done N runs in S second(s)` on the budget path.
# A value the log does not carry is NA, never 0: a campaign that died
# before its statistics is not one that ran no inputs.
parse_libfuzzer_log <- function(lines) {
  lines <- unlist(strsplit(paste(lines, collapse = "\n"), "\n", fixed = TRUE))
  stat <- function(name) {
    hit <- grep(paste0("^stat::", name, ":"), lines, value = TRUE)
    if (!length(hit)) {
      return(NA_real_)
    }
    as.numeric(sub("^stat::[a-z_]+:[[:space:]]*", "", hit[[length(hit)]]))
  }
  status <- grep("^#[0-9]+\t", lines, value = TRUE)
  with_rss <- grep("rss: [0-9]+Mb", status, value = TRUE)
  done <- regmatches(
    lines,
    regexpr("^Done [0-9]+ runs in [0-9]+ second", lines)
  )
  seed <- regmatches(lines, regexpr("^INFO: Seed: [0-9]+", lines))
  list(
    execs = stat("number_of_executed_units"),
    exec_per_sec = stat("average_exec_per_sec"),
    peak_rss_mb = stat("peak_rss_mb"),
    new_units = stat("new_units_added"),
    rss_mb = as.numeric(sub(".*rss: ([0-9]+)Mb.*", "\\1", with_rss)),
    status_execs = as.numeric(sub("^#([0-9]+)\t.*", "\\1", with_rss)),
    done_runs = if (length(done)) {
      as.numeric(sub("^Done ([0-9]+) runs.*", "\\1", done[[1L]]))
    } else {
      NA_real_
    },
    deadly = any(grepl("ERROR: libFuzzer: deadly signal", lines, fixed = TRUE)),
    seed = if (length(seed)) {
      as.numeric(sub("^INFO: Seed: ", "", seed[[1L]]))
    } else {
      NA_real_
    }
  )
}

# AFL++ names a crash `id:N,sig:S,src:N,time:MS,execs:N,op:...`
# (describe_op()); time is milliseconds since the campaign started. Of
# several, the first finding by executions.
parse_afl_crash_name <- function(names) {
  field <- function(x, key) {
    m <- regmatches(x, regexpr(paste0(key, ":[0-9]+"), x))
    if (length(m)) as.numeric(sub(paste0(key, ":"), "", m)) else NA_real_
  }
  execs <- vapply(names, field, numeric(1), key = "execs", USE.NAMES = FALSE)
  time <- vapply(names, field, numeric(1), key = "time", USE.NAMES = FALSE)
  if (!length(names) || all(is.na(execs))) {
    return(list(execs = NA_real_, time_ms = NA_real_))
  }
  first <- which.min(execs)
  list(execs = execs[[first]], time_ms = time[[first]])
}

# fuzzer_stats: `key : value` lines (write_stats_file()). Numbers where they
# parse as numbers, text otherwise; NULL when the file is missing.
read_afl_stats <- function(path) {
  if (!file.exists(path)) {
    return(NULL)
  }
  lines <- readLines(path, warn = FALSE)
  lines <- lines[grepl(":", lines, fixed = TRUE)]
  keys <- trimws(sub(":.*$", "", lines))
  values <- trimws(sub("^[^:]*:", "", lines))
  out <- lapply(values, function(v) {
    n <- suppressWarnings(as.numeric(v))
    if (is.na(n)) v else n
  })
  names(out) <- keys
  out
}

# -- statistics ----------------------------------------------------------

# Vargha and Delaney's A12: the probability that a run of the first arm
# needs less than a run of the second, ties counted half. 1 is "always
# less". Unsolved runs enter as Inf, so they tie with each other and lose
# to every solved run.
a12 <- function(x, y) {
  less <- outer(x, y, "<")
  ties <- outer(x, y, "==")
  (sum(less) + 0.5 * sum(ties)) / (length(x) * length(y))
}

# The median over all runs, an unsolved run counted as past every solved
# one (design section 14: time to finding over all runs, not only the
# successful ones). Inf when the middle run was not solved.
median_all <- function(value, solved) {
  stats::median(ifelse(solved, value, Inf))
}

# P(guided solves at least `a` of `n` | the margins), one-sided: the chance
# of a gap this large if the arms were the same.
fisher_greater <- function(a, n, b, m) {
  table <- matrix(c(a, n - a, b, m - b), nrow = 2L)
  stats::fisher.test(table, alternative = "greater")$p.value
}

# One run's verdict at each budget. Execution counts and time both only
# grow, so a run solved at E executions is solved at every budget above E
# whatever stopped it, and one stopped unsolved before reaching the
# execution budget has no equal-attempt verdict (`censored_execs`).
run_verdicts <- function(runs, budget_execs, budget_seconds) {
  list(
    by_execs = runs$solved & runs$execs <= budget_execs,
    by_seconds = runs$solved & runs$seconds <= budget_seconds,
    censored_execs = !runs$solved & runs$execs < budget_execs
  )
}

# One row per engine and arm. `median_execs` and `median_seconds` are over
# all runs at that budget (median_all()), so an arm that solves under half
# of its runs has an infinite median; `a12_*` and `p_*` compare the guided
# arm with the unguided arm of the same engine.
summarise_arms <- function(runs) {
  keys <- unique(runs[c("engine", "arm")])
  rows <- lapply(seq_len(nrow(keys)), function(i) {
    r <- runs[runs$engine == keys$engine[[i]] & runs$arm == keys$arm[[i]], ]
    v <- run_verdicts(r, r$budget_execs[[1L]], r$budget_seconds[[1L]])
    data.frame(
      engine = keys$engine[[i]],
      arm = keys$arm[[i]],
      runs = nrow(r),
      budget_execs = r$budget_execs[[1L]],
      budget_seconds = r$budget_seconds[[1L]],
      solved_execs = sum(v$by_execs),
      solved_seconds = sum(v$by_seconds),
      censored_execs = sum(v$censored_execs),
      median_execs = median_all(r$execs, v$by_execs),
      median_seconds = median_all(r$seconds, v$by_seconds),
      exec_per_sec = stats::median(r$execs / r$seconds),
      # AFL++'s timed-out inputs (fuzzer_stats total_tmout): any at all
      # means the -t of bench/config.R is too short for the target.
      timeouts = if (is.null(r$timeouts) || all(is.na(r$timeouts))) {
        NA_real_
      } else {
        sum(r$timeouts, na.rm = TRUE)
      },
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

# Guided against unguided, per engine: A12 and the one-sided Mann-Whitney
# p-value on executions and on seconds to the finding (unsolved = Inf), and
# Fisher's one-sided p-value on the solved counts.
compare_arms <- function(runs) {
  rows <- lapply(unique(runs$engine), function(e) {
    g <- runs[runs$engine == e & runs$arm == "guided", ]
    u <- runs[runs$engine == e & runs$arm == "unguided", ]
    if (!nrow(g) || !nrow(u)) {
      return(NULL)
    }
    vg <- run_verdicts(g, g$budget_execs[[1L]], g$budget_seconds[[1L]])
    vu <- run_verdicts(u, u$budget_execs[[1L]], u$budget_seconds[[1L]])
    xe <- ifelse(vg$by_execs, g$execs, Inf)
    ye <- ifelse(vu$by_execs, u$execs, Inf)
    xs <- ifelse(vg$by_seconds, g$seconds, Inf)
    ys <- ifelse(vu$by_seconds, u$seconds, Inf)
    mw <- function(x, y) {
      suppressWarnings(
        stats::wilcox.test(x, y, alternative = "less", exact = FALSE)
      )$p.value
    }
    data.frame(
      engine = e,
      a12_execs = a12(xe, ye),
      a12_seconds = a12(xs, ys),
      p_mw_execs = mw(xe, ye),
      p_mw_seconds = mw(xs, ys),
      p_fisher_execs = fisher_greater(
        sum(vg$by_execs),
        nrow(g),
        sum(vu$by_execs),
        nrow(u)
      ),
      p_fisher_seconds = fisher_greater(
        sum(vg$by_seconds),
        nrow(g),
        sum(vu$by_seconds),
        nrow(u)
      ),
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

# A data frame as a Markdown table, for the job summary and the roadmap.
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

# -- reproduction --------------------------------------------------------

# The tolerance a metric is held to: the one named by the longest prefix
# of the metric's last path component, so `afl/guided/solved_execs` takes
# `solved`. NA when none applies.
tolerance_for <- function(metric, tolerances) {
  leaf <- sub("^.*/", "", metric)
  hits <- names(tolerances)[startsWith(leaf, names(tolerances))]
  if (!length(hits)) {
    return(NA_character_)
  }
  hits[[which.max(nchar(hits))]]
}

# Every metric of the first run against the second: relative tolerance by
# default, absolute for the families named in `absolute`. Inf equals only
# Inf; a metric the second run lacks fails; a metric with no tolerance is
# refused rather than passed.
within_spread <- function(first, second, tolerances, absolute = "solved") {
  rows <- lapply(seq_len(nrow(first)), function(i) {
    metric <- first$metric[[i]]
    family <- tolerance_for(metric, tolerances)
    if (is.na(family)) {
      bench_abort(
        sprintf("bench: no stated spread for %s", metric),
        "bench_no_tolerance"
      )
    }
    tol <- tolerances[[family]]
    a <- first$value[[i]]
    b <- second$value[second$metric == metric]
    ok <- if (length(b) != 1L || is.na(b) || is.na(a)) {
      FALSE
    } else if (is.infinite(a) || is.infinite(b)) {
      identical(a, b)
    } else if (family %in% absolute) {
      abs(a - b) <= tol
    } else if (a == 0) {
      b == 0
    } else {
      abs(b - a) / abs(a) <= tol + 1e-12
    }
    data.frame(
      metric = metric,
      first = a,
      second = if (length(b) == 1L) b else NA_real_,
      tolerance = tol,
      absolute = family %in% absolute,
      ok = ok,
      stringsAsFactors = FALSE
    )
  })
  do.call(rbind, rows)
}

# -- running campaigns ---------------------------------------------------

# A fresh working directory per campaign, holding a copy of the seed
# corpus: libFuzzer writes new inputs into its corpus directory, and the
# companion writes its re-exec wrapper under .zufuzz/ in the working
# directory.
campaign_dir <- function(seed_inputs) {
  wd <- tempfile("bench-campaign-")
  corpus <- file.path(wd, "corpus")
  dir.create(corpus, recursive = TRUE)
  for (i in seq_along(seed_inputs)) {
    writeBin(seed_inputs[[i]], file.path(corpus, sprintf("seed-%02d", i)))
  }
  list(wd = wd, corpus = corpus, artifacts = file.path(wd, "artifacts"))
}

rscript <- function() {
  file.path(
    R.home("bin"),
    if (.Platform$OS.type == "windows") "Rscript.exe" else "Rscript"
  )
}

# Run `harness` under the companion's in-process engine: the harness's own
# fuzz(engine = "libfuzzer") hands the process to libFuzzer, which reads
# the corpus and flags. `arm` is passed as ZUFUZZ_BENCH_ARM.
run_libfuzzer_campaign <- function(
  harness,
  seed,
  arm,
  runs = NULL,
  seconds = NULL,
  seed_inputs = list(charToRaw("aaaa")),
  extra = character(),
  env = character()
) {
  d <- campaign_dir(seed_inputs)
  args <- c(
    "--vanilla",
    normalizePath(harness),
    d$corpus,
    paste0("-seed=", seed),
    if (!is.null(runs)) paste0("-runs=", format(runs, scientific = FALSE)),
    if (!is.null(seconds)) paste0("-max_total_time=", seconds),
    extra
  )
  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_BENCH_ARM = arm,
    ZUFUZZ_BENCH_ENGINE = "libfuzzer",
    ZUFUZZ_ARTIFACT_DIR = d$artifacts,
    R_NO_SEGV_HANDLER = "1"
  )
  child_env[names(env)] <- env
  started <- Sys.time()
  run <- processx::run(
    rscript(),
    args,
    wd = d$wd,
    env = child_env,
    error_on_status = FALSE,
    timeout = if (is.null(seconds)) Inf else seconds * 3 + 120,
    cleanup_tree = TRUE
  )
  elapsed <- as.numeric(difftime(Sys.time(), started, units = "secs"))
  log <- paste(run$stdout, run$stderr, sep = "\n")
  parsed <- parse_libfuzzer_log(log)
  solved <- identical(run$status, 77L) &&
    grepl("zufuzz bench: reached", log, fixed = TRUE)
  list(
    engine = "libfuzzer",
    status = run$status,
    solved = solved,
    execs = parsed$execs,
    seconds = elapsed,
    parsed = parsed,
    log = log,
    dir = d$wd
  )
}

# Run `harness` as an AFL++ worker. The same environment as zufuzz's own
# launcher (R/launcher.R, run_afl_campaign()), plus AFL_BENCH_UNTIL_CRASH so
# the campaign ends at its first finding.
run_afl_campaign <- function(
  harness,
  seed,
  arm,
  runs = NULL,
  seconds = NULL,
  seed_inputs = list(charToRaw("aaaa")),
  timeout_ms = 1000,
  env = character()
) {
  afl <- Sys.which("afl-fuzz")
  if (!nzchar(afl)) {
    bench_abort("bench: afl-fuzz is not on PATH", "bench_no_engine")
  }
  d <- campaign_dir(seed_inputs)
  out <- file.path(d$wd, "afl")
  args <- afl_args(
    d$corpus,
    out,
    seed,
    runs,
    seconds,
    timeout_ms,
    c(rscript(), "--vanilla", normalizePath(harness))
  )
  child_env <- c(
    Sys.getenv(),
    ZUFUZZ_BENCH_ARM = arm,
    ZUFUZZ_BENCH_ENGINE = "auto",
    ZUFUZZ_ARTIFACT_DIR = d$artifacts,
    R_NO_SEGV_HANDLER = "1",
    AFL_SKIP_BIN_CHECK = "1",
    AFL_NO_UI = "1",
    AFL_SKIP_CPUFREQ = "1",
    AFL_BENCH_UNTIL_CRASH = "1"
  )
  child_env[names(env)] <- env
  started <- Sys.time()
  run <- processx::run(
    afl,
    args,
    wd = d$wd,
    env = child_env,
    error_on_status = FALSE,
    timeout = if (is.null(seconds)) Inf else seconds * 3 + 120,
    cleanup_tree = TRUE
  )
  elapsed <- as.numeric(difftime(Sys.time(), started, units = "secs"))
  stats <- read_afl_stats(file.path(out, "default", "fuzzer_stats"))
  crashes <- list.files(file.path(out, "default", "crashes"), pattern = "^id:")
  crash <- parse_afl_crash_name(crashes)
  # AFL++ saves any crash; only the planted one solves the campaign, as
  # for the companion.
  solved <- length(crashes) > 0L && bench_reached(d$artifacts)
  list(
    engine = "afl",
    status = run$status,
    solved = solved,
    # At a finding, the executions AFL++ had done when it saved it; else
    # every execution of the campaign.
    execs = if (solved) crash$execs else stats$execs_done %||% NA_real_,
    # Wall time from launch to exit, as for the companion: what a user
    # waits. AFL++'s own clock at the finding starts after calibration.
    seconds = elapsed,
    finding_seconds = crash$time_ms / 1000,
    timeouts = stats$total_tmout %||% NA_real_,
    stats = stats,
    log = paste(run$stdout, run$stderr, sep = "\n"),
    dir = d$wd
  )
}

# afl-fuzz's arguments. The per-input timeout is always explicit: left to
# itself, afl-fuzz sets 20 ms from a 1 ms dry run, and an R child that
# byte-compiles an instrumented closure (R's JIT, on its first call in
# every child) overruns that on nearly every input, so a guided campaign
# records timeouts and never coverage (bench.yaml run 51535463462).
afl_args <- function(corpus, out, seed, runs, seconds, timeout_ms, target) {
  c(
    "-i",
    corpus,
    "-o",
    out,
    "-s",
    as.character(seed),
    "-t",
    format(timeout_ms, scientific = FALSE),
    if (!is.null(runs)) c("-E", format(runs, scientific = FALSE)),
    if (!is.null(seconds)) c("-V", format(seconds, scientific = FALSE)),
    "--",
    target
  )
}

# Whether the campaign reached the planted finding: a sidecar under the
# artifact directory whose condition is the harness's own stop().
bench_reached <- function(
  artifact_dir,
  message = "zufuzz bench: reached the nested prefix"
) {
  sidecars <- list.files(artifact_dir, pattern = "\\.json$", full.names = TRUE)
  for (f in sidecars) {
    s <- tryCatch(jsonlite::read_json(f), error = function(e) NULL)
    m <- s$condition$message
    if (is.character(m) && length(m) == 1L && grepl(message, m, fixed = TRUE)) {
      return(TRUE)
    }
  }
  FALSE
}

# What a result directory records about where it ran.
bench_manifest <- function(extra = list()) {
  afl <- Sys.which("afl-fuzz")
  afl_version <- if (nzchar(afl)) {
    v <- tryCatch(
      processx::run(afl, "-h", error_on_status = FALSE)$stdout,
      error = function(e) ""
    )
    m <- regmatches(v, regexpr("\\+\\+[0-9.]+[a-z]*", v))
    if (length(m)) m else NA_character_
  } else {
    NA_character_
  }
  cpu <- if (file.exists("/proc/cpuinfo")) {
    l <- grep("^model name", readLines("/proc/cpuinfo"), value = TRUE)
    c(
      model = sub("^model name[[:space:]]*:[[:space:]]*", "", l[[1L]]),
      n = length(l)
    )
  } else {
    c(model = NA_character_, n = NA_character_)
  }
  c(
    list(
      date = format(Sys.time(), "%Y-%m-%dT%H:%M:%SZ", tz = "UTC"),
      os = paste(Sys.info()[["sysname"]], Sys.info()[["release"]]),
      machine = Sys.info()[["machine"]],
      cpu = unname(cpu[["model"]]),
      cpus = unname(cpu[["n"]]),
      r = R.version.string,
      zufuzz = as.character(utils::packageVersion("zufuzz")),
      companion = if (requireNamespace("zufuzz.libfuzzer", quietly = TRUE)) {
        as.character(utils::packageVersion("zufuzz.libfuzzer"))
      } else {
        NA_character_
      },
      afl = afl_version,
      git = Sys.getenv("GITHUB_SHA", NA_character_),
      run = Sys.getenv("GITHUB_RUN_ID", NA_character_)
    ),
    extra
  )
}

write_manifest <- function(out, manifest) {
  dir.create(out, recursive = TRUE, showWarnings = FALSE)
  jsonlite::write_json(
    manifest,
    file.path(out, "manifest.json"),
    auto_unbox = TRUE,
    pretty = TRUE,
    null = "null",
    na = "null"
  )
}

# `--name=value` arguments, with defaults.
bench_options <- function(defaults, args = commandArgs(trailingOnly = TRUE)) {
  opts <- defaults
  for (a in args) {
    if (!grepl("^--[a-z_]+=", a)) {
      bench_abort(sprintf("bench: cannot read argument %s", a), "bench_usage")
    }
    key <- sub("^--([a-z_]+)=.*$", "\\1", a)
    if (!key %in% names(defaults)) {
      bench_abort(sprintf("bench: unknown option --%s", key), "bench_usage")
    }
    opts[[key]] <- sub("^--[a-z_]+=", "", a)
  }
  opts
}

# "1:30", "1,2,5" or "7".
parse_seeds <- function(x) {
  x <- as.character(x)
  if (grepl("^[0-9]+:[0-9]+$", x)) {
    p <- as.integer(strsplit(x, ":", fixed = TRUE)[[1L]])
    return(seq.int(p[[1L]], p[[2L]]))
  }
  as.integer(strsplit(x, ",", fixed = TRUE)[[1L]])
}

# -- Gate B (bench/gate-b-packages.R, gate-b.yaml) -----------------------

gate_b_fields <- c(
  "package",
  "functions",
  "sites",
  "topics",
  "unstable",
  "mismatches",
  "plain_seconds",
  "instrumented_seconds",
  "reached"
)

# One line of gate-b-packages.R's TSV as a named list; NA where the script
# could not count.
gate_b_row <- function(line) {
  values <- strsplit(line, "\t", fixed = TRUE)[[1L]]
  if (length(values) != length(gate_b_fields)) {
    bench_abort(
      sprintf("bench: a Gate B line has %d fields, not 9", length(values)),
      "bench_parse"
    )
  }
  row <- stats::setNames(as.list(values), gate_b_fields)
  number <- function(x) suppressWarnings(as.integer(x))
  for (f in c(
    "functions",
    "sites",
    "topics",
    "unstable",
    "mismatches",
    "reached"
  )) {
    row[[f]] <- number(row[[f]])
  }
  for (f in c("plain_seconds", "instrumented_seconds")) {
    row[[f]] <- suppressWarnings(as.numeric(row[[f]]))
  }
  row
}

# What is wrong with a Gate B result, given whether instrumenting should
# have changed nothing ("same") or, with a planted defect, something
# ("different"). Empty when it holds. A run that compared no topic, or in
# which no instrumented site ran, answers neither question.
gate_b_verdict <- function(row, expect) {
  if (!expect %in% c("same", "different")) {
    bench_abort("bench: --expect is same or different", "bench_usage")
  }
  if (is.na(row$topics) || row$topics == 0L) {
    return(sprintf("%s has no documented examples to compare", row$package))
  }
  compared <- row$topics - row$unstable
  if (compared < 1L) {
    return(sprintf(
      "none of %s's %d topics is reproducible uninstrumented",
      row$package,
      row$topics
    ))
  }
  if (is.na(row$reached) || row$reached < 1L) {
    return(sprintf(
      "%s's examples ran no instrumented site, so nothing was compared",
      row$package
    ))
  }
  if (identical(expect, "same") && row$mismatches > 0L) {
    return(sprintf(
      "instrumenting %s changed %d of %d reproducible topics",
      row$package,
      row$mismatches,
      compared
    ))
  }
  if (identical(expect, "different") && row$mismatches == 0L) {
    return(sprintf(
      "the planted defect made no difference to %s's %d reproducible topics",
      row$package,
      compared
    ))
  }
  character(0)
}

# The defect gate-b.yaml plants to show the differential can fail (#64):
# the closure with its body wrapped in invisible(), the visibility a
# careless rewrite loses (design section 5 keeps it: a synthesized `else`
# returns an invisible NULL). An example that auto-prints the result then
# prints nothing.
make_invisible <- function(fn) {
  body(fn) <- call("invisible", body(fn))
  fn
}
