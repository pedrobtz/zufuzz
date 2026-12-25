#!/usr/bin/env Rscript
# Gate B, the part that needs no engine: does instrumenting a real package
# change what it does?
#
# The transformation is supposed to be invisible. The unit tests prove that on
# fixtures designed to exercise each rule; this proves it on code nobody wrote
# with zufuzz in mind. Run one package per process, so a package that breaks
# cannot take the others' results with it.
#
#   Rscript bench/gate-b-packages.R <package> [--expect=same] [--plant=none]
#
# Prints one line of TSV: package, closures, sites, topics, topics that were
# not reproducible even uninstrumented, real mismatches, plain seconds,
# instrumented seconds, and the sites the instrumented examples reached.
# Exits 1 when the result is not what --expect says (bench/lib.R's
# gate_b_verdict()): `same`, no difference, or `different`, at least one,
# which is what --plant=invisible must give. That planted defect wraps every
# instrumented closure's body in invisible(), and is how gate-b.yaml shows
# the differential can fail (#64).

script_dir <- local({
  file <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  dirname(normalizePath(file[[1L]]))
})
source(file.path(script_dir, "lib.R"))

args <- commandArgs(trailingOnly = TRUE)
if (!length(args) || startsWith(args[[1L]], "--")) {
  stop("usage: gate-b-packages.R <package> [--expect=same] [--plant=none]")
}
pkg <- args[[1L]]
opts <- bench_options(list(expect = "same", plant = "none"), args[-1L])
if (!opts$plant %in% c("none", "invisible")) {
  stop("gate-b-packages.R: --plant is none or invisible")
}

library(zufuzz)
suppressMessages(library(pkg, character.only = TRUE))

# Documented examples are the closest thing to "the package's own tests" that
# survives installation, and they exercise the paths the author thought were
# worth showing. Each topic's examples are extracted from its Rd, as R CMD
# check does (\dontrun and \donttest left out), and sourced with
# print.eval = TRUE, so an auto-printed value is compared too. The first
# version ran utils::example(echo = FALSE), which prints nothing a top-level
# call returns, and looked a topic up by its Rd file's name, which finds
# nothing where that name is not an alias: both arms then printed the same
# nothing, and a rewrite that lost visibility passed (#64).
topics <- function(p) {
  db <- tryCatch(tools::Rd_db(p), error = function(e) list())
  dir <- tempfile("gate-b-examples-")
  dir.create(dir)
  files <- vapply(
    names(db),
    function(f) {
      out <- file.path(dir, sub("\\.Rd$", ".R", f))
      tools::Rd2ex(db[[f]], out, commentDontrun = TRUE, commentDonttest = TRUE)
      if (file.exists(out)) out else NA_character_
    },
    character(1)
  )
  names(files) <- sub("\\.Rd$", "", names(db))
  files[!is.na(files)]
}

run_examples <- function(p, tops) {
  out <- character(length(tops))
  for (i in seq_along(tops)) {
    out[[i]] <- paste(
      capture.output(
        tryCatch(
          suppressWarnings(suppressMessages(
            source(
              tops[[i]],
              local = new.env(parent = globalenv()),
              echo = FALSE,
              print.eval = TRUE
            )
          )),
          error = function(e) cat("ERROR:", conditionMessage(e), "\n")
        ),
        type = "output"
      ),
      collapse = "\n"
    )
  }
  out
}

wd <- file.path(tempdir(), "gate-b")
dir.create(wd, recursive = TRUE, showWarnings = FALSE)
setwd(wd)

tops <- topics(pkg)
if (!length(tops)) {
  line <- sprintf("%s\tNA\tNA\t0\tNA\tNA\tNA\tNA\tNA", pkg)
  cat(line, "\n", sep = "")
  cat(gate_b_verdict(gate_b_row(line), opts$expect), "\n", file = stderr())
  quit(save = "no", status = 1)
}

# Control arm first. Some examples print a tempfile path, a timezone or a
# library path, and differ between two *identical* runs. Without this, those
# would be reported as "instrumentation changed the package", which is false
# and is exactly the kind of claim that wastes an afternoon. The control
# arm runs once more after the instrumented one, so an example that prints
# the time is caught even when the first two runs fell in the same second
# (withr's with_timezone did, once the exports were instrumented).
t0 <- proc.time()[["elapsed"]]
before <- run_examples(pkg, tops)
t_plain <- proc.time()[["elapsed"]] - t0
control <- run_examples(pkg, tops)

report <- instrument_package(pkg)

# instrument_package() rebinds the attached package's copies of the exports
# too (#135), and the S3 methods the control arm already dispatched (#138),
# so the examples run the exports' own bodies instrumented.
replace_binding <- getFromNamespace("replace_binding", "zufuzz")
replaced <- getFromNamespace("state", "zufuzz")$replaced
attached <- as.environment(paste0("package:", pkg))

# The planted closures replace the instrumented ones in the namespace and in
# the attached env, and are taken out again before uninstrument(), which
# restores only what still holds the instrumented closure.
planted_exports <- character(0)
if (identical(opts$plant, "invisible")) {
  for (r in replaced) {
    now <- get(r$binding, envir = r$env)
    planted <- make_invisible(now)
    replace_binding(r$env, r$binding, planted)
    if (
      exists(r$binding, envir = attached, inherits = FALSE) &&
        identical(get(r$binding, envir = attached), now)
    ) {
      replace_binding(attached, r$binding, planted)
      planted_exports <- c(planted_exports, r$name)
    }
  }
}

t0 <- proc.time()[["elapsed"]]
after <- run_examples(pkg, tops)
t_inst <- proc.time()[["elapsed"]] - t0
reached <- sum(getFromNamespace("coverage_sites", "zufuzz")()$hits > 0L)

# The closing control run, on the original closures. Since #153,
# uninstrument() leaves alone a binding that no longer holds the
# instrumented closure, so the planted ones go back to the instrumented
# closure in the namespace as well as in the attached env.
if (identical(opts$plant, "invisible")) {
  for (r in replaced) {
    replace_binding(r$env, r$binding, r$instrumented)
    if (r$name %in% planted_exports) {
      replace_binding(attached, r$binding, r$instrumented)
    }
  }
}
uninstrument()
closing <- run_examples(pkg, tops)

stable <- before == control & before == closing
unstable <- sum(!stable)

# Compare only what was reproducible to begin with.
mismatches <- sum(before[stable] != after[stable])
line <- sprintf(
  "%s\t%d\t%d\t%d\t%d\t%d\t%.2f\t%.2f\t%d",
  pkg,
  report$n_functions,
  report$n_sites,
  length(tops),
  unstable,
  mismatches,
  t_plain,
  t_inst,
  reached
)
cat(line, "\n", sep = "")

if (mismatches > 0) {
  idx <- which(stable & before != after)
  for (i in utils::head(idx, 3L)) {
    cat("MISMATCH in topic:", names(tops)[[i]], "\n", file = stderr())
  }
}

problems <- gate_b_verdict(gate_b_row(line), opts$expect)
if (length(problems)) {
  cat("Gate B:", problems, "\n", file = stderr())
  quit(save = "no", status = 1)
}
