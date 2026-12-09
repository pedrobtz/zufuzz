#!/usr/bin/env Rscript
#
# Captures real sanitizer reports from R, with gcc and clang, under ASan and
# UBSan, on Linux (#57), and checks that zufuzz reads each one to its known
# answer.
#
# tests/testthat/fixtures/sanitizer/ holds logs the parser is tested on.
# Fixtures must be captured, never written by hand (CLAUDE.md): a parser
# checked only against the formats it was written from misses the next one.
# This script builds docker/fixture/zufuzzasan four times -- {gcc, clang} x
# {address, undefined} -- loads each build into a stock R with the runtime
# preloaded, provokes its defect, and writes the report to
#
#   tests/testthat/fixtures/sanitizer/linux-<compiler>-<asan|ubsan>.log
#
# with the toolchain in linux-captured.PROVENANCE. sanitizer.yaml runs it on
# every pull request, so a compiler whose report zufuzz no longer reads
# fails there; its artifact is what gets committed when the fixtures are
# refreshed.
#
#   Rscript docker/capture-sanitizer-logs.R
#
# Linux only (see verify-sanitizer-path.R for why). Exits non-zero on the
# first build, capture or parse that fails.

pkgload::load_all(quiet = TRUE)

say <- function(...) cat(..., "\n", sep = "")
fail <- function(...) {
  cat("FAIL: ", ..., "\n", sep = "")
  quit(status = 1L)
}
if (!identical(Sys.info()[["sysname"]], "Linux")) {
  fail("this script captures Linux reports; run it on Linux")
}

root <- dirname(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
))
if (!length(root) || is.na(root) || !nzchar(root)) {
  root <- "docker"
}
src <- file.path(root, "fixture", "zufuzzasan")
out_dir <- file.path(root, "..", "tests", "testthat", "fixtures", "sanitizer")
if (!dir.exists(src) || !dir.exists(out_dir)) {
  fail("run from the package root: no ", src, " or ", out_dir)
}

first_line <- function(cmd, args) {
  out <- suppressWarnings(tryCatch(
    system2(cmd, args, stdout = TRUE, stderr = FALSE),
    error = function(e) character(0)
  ))
  if (length(out)) out[[1L]] else NA_character_
}

# The runtime to preload, per compiler and sanitizer. gcc answers for its
# own library by name; clang keeps its runtimes in a directory of its own,
# named per architecture in older layouts.
runtime <- function(cc, san) {
  arch <- R.version$arch
  if (identical(cc, "gcc")) {
    lib <- first_line(
      "gcc",
      sprintf(
        "-print-file-name=lib%s.so",
        if (san == "asan") "asan" else "ubsan"
      )
    )
    return(if (!is.na(lib) && file.exists(lib)) lib else NA_character_)
  }
  dir <- first_line("clang", "-print-runtime-dir")
  stem <- if (san == "asan") "asan" else "ubsan_standalone"
  cands <- c(
    file.path(dir, sprintf("libclang_rt.%s-%s.so", stem, arch)),
    file.path(dir, sprintf("libclang_rt.%s.so", stem))
  )
  cands <- cands[file.exists(cands)]
  if (!length(cands)) {
    # The packaged runtimes may sit beside the triple directory clang
    # reports rather than in it.
    cands <- list.files(
      dirname(dir),
      pattern = sprintf("^libclang_rt\\.%s(-%s)?\\.so$", stem, arch),
      recursive = TRUE,
      full.names = TRUE
    )
  }
  if (length(cands)) cands[[1L]] else NA_character_
}

options_env <- function() {
  opts <- sanitizer_options()
  c(
    ASAN_OPTIONS = unname(opts[["ASAN_OPTIONS"]]),
    UBSAN_OPTIONS = unname(opts[["UBSAN_OPTIONS"]])
  )
}

build <- function(cc, san, rt) {
  flag <- if (san == "asan") "address" else "undefined"
  extra <- if (identical(cc, "clang")) {
    sprintf(" -shared-libsan -Wl,-rpath,%s", dirname(rt))
  } else {
    ""
  }
  makevars <- tempfile("zufuzz-makevars-")
  writeLines(
    c(
      sprintf("CC = %s", cc),
      sprintf(
        "CFLAGS = -g -O1 -fno-omit-frame-pointer -fsanitize=%s",
        flag
      ),
      sprintf("LDFLAGS = -fsanitize=%s%s", flag, extra)
    ),
    makevars
  )
  lib <- tempfile(sprintf("zufuzz-%s-%s-lib-", cc, san))
  dir.create(lib)
  # A fresh copy each time: R CMD INSTALL builds in the source tree, and
  # make would otherwise link the previous variant's objects.
  copy <- tempfile("zufuzz-fixture-")
  dir.create(copy)
  file.copy(src, copy, recursive = TRUE)
  res <- processx::run(
    file.path(R.home("bin"), "R"),
    c(
      "CMD",
      "INSTALL",
      "--no-test-load",
      paste0("--library=", lib),
      file.path(copy, basename(src))
    ),
    env = c(Sys.getenv(), options_env(), R_MAKEVARS_USER = makevars),
    error_on_status = FALSE
  )
  if (res$status != 0L) {
    cat(utils::tail(strsplit(res$stderr, "\n")[[1]], 25), sep = "\n")
    fail(cc, " ", san, ": the fixture did not build")
  }
  lib
}

provoke <- function(lib, rt, fn, bytes) {
  script <- tempfile("zufuzz-provoke-", fileext = ".R")
  writeLines(
    sprintf(
      'library(zufuzzasan, lib.loc = %s)\ninvisible(%s(as.raw(c(%s))))\ncat("survived\\n")',
      deparse(lib),
      fn,
      paste(as.integer(bytes), collapse = ", ")
    ),
    script
  )
  symbolizer <- Sys.which("llvm-symbolizer")
  processx::run(
    file.path(R.home("bin"), "Rscript"),
    c("--vanilla", script),
    env = c(
      Sys.getenv(),
      options_env(),
      LD_PRELOAD = rt,
      R_NO_SEGV_HANDLER = "1",
      if (nzchar(symbolizer)) {
        c(
          ASAN_SYMBOLIZER_PATH = unname(symbolizer),
          UBSAN_SYMBOLIZER_PATH = unname(symbolizer)
        )
      }
    ),
    error_on_status = FALSE
  )
}

# What each defect must read as.
expected <- list(
  asan = list(
    fn = "consume",
    bytes = charToRaw(paste0("ZUFZ", strrep("A", 64))),
    kind = "asan",
    category = "heap-buffer-overflow",
    frame = "C_consume"
  ),
  ubsan = list(
    fn = "overflow",
    bytes = c(charToRaw("ZUUB"), as.raw(5)),
    kind = "ubsan",
    category = "undefined-behavior",
    frame = "C_overflow"
  )
)

provenance <- c(
  "Captured by docker/capture-sanitizer-logs.R (#57): docker/fixture/zufuzzasan",
  "built with each compiler and sanitizer, loaded into a stock R with the",
  "runtime preloaded, its defect provoked. Real output, unedited.",
  "",
  sprintf("date      %s", format(Sys.time(), "%Y-%m-%d", tz = "UTC")),
  sprintf("R         %s", R.version.string),
  sprintf(
    "os        %s",
    first_line(
      "sh",
      c("-c", shQuote(". /etc/os-release && echo \"$PRETTY_NAME\""))
    )
  ),
  sprintf("gcc       %s", first_line("gcc", "--version")),
  sprintf("clang     %s", first_line("clang", "--version")),
  sprintf(
    "run       %s",
    if (nzchar(Sys.getenv("GITHUB_RUN_ID"))) {
      sprintf(
        "%s/%s/actions/runs/%s",
        Sys.getenv("GITHUB_SERVER_URL"),
        Sys.getenv("GITHUB_REPOSITORY"),
        Sys.getenv("GITHUB_RUN_ID")
      )
    } else {
      "local"
    }
  ),
  "",
  "file                     compiler  sanitizer  runtime preloaded"
)

problems <- character(0)
problem <- function(...) {
  msg <- paste0(...)
  cat("PROBLEM: ", msg, "\n", sep = "")
  problems <<- c(problems, msg)
}

for (cc in c("gcc", "clang")) {
  for (san in c("asan", "ubsan")) {
    want <- expected[[san]]
    rt <- runtime(cc, san)
    if (is.na(rt)) {
      fail(cc, " ", san, ": no runtime found to preload")
    }
    say("== ", cc, " ", san, " (", rt, ")")
    lib <- build(cc, san, rt)

    control <- provoke(lib, rt, want$fn, charToRaw("harmless"))
    if (!identical(control$status, 0L)) {
      cat(control$stderr)
      fail(cc, " ", san, ": the control input killed the process")
    }

    crash <- provoke(lib, rt, want$fn, want$bytes)
    if (identical(crash$status, 0L)) {
      fail(cc, " ", san, ": the defect did not end the process")
    }
    log <- strsplit(crash$stderr, "\n")[[1]]
    name <- sprintf("linux-%s-%s.log", cc, san)
    writeLines(log, file.path(out_dir, name))

    provenance <- c(
      provenance,
      sprintf("%-24s %-9s %-10s %s", name, cc, san, rt)
    )

    report <- parse_sanitizer_log(log)
    if (is.null(report)) {
      cat(utils::tail(log, 30), sep = "\n")
      problem(cc, " ", san, ": zufuzz found no report")
      next
    }
    say("  kind ", report$kind, ", category ", report$category)
    say("  location ", report$location, ", function ", report$function_name)
    say("  frame 1 ", report$top_frames[1])
    if (!identical(report$kind, want$kind)) {
      problem(cc, " ", san, ": kind ", report$kind)
    }
    if (!identical(report$category, want$category)) {
      problem(cc, " ", san, ": category ", report$category)
    }
    if (
      !length(report$top_frames) || !grepl(want$frame, report$top_frames[[1]])
    ) {
      problem(cc, " ", san, ": frame 1 is ", report$top_frames[1])
    }
    if (is.null(fingerprint_sanitizer(report))) {
      problem(cc, " ", san, ": no fingerprint")
    }
  }
}

writeLines(provenance, file.path(out_dir, "linux-captured.PROVENANCE"))
if (length(problems)) {
  fail(length(problems), " problem(s); the logs were kept")
}
say("")
say("PASS: four real reports, each read to its known answer.")
