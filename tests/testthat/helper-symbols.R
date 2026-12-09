# Helpers for test-symbols.R (see helper-launch.R for why they live here).

# Deliberately absent from this list:
#   write, fork, waitpid -- the AFL fork server (Stage 6) writes protocol
#   bytes to file descriptors 198/199 and forks the worker. Those are not
#   writes to R's standard streams, which is what the rule is about, so the
#   stdio family below is forbidden and the raw descriptor calls are not.
forbidden_exact <- c(
  # end the process
  "exit",
  "_exit",
  "_Exit",
  "abort",
  "quick_exit",
  # signal it: a crash is raised from R with tools::pskill(), never from C
  "raise",
  "kill",
  "pthread_kill",
  # write to the standard streams
  "printf",
  "fprintf",
  "vprintf",
  "vfprintf",
  "perror",
  "puts",
  "fputs",
  "putchar",
  "fputc",
  "fwrite",
  # hand control to another program
  "system",
  "popen",
  "execl",
  "execv",
  "execvp",
  "execve"
)

forbidden_prefixes <- c(
  "__sanitizer_",
  "__asan_",
  "__msan_",
  "__ubsan_",
  "__tsan_",
  "LLVMFuzzer"
)

# A coverage or sanitizer build is not the object CRAN gets. gcc's --coverage
# links the gcov runtime in, which calls abort() and stdio to write its .gcda
# files; -fsanitize makes the compiler emit calls to __ubsan_handle_* and
# __asan_*. Both tests below would then report the instrumentation, not
# zufuzz, so they skip on such a build and say so. Every plain leg of
# R-CMD-check still runs them. The build is recognised by its own symbols,
# by covr's marker, or by the user Makevars r-actions writes for these jobs.
instrumented_build <- function(path) {
  nm <- Sys.which("nm")
  syms <- if (nzchar(nm)) {
    suppressWarnings(system2(nm, shQuote(path), stdout = TRUE, stderr = FALSE))
  } else {
    character()
  }
  marker <- paste0(
    "(__gcov_|__llvm_profile_|__llvm_gcov|__ubsan_handle_|",
    "__asan_init|__asan_report_|__tsan_init|__msan_init)"
  )
  if (any(grepl(marker, syms))) {
    return(TRUE)
  }
  if (identical(Sys.getenv("R_COVR"), "true")) {
    return(TRUE)
  }
  makevars <- Sys.getenv("R_MAKEVARS_USER", path.expand("~/.R/Makevars"))
  file.exists(makevars) &&
    any(grepl("--coverage|-fsanitize", readLines(makevars, warn = FALSE)))
}

zufuzz_dll_path <- function() {
  dll <- getLoadedDLLs()[["zufuzz"]]
  if (is.null(dll)) {
    return(NA_character_)
  }
  dll[["path"]]
}

# A reload during a development session (`devtools::document()` followed by
# `devtools::test()` in one process) leaves getLoadedDLLs() reporting the
# path from the earlier load, whose temp directory is gone. That is a
# dev-loop artifact, not a problem with the object -- but it must skip with a
# message that says so, rather than one implying `nm` failed. Under
# `R CMD check`, which is what CI gates on, the package is installed once and
# this never arises.
dll_is_readable <- function(path) {
  !is.na(path) && nzchar(path) && file.exists(path)
}

# Undefined (imported) symbols of a shared object, normalised to their C
# names. Both `nm` spellings are tried because a shared object's undefined
# symbols live in the dynamic table on Linux, while macOS reports them from
# the ordinary one.
undefined_symbols <- function(path) {
  nm <- Sys.which("nm")
  if (!nzchar(nm)) {
    return(NULL)
  }

  lines <- character()
  for (flags in list(c("-D", "--undefined-only"), "-u")) {
    out <- suppressWarnings(
      system2(nm, c(flags, shQuote(path)), stdout = TRUE, stderr = FALSE)
    )
    if (is.null(attr(out, "status"))) {
      lines <- c(lines, out)
    }
  }
  if (!length(lines)) {
    return(NULL)
  }

  lines <- trimws(lines)
  lines <- lines[nzchar(lines)]
  syms <- vapply(
    strsplit(lines, "[[:space:]]+"),
    function(x) x[[length(x)]],
    character(1)
  )
  # Drop glibc version suffixes (memcpy@GLIBC_2.14) and the single leading
  # underscore Mach-O adds to every C symbol.
  syms <- sub("@.*$", "", syms)
  if (identical(Sys.info()[["sysname"]], "Darwin")) {
    syms <- sub("^_", "", syms)
  }
  unique(syms)
}
