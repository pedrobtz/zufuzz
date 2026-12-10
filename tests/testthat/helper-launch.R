# Helpers for the tests that drive harness fixtures in child processes:
# launcher, replay, minimize and fuzz_function(). Kept out of the test files
# so that devtools::test(shuffle = TRUE), which reorders a file's top-level
# expressions, still finds them.

skip_without_install <- function() {
  skip_if(
    is.na(installed_zufuzz_lib()),
    "zufuzz is not installed; this test runs a harness in a child process"
  )
}

harness <- function(name) test_path("fixtures", name)

# Produce a real finding the way a campaign would.
make_finding <- function(harness_name, bytes) {
  artifacts <- tempfile("zufuzz-found-")
  input <- write_input(bytes, tempfile("zufuzz-in-"), "seed")
  run_harness(harness(harness_name), input, artifacts)
  found <- list.files(
    artifacts,
    pattern = "^crash-[0-9a-f]+$",
    full.names = TRUE
  )
  if (!length(found)) NA_character_ else found[[1L]]
}

# Produce a real finding the way a campaign would, and hand back the artifact.
make_finding_run <- function(harness_name, bytes) {
  artifacts <- tempfile("zufuzz-found-")
  input <- write_input(bytes, tempfile("zufuzz-in-"), "seed")
  run <- run_harness(harness(harness_name), input, artifacts)
  found <- list.files(
    artifacts,
    pattern = "^crash-[0-9a-f]+$",
    full.names = TRUE
  )
  list(run = run, artifact = if (length(found)) found[[1L]] else NA_character_)
}

corpus_of <- function(...) {
  dir <- tempfile("zufuzz-corpus-")
  dir.create(dir, recursive = TRUE)
  inputs <- list(...)
  for (i in seq_along(inputs)) {
    writeBin(inputs[[i]], file.path(dir, sprintf("input-%02d", i)))
  }
  dir
}

# ps(1) is the oracle for pid_alive(); skip where it cannot answer for this
# very process (CI's gcc-asan container fails it with "Function not
# implemented", #114).
skip_without_ps <- function() {
  me <- as.character(Sys.getpid())
  out <- tryCatch(
    suppressWarnings(system2(
      "ps",
      c("-p", me, "-o", "pid="),
      stdout = TRUE,
      stderr = FALSE
    )),
    error = function(e) character()
  )
  testthat::skip_if_not(me %in% trimws(out), "ps(1) cannot list this process")
}

# Whether a process is still running, asked of ps(1) rather than of
# anything the launcher itself keeps. A zombie is dead: an orphan is reaped by
# PID 1, and in a container PID 1 often never reaps, so a killed grandchild
# stays listed with state Z.
pid_alive <- function(pid) {
  out <- suppressWarnings(system2(
    "ps",
    c("-p", pid, "-o", "pid=", "-o", "stat="),
    stdout = TRUE,
    stderr = FALSE
  ))
  fields <- strsplit(trimws(out), "[[:space:]]+")
  any(vapply(
    fields,
    function(f) {
      length(f) >= 2L &&
        identical(f[[1L]], as.character(pid)) &&
        !startsWith(f[[2L]], "Z")
    },
    logical(1)
  ))
}

# The compiler's ASan runtime, for the preload tests: gcc's libasan, which
# every Ubuntu gcc installs (libgcc-<v>-dev depends on it), or NULL. Not in
# an R that already has a sanitizer runtime (the sanitizer jobs), where a
# second one would abort the child before it starts.
asan_runtime_for_tests <- function() {
  if (!file.exists("/proc/self/maps") || sanitizer_status()$sanitized) {
    return(NULL)
  }
  # clang links its ASan runtime into the R binary, where /proc/self/maps
  # does not show it (#113): a second runtime preloaded into that R fails
  # to start, so the tests that preload one need an R with none.
  if (r_binary_has_asan()) {
    return(NULL)
  }
  if (!nzchar(Sys.which("gcc"))) {
    return(NULL)
  }
  rt <- suppressWarnings(tryCatch(
    system2(
      "gcc",
      "-print-file-name=libasan.so",
      stdout = TRUE,
      stderr = FALSE
    ),
    error = function(e) character(0)
  ))
  if (length(rt) && file.exists(rt[[1L]])) rt[[1L]] else NULL
}

r_binary_has_asan <- function() {
  exe <- "/proc/self/exe"
  size <- file.size(exe)
  if (is.na(size)) {
    return(FALSE)
  }
  length(grepRaw("AddressSanitizer", readBin(exe, "raw", size), fixed = TRUE)) >
    0
}
