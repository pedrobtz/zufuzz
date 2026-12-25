# Helpers for the tests that need a genuinely fresh R process.
#
# A child process can only `library(zufuzz)` if zufuzz is *installed*. Under
# `R CMD check` it is, which is what CI gates on; under `devtools::test()` the
# package is loaded from source by pkgload and no child can see it, so those
# tests skip with a reason rather than failing for an unrelated cause.

installed_zufuzz_lib <- function(libs = .libPaths()) {
  for (lib in libs) {
    if (dir.exists(file.path(lib, "zufuzz"))) {
      return(if (installed_is_current(lib)) lib else NA_character_)
    }
  }
  NA_character_
}

# Under devtools::test() the code under test is the source tree, and an
# installed copy may be an older build (a cached library on CI, say): a child
# running it would test the old code and fail, or pass, for the wrong
# reason. An installed copy counts only if it has every object the loaded
# namespace has. Under R CMD check the two are the same build.
installed_is_current <- function(lib, ns = asNamespace("zufuzz")) {
  index <- file.path(lib, "zufuzz", "R", "zufuzz.rdx")
  if (!file.exists(index)) {
    return(FALSE)
  }
  installed <- names(readRDS(index)$variables)
  # The R functions only: native symbols (C_*) are made when the DLL loads,
  # and pkgload adds objects of its own.
  loaded <- Filter(
    function(nm) is.function(get(nm, envir = ns)),
    ls(ns, all.names = TRUE)
  )
  all(loaded %in% installed)
}

child_env <- function(...) {
  extra <- c(...)
  env <- c(Sys.getenv(), ZUFUZZ_TEST_LIB = installed_zufuzz_lib())
  for (nm in names(extra)) {
    env[[nm]] <- extra[[nm]]
  }
  env
}

rscript_bin <- function() {
  file.path(
    R.home("bin"),
    if (.Platform$OS.type == "windows") "Rscript.exe" else "Rscript"
  )
}

run_rscript_expr <- function(code, ...) {
  res <- processx::run(
    rscript_bin(),
    c("--vanilla", "-e", code),
    env = child_env(...),
    error_on_status = FALSE,
    timeout = 120
  )
  trimws(res$stdout)
}

# Run a fixture harness over one input, in its own process, with findings
# directed somewhere disposable.
run_harness <- function(harness, input, artifact_dir, ...) {
  processx::run(
    rscript_bin(),
    c("--vanilla", harness, input),
    env = child_env(ZUFUZZ_ARTIFACT_DIR = artifact_dir, ...),
    error_on_status = FALSE,
    timeout = 120
  )
}

write_input <- function(bytes, dir = tempdir(), name = "input.bin") {
  path <- file.path(dir, name)
  dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
  writeBin(bytes, path)
  path
}

# -- the mock AFL supervisor ----------------------------------------------

# A go word, and the hello / status words the worker sends back, as the mock
# records them: four bytes, hex, in the order they were written (the worker
# writes native-endian uint32s; every platform AFL runs on is little-endian).
afl_word <- function(n) {
  paste(format(as.raw(c(n %% 256, (n %/% 256) %% 256, 0, 0))), collapse = "")
}

# The signal that ended a child, from the hex status word the mock AFL++
# read: the low seven bits of a wait() status. Linux sets 0x80 when the
# child dumped core, so a SIGABRT reads 0x86 there and 0x06 on macOS.
afl_term_signal <- function(hex) {
  bitwAnd(strtoi(substr(hex, 1L, 2L), 16L), 0x7fL)
}

skip_without_mock_afl <- function() {
  skip_on_os("windows")
  skip_if(
    is.na(installed_zufuzz_lib()),
    "zufuzz is not installed; the worker runs in a child"
  )
  skip_if_not(nzchar(Sys.which("bash")), "no bash to place descriptors 198/199")
}

# Runs fixtures/mock-afl.R in its own Rscript, which starts `harness` as an
# AFL worker and plays `steps` against it. Returns what the mock recorded,
# plus `out`, the directory the harness's children write into.
run_mock_afl <- function(
  steps,
  harness = test_path("fixtures", "harness-afl-child.R"),
  args = character(),
  env = character(),
  stdin = NULL,
  timeout = 60
) {
  dir <- tempfile("mock-afl-")
  out <- file.path(dir, "out")
  dir.create(out, recursive = TRUE)
  plan <- list(
    harness = normalizePath(harness),
    args = as.list(args),
    stdin = stdin,
    env = as.list(c(
      ZUFUZZ_TEST_LIB = installed_zufuzz_lib(),
      ZUFUZZ_MOCK_OUT = out,
      ZUFUZZ_MOCK_TEMPDIR = file.path(dir, "tempdir"),
      ZUFUZZ_ARTIFACT_DIR = file.path(dir, "artifacts"),
      `__AFL_SHM_ID` = "zufuzz-mock-no-such-segment",
      env
    )),
    steps = steps,
    timeout = timeout
  )
  plan_path <- file.path(dir, "plan.json")
  result_path <- file.path(dir, "result.json")
  jsonlite::write_json(plan, plan_path, auto_unbox = TRUE, null = "null")
  processx::run(
    rscript_bin(),
    c("--vanilla", test_path("fixtures", "mock-afl.R"), plan_path, result_path),
    env = child_env(),
    error_on_status = TRUE,
    timeout = timeout * 3
  )
  res <- jsonlite::read_json(result_path, simplifyVector = TRUE)
  res$out <- out
  res$children <- lapply(
    list.files(out, pattern = "^child-", full.names = TRUE),
    readLines
  )
  res
}

mock_send <- function(hex) list(op = "send", hex = hex)
mock_read <- function(n = 4L) list(op = "read", n = n)
mock_close <- function() list(op = "close")
mock_sleep <- function(secs = 0.3) list(op = "sleep", secs = secs)
mock_tempdir <- function() list(op = "tempdir")
