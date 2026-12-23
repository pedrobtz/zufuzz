# Fixture: dies of a real SIGSEGV, with no sanitizer and no sidecar, on any
# input beginning with "zf": a native death, as a crash kills a target. It
# needs no zufuzz, because nothing of R's runs after the signal. Under
# ZUFUZZ_TEST_EMULATE_ENGINE it also does what libFuzzer does for such a
# death first: writes the input as crash-<sha1> to ZUFUZZ_ARTIFACT_DIR and
# names it on stderr. ZUFUZZ_TEST_ENV_OUT, when set, receives the sanitizer
# variables this process ran under.
args <- commandArgs(trailingOnly = TRUE)
inputs <- args[!startsWith(args, "-")]
files <- unlist(lapply(inputs, function(a) {
  if (dir.exists(a)) list.files(a, full.names = TRUE) else a
}))
out <- Sys.getenv("ZUFUZZ_TEST_ENV_OUT")
if (nzchar(out)) {
  vars <- c("ASAN_OPTIONS", "UBSAN_OPTIONS", "LD_PRELOAD", "HOME")
  writeLines(paste0(vars, "=", Sys.getenv(vars)), out)
}
for (f in files) {
  bytes <- readBin(f, "raw", file.info(f)$size)
  if (length(bytes) >= 2L && identical(as.integer(bytes[1:2]), c(122L, 102L))) {
    if (nzchar(Sys.getenv("ZUFUZZ_TEST_EMULATE_ENGINE"))) {
      dir <- Sys.getenv("ZUFUZZ_ARTIFACT_DIR")
      name <- paste0(
        "crash-",
        digest::digest(bytes, algo = "sha1", serialize = FALSE)
      )
      writeBin(bytes, file.path(dir, name))
      message(
        "artifact_prefix='",
        dir,
        "/'; Test unit written to ",
        file.path(dir, name)
      )
    }
    # SIGSEGV is 11 on Linux, macOS and the BSDs; tools exports no name for it.
    tools::pskill(Sys.getpid(), 11L)
    Sys.sleep(10)
  }
}
