# Fixture: plays libFuzzer's side of `-minimize_crash` for test-minimize.R,
# with no engine installed. It records the arguments, working directory and
# environment it was started with, and, unless ZUFUZZ_TEST_NO_OUTPUT is set,
# writes "zf" where -exact_artifact_path says, as libFuzzer leaves its
# smallest crashing input there.
args <- commandArgs(trailingOnly = TRUE)
saveRDS(
  list(
    args = args,
    wd = getwd(),
    expect = Sys.getenv("ZUFUZZ_EXPECT_FINGERPRINT"),
    no_segv = Sys.getenv("R_NO_SEGV_HANDLER"),
    artifact_dir = Sys.getenv("ZUFUZZ_ARTIFACT_DIR")
  ),
  Sys.getenv("ZUFUZZ_TEST_RECORD")
)
out <- sub(
  "^-exact_artifact_path=",
  "",
  grep("^-exact_artifact_path=", args, value = TRUE)
)
if (length(out) && !nzchar(Sys.getenv("ZUFUZZ_TEST_NO_OUTPUT"))) {
  writeBin(charToRaw("zf"), out)
}
