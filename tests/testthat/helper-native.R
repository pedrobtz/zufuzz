# Helpers shared by the native-layer tests (counters, the AFL worker, the
# provider). Kept here rather than at the top of a test file so that
# devtools::test(shuffle = TRUE), which reorders a file's top-level
# expressions, still finds them.

# The counter region is process-global by design (libFuzzer needs a stable
# address for the life of the process), so every counters test thaws first
# and leaves the region in `none` mode.
reset_counters <- function(n = 16) {
  counter_thaw()
  counter_alloc(n)
  counter_reset()
}

withr_teardown <- function() {
  counter_thaw()
  counter_alloc(0)
}

skip_without_afl <- function() {
  skip_if_not(engine_available("afl"), "afl-fuzz is not installed")
}

corpus_with <- function(...) {
  dir <- tempfile("zufuzz-corpus-")
  dir.create(dir, recursive = TRUE)
  items <- list(...)
  for (i in seq_along(items)) {
    writeBin(items[[i]], file.path(dir, sprintf("in-%02d", i)))
  }
  dir
}

attach_with_env <- function(id, map_size) {
  withr::local_envvar(c(`__AFL_SHM_ID` = id, AFL_MAP_SIZE = map_size))
  attached <- suppressMessages(afl_attach_map())
  list(attached = attached, size = .Call(C_zufuzz_afl_map_size))
}

int_max_r <- .Machine$integer.max

# uninstrument() is refused while the libFuzzer sink holds the region (#74),
# so a test that attached it lets it go first: counter_thaw() stands for
# the engine having ended, which in a real campaign ends the process.
clean_slate <- function() {
  if (identical(counter_sink(), "libfuzzer")) {
    counter_thaw()
  }
  uninstrument()
}
