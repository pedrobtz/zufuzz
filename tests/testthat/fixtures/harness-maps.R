# Fixture: records whether a sanitizer runtime is mapped into this process,
# in the file ZUFUZZ_TEST_MAPS_OUT names, then runs its inputs once. The
# preload tests use it to see what fuzz_file() actually gave the child.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)
maps <- readLines("/proc/self/maps", warn = FALSE)
writeLines(
  if (any(grepl("libasan|libclang_rt\\.asan", maps))) "asan" else "none",
  Sys.getenv("ZUFUZZ_TEST_MAPS_OUT")
)
fuzz(function(data) invisible(length(data)), engine = "none", quiet = TRUE)
