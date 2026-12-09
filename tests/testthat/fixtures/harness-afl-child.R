# Fixture: an AFL worker whose target records what each forked child saw.
#
# Driven by mock-afl.R (or a real afl-fuzz). Every input:
#   - writes a tempfile(), which fails once the session temp directory is gone;
#   - registers an exit finalizer, which must never run in a child;
#   - records its input's length and digest and the AFL sink's `prev` in a
#     file named after the child's pid, under ZUFUZZ_MOCK_OUT.
# Before fuzz(), the parent leaves `prev` non-zero, as instrumented setup code
# would, so a child that inherits it is visible.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

out <- Sys.getenv("ZUFUZZ_MOCK_OUT", unset = tempdir())
tempdir_file <- Sys.getenv("ZUFUZZ_MOCK_TEMPDIR")
if (nzchar(tempdir_file)) {
  writeLines(tempdir(), tempdir_file)
}

# Instrumented, so a real afl-fuzz sees a non-empty map after its dry run.
shape <- function(data) {
  if (length(data) > 2L) "long" else "short"
}
instrument("shape")

if (!nzchar(Sys.getenv("ZUFUZZ_MOCK_REAL_MAP"))) {
  zufuzz:::counter_attach("afl", raw(64))
  zufuzz:::counter_probe(3)
}

fuzz(
  function(data) {
    # Read before anything instrumented runs in this child.
    prev <- zufuzz:::counter_prev()
    shape(data)
    scratch <- tempfile("child-")
    writeBin(data, scratch)
    holder <- new.env()
    reg.finalizer(
      holder,
      function(e) {
        cat("ran\n", file = file.path(out, "finalizer"), append = TRUE)
      },
      onexit = TRUE
    )
    writeLines(
      c(
        length(data),
        unname(tools::md5sum(scratch)),
        prev
      ),
      file.path(out, paste0("child-", Sys.getpid()))
    )
  },
  engine = "afl",
  quiet = TRUE
)
