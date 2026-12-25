# The Stage 0 gate (roadmap) and the layering rule (design section 15), in one
# test.
#
# zufuzz's shared object must not be able to end the R process, signal it,
# write to its standard streams, or reference a fuzzing-engine or sanitizer
# symbol. Code that genuinely needs any of those belongs in the
# zufuzz.libfuzzer companion package, which is distributed outside CRAN.
#
# Checking the built object rather than the sources also catches a forbidden
# call reached through a header or an inline function, and it is the same
# evidence `R CMD check --as-cran` uses when it decides whether to raise the
# "compiled code calls ..." NOTE.
#
# Platform coverage, as measured on CI rather than assumed: this runs on
# Linux (`nm -D --undefined-only` over the ELF dynamic table) and on macOS
# (`nm -u`, one leading underscore stripped). On Windows it skips, because
# Rtools does not put `nm` on the PATH during checks and a PE DLL carries no
# undefined-symbol table for it to read anyway. Windows is covered instead by
# R's own "checking compiled code" step, which reports OK there. If the scan
# skips on a platform where it used to run, that is a regression worth
# chasing -- a skip is not a pass.

test_that("the shared object cannot terminate R or write to its streams", {
  path <- zufuzz_dll_path()
  skip_if(is.na(path), "zufuzz DLL is not loaded")
  skip_if_not(
    dll_is_readable(path),
    "DLL path is stale (package reloaded in-session)"
  )
  skip_if_not(nzchar(Sys.which("nm")), "nm is not available")
  skip_if(instrumented_build(path), "coverage or sanitizer build")

  syms <- undefined_symbols(path)
  # nm reads ELF and Mach-O; only on Windows is an empty list nm's limit
  # rather than a broken parse, which must fail, not skip (#162).
  if (.Platform$OS.type != "windows") {
    expect_gt(length(syms), 0L)
  }
  skip_if(is.null(syms) || !length(syms), "nm reported no symbols")

  # Guard against the check silently passing because parsing broke: a real R
  # package always imports something from R itself.
  expect_true(any(startsWith(syms, "R_") | startsWith(syms, "Rf_")))

  expect_equal(intersect(syms, forbidden_exact), character(0))
})

test_that("the shared object references no engine or sanitizer symbol", {
  path <- zufuzz_dll_path()
  skip_if(is.na(path), "zufuzz DLL is not loaded")
  skip_if_not(
    dll_is_readable(path),
    "DLL path is stale (package reloaded in-session)"
  )
  skip_if_not(nzchar(Sys.which("nm")), "nm is not available")
  skip_if(instrumented_build(path), "coverage or sanitizer build")

  syms <- undefined_symbols(path)
  # nm reads ELF and Mach-O; only on Windows is an empty list nm's limit
  # rather than a broken parse, which must fail, not skip (#162).
  if (.Platform$OS.type != "windows") {
    expect_gt(length(syms), 0L)
  }
  skip_if(is.null(syms) || !length(syms), "nm reported no symbols")

  matched <- unlist(lapply(
    forbidden_prefixes,
    function(p) syms[startsWith(syms, p)]
  ))
  expect_equal(as.character(matched), character(0))
})
