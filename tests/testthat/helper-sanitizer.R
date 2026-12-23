# Helpers for the sanitizer tests. Kept out of the test files so that
# devtools::test(shuffle = TRUE), which reorders a file's top-level
# expressions, still finds them.

# A program this machine's C compiler builds with AddressSanitizer, or
# without with `sanitize = FALSE`, and that runs; NULL when it cannot build
# or run one (no compiler, or no runtime to link). gcc first, with
# -static-libasan, which puts the runtime inside the program as clang puts
# it inside a clang-built R (#113); then cc and clang as they link it.
compiled_program <- function(sanitize = TRUE) {
  dir <- tempfile("zufuzz-prog-")
  dir.create(dir)
  src <- file.path(dir, "main.c")
  writeLines("int main(void) { return 0; }", src)
  # The suffix the compiler adds on Windows, where `-o asan` writes
  # asan.exe.
  exe <- file.path(
    dir,
    paste0(
      if (sanitize) "asan" else "plain",
      if (.Platform$OS.type == "windows") ".exe" else ""
    )
  )
  attempts <- list(
    list(cc = "gcc", flags = c("-fsanitize=address", "-static-libasan")),
    list(cc = "cc", flags = "-fsanitize=address"),
    list(cc = "clang", flags = "-fsanitize=address")
  )
  for (a in attempts) {
    cc <- Sys.which(a$cc)
    if (!nzchar(cc)) {
      next
    }
    built <- suppressWarnings(system2(
      cc,
      c(if (sanitize) a$flags, shQuote(src), "-o", shQuote(exe)),
      stdout = FALSE,
      stderr = FALSE
    ))
    if (!identical(built, 0L) || !file.exists(exe)) {
      next
    }
    # A program that cannot be started counts as one that cannot run.
    ran <- tryCatch(
      processx::run(
        exe,
        env = c(Sys.getenv(), ASAN_OPTIONS = "detect_leaks=0"),
        error_on_status = FALSE
      ),
      error = function(e) NULL
    )
    if (!is.null(ran) && identical(ran$status, 0L)) {
      return(exe)
    }
  }
  NULL
}

skip_without_asan_program <- function() {
  if (is.null(compiled_program(TRUE)) || is.null(compiled_program(FALSE))) {
    testthat::skip("no C compiler here builds and runs an ASan program")
  }
}

# Evaluates `expr` with zufuzz's "will run unsanitized" warning muffled and
# any other warning left alone: where this R has no runtime and can tell,
# fuzz_file() rightly warns about sanitizer options, and that is not what the
# test is about.
without_unsanitized_warning <- function(expr) {
  withCallingHandlers(
    expr,
    warning = function(w) {
      if (grepl("will run unsanitized", conditionMessage(w), fixed = TRUE)) {
        invokeRestart("muffleWarning")
      }
    }
  )
}
