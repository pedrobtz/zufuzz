# Fixture: kills its own R process on an input beginning with "zf" (#208),
# the way a native crash or a fatal sanitizer report ends a target, and
# raises an R error on an input that is exactly "boom", so a test can tell
# that the batch went on past the death. SIGKILL on Unix, so no handler of
# R's or of a sanitizer's runs and nothing is written after it. Windows has
# no SIGKILL: tools::SIGKILL is NA there, and pskill() silently ignores an
# NA signal, so the first CI run on Windows never died (PR #210). Any other
# signal is TerminateProcess(h, 1) there (R's src/library/tools/src/
# signals.c), as hard a kill as SIGKILL, so SIGTERM is used. Should the
# kill not happen, the fixture fails loudly with an R error rather than
# returning as if the input were fine.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
library(zufuzz)

target <- function(data) {
  if (length(data) >= 2L && identical(as.integer(data[1:2]), c(122L, 102L))) {
    signal <- if (.Platform$OS.type == "windows") {
      tools::SIGTERM
    } else {
      tools::SIGKILL
    }
    tools::pskill(Sys.getpid(), signal)
    Sys.sleep(5)
    stop("zufuzz fixture: pskill() did not end this process")
  }
  if (identical(data, charToRaw("boom"))) {
    stop("zufuzz fixture: the input after the death")
  }
  invisible(NULL)
}

fuzz(target, engine = "none", quiet = TRUE)
