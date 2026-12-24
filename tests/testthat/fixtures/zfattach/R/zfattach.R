# Installed into a temporary library by helper-attach.R. `classify()` is
# exported, so `library(zfattach)` copies it into package:zfattach (#135);
# print.zfattach_obj is registered in base's S3 table as a promise, which
# the first dispatch forces (#138).
classify <- function(x) if (x > 0) label("pos") else label("neg")
label <- function(s) s
print.zfattach_obj <- function(x, ...) {
  cat("zfattach_obj\n")
  invisible(x)
}
