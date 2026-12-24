# A real installed package for the attached-package tests (#135, #138).
#
# What those tests are about is what library() and loadNamespace() do: copy
# the exports into package:<name>, and register S3 methods on another
# package's generic as promises. A namespace built by hand would test the
# hand-built copy, so the fixture under fixtures/zfattach/ is installed once
# per process into a temporary library, which takes a second.

attach_fixture <- new.env(parent = emptyenv())

zfattach_lib <- function() {
  if (!is.null(attach_fixture$lib)) {
    return(attach_fixture$lib)
  }
  lib <- tempfile("zfattach-lib-")
  dir.create(lib)
  out <- suppressWarnings(system2(
    file.path(R.home("bin"), "R"),
    c(
      "CMD",
      "INSTALL",
      "--no-docs",
      "--no-multiarch",
      "--no-test-load",
      "-l",
      shQuote(lib),
      shQuote(test_path("fixtures", "zfattach"))
    ),
    stdout = TRUE,
    stderr = TRUE
  ))
  if (!dir.exists(file.path(lib, "zfattach"))) {
    stop("installing fixtures/zfattach failed:\n", paste(out, collapse = "\n"))
  }
  attach_fixture$lib <- lib
  lib
}

# Loads zfattach fresh, attaches it when `attach`, and undoes all of it,
# instrumentation first, when the calling test ends. Fresh matters: the S3
# entry in base's table is a new, unforced promise after each load.
local_zfattach <- function(attach = TRUE, env = parent.frame()) {
  lib <- zfattach_lib()
  withr::defer(
    {
      clean_slate()
      detach_zfattach()
      if ("zfattach" %in% loadedNamespaces()) {
        unloadNamespace("zfattach")
      }
    },
    envir = env
  )
  detach_zfattach()
  if ("zfattach" %in% loadedNamespaces()) {
    unloadNamespace("zfattach")
  }
  loadNamespace("zfattach", lib.loc = lib)
  if (attach) {
    attach_zfattach()
  }
  asNamespace("zfattach")
}

attach_zfattach <- function() {
  suppressMessages(library(
    "zfattach",
    lib.loc = zfattach_lib(),
    character.only = TRUE
  ))
  as.environment("package:zfattach")
}

detach_zfattach <- function() {
  while ("package:zfattach" %in% search()) {
    detach("package:zfattach", character.only = TRUE)
  }
}

# The hits on one function's sites, by kind.
hits_of <- function(fn, kind = "entry") {
  s <- coverage_sites()
  sum(s$hits[s[["function"]] == fn & s$kind == kind])
}

zfattach_s3_entry <- function() {
  get(
    "print.zfattach_obj",
    envir = get(".__S3MethodsTable__.", envir = baseenv()),
    inherits = FALSE
  )
}
