# Helpers for test-docs.R (see helper-launch.R for why they live here).

# The R code a Markdown or R Markdown file shows: every ```r and ```{r}
# block, including those with eval = FALSE, since a reader runs those too.
# Output lines (`#>`) are comments to the parser.
doc_r_code <- function(path) {
  lines <- readLines(path, warn = FALSE, encoding = "UTF-8")
  code <- character(0)
  inside <- FALSE
  for (line in lines) {
    if (!inside && grepl("^```+ *(r|\\{r[ ,}])", line)) {
      inside <- TRUE
    } else if (inside && grepl("^```+ *$", line)) {
      inside <- FALSE
    } else if (inside) {
      code <- c(code, line)
    }
  }
  code
}

# Every function name the code calls, by name.
called_names <- function(code) {
  exprs <- parse(text = code, keep.source = FALSE)
  out <- character(0)
  walk <- function(x) {
    if (is.call(x)) {
      head <- x[[1L]]
      if (is.symbol(head)) {
        out <<- c(out, as.character(head))
      }
      for (part in as.list(x)) {
        if (!missing(part)) walk(part)
      }
    }
  }
  for (e in exprs) {
    walk(e)
  }
  unique(out)
}

# The calls a reader cannot make: functions in zufuzz's namespace that it
# does not export. A name the namespace does not define (base R, another
# package, the reader's own) is not zufuzz's to judge.
unexported_calls <- function(code, ns = asNamespace("zufuzz")) {
  nms <- called_names(code)
  internal <- nms[vapply(
    nms,
    function(n) exists(n, envir = ns, inherits = FALSE),
    logical(1)
  )]
  setdiff(internal, getNamespaceExports(ns))
}

# The documentation sources reachable from here: the checkout's README and
# vignettes under devtools::test(), the installed vignette sources under
# R CMD check. Named by file.
doc_sources <- function() {
  root <- testthat::test_path("..", "..")
  found <- c(
    file.path(root, "README.md"),
    Sys.glob(file.path(root, "vignettes", "*.Rmd")),
    Sys.glob(file.path(system.file("doc", package = "zufuzz"), "*.Rmd"))
  )
  found <- found[file.exists(found)]
  found[!duplicated(basename(found))]
}
