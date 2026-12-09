# zutoml's side of the reference replay (reference.py): reads each document
# as TOML 1.0.0, the version Python's tomllib reads, and writes what zutoml
# made of it as JSON, for reference.py to compare with tomllib.
#
#   Rscript tools/targets/zutoml/tagged.R <out.json> <file-or-dir>...
#
# One record per file: `file`, `status` ("accept", "refuse" for a
# zutoml_parse_error or zutoml_limit_error, "unrepresentable" for valid TOML
# R cannot hold), `kind` (the condition's kind when refused), and for an
# accepted document `value`, in toml-test's tagged form: a scalar is
# {"type", "value"} with the value as text, as toml-test writes it. Tables
# are {"keys", "values"} pairs rather than JSON objects, since a TOML key may
# be "" or repeat a JSON-special name.
#
# The types come from toml_parse(positions = TRUE), which records each key's
# and array element's TOML type in the order of the parsed value; the R value
# alone cannot say whether 3e9 was an integer or a float.
library(zutoml)
Sys.setenv(TZ = "UTC")

args <- commandArgs(trailingOnly = TRUE)
if (length(args) < 2L) {
  stop("usage: tagged.R <out.json> <file-or-dir>...", call. = FALSE)
}
out <- args[[1L]]
paths <- args[-1L]
files <- unlist(lapply(paths, function(p) {
  if (dir.exists(p)) {
    sort(list.files(p, full.names = TRUE, recursive = TRUE, all.files = TRUE))
  } else {
    p
  }
}))

scalar_text <- function(x, type) {
  if (type == "integer") {
    if (inherits(x, "toml_bigint")) {
      return(as.character(unclass(x)))
    }
    return(sprintf("%.0f", as.double(x)))
  }
  if (type == "float") {
    if (is.nan(x)) {
      return("nan")
    }
    if (is.infinite(x)) {
      return(if (x > 0) "inf" else "-inf")
    }
    return(sprintf("%.17g", x))
  }
  if (type == "bool") {
    return(if (x) "true" else "false")
  }
  # string, and the date-times, read with datetimes = "keep".
  as.character(x)
}

# Pre-order, as the positions table lists them; `row` is the next row.
tagged <- function(doc) {
  pos <- attr(doc, "toml_positions")
  attr(doc, "toml_positions") <- NULL
  row <- 0L
  walk <- function(x, type) {
    if (type %in% c("table", "inline_table")) {
      keys <- names(x) %||% character(0)
      values <- lapply(seq_along(x), function(i) {
        row <<- row + 1L
        walk(x[[i]], pos$type[[row]])
      })
      return(list(keys = as.list(keys), values = values))
    }
    if (type %in% c("array", "array_of_tables")) {
      return(list(
        array = lapply(seq_along(x), function(i) {
          row <<- row + 1L
          walk(x[[i]], pos$type[[row]])
        })
      ))
    }
    list(type = type, value = scalar_text(x, type))
  }
  value <- walk(doc, "table")
  if (row != nrow(pos)) {
    stop("tagged.R: the positions table does not match the value")
  }
  value
}

`%||%` <- function(a, b) if (is.null(a)) b else a

records <- lapply(files, function(f) {
  bytes <- readBin(f, "raw", n = file.size(f))
  res <- tryCatch(
    toml_parse(
      bytes,
      version = "1.0.0",
      simplify = "none",
      datetimes = "keep",
      positions = TRUE
    ),
    zutoml_unrepresentable = function(e) {
      list(status = "unrepresentable", kind = e$kind)
    },
    zutoml_parse_error = function(e) list(status = "refuse", kind = e$kind),
    zutoml_limit_error = function(e) list(status = "refuse", kind = e$kind)
  )
  if (is.null(attr(res, "toml_positions"))) {
    return(c(list(file = f), res))
  }
  list(file = f, status = "accept", value = tagged(res))
})

jsonlite::write_json(records, out, auto_unbox = TRUE, digits = NA)
