# Self harness: draw(), as_seed() and object_from() (#54).
#
# The oracle is the round trip design section 11 promises: an object drawn
# from some bytes, saved with as_seed(), is written as exactly those bytes,
# under their SHA-1, and drawing from the file -- by draw(bytes =) and by
# object_from() -- gives an identical object. And the spec's limits hold:
# no vector longer than max_len, no list deeper than max_depth, strings of
# at most 16 bytes and names of at most 8.
#
# Specs that can generate NULL are skipped: draw() cannot attach bytes to
# NULL (#98).
library(zufuzz)
here <- dirname(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
))
source(file.path(here, "self.R"))

gen <- self_copy(c(
  "draw",
  "as_seed",
  "object_from",
  "fuzzed_data_provider",
  "consume_object_impl",
  "consume_logical",
  "consume_integer",
  "consume_numeric",
  "consume_character",
  "consume_names",
  "nasty",
  "decode_string",
  "clamp_count"
))

within_limits <- function(x, spec, depth = 0L) {
  if (is.null(x)) {
    return(TRUE)
  }
  if (length(x) > spec$max_len || depth > spec$max_depth) {
    return(FALSE)
  }
  nm <- names(x)
  if (!is.null(nm) && any(nchar(nm, type = "bytes") > 8L)) {
    return(FALSE)
  }
  if (is.character(x) && any(nchar(x[!is.na(x)], type = "bytes") > 16L)) {
    return(FALSE)
  }
  if (is.list(x)) {
    return(all(vapply(
      x,
      within_limits,
      logical(1),
      spec = spec,
      depth = depth + 1L
    )))
  }
  TRUE
}

test_one_input <- function(data) {
  # The spec from the first bytes, read by zufuzz's own (uninstrumented)
  # provider; the object from the rest.
  ctl <- fuzzed_data_provider(utils::head(data, 4L))
  types <- c("logical", "integer", "double", "character", "list")
  pick <- as.logical(intToBits(ctl$consume_int(5))[1:5])
  if (!any(pick)) {
    pick[[1L]] <- TRUE
  }
  max_depth <- ctl$consume_int_in_range(0, 3)
  if (identical(types[pick], "list") && max_depth == 0L) {
    return(invisible()) # only NULL is left to generate (#98)
  }
  spec <- r_object(
    types = types[pick],
    max_len = ctl$consume_int_in_range(0, 6),
    max_depth = max_depth,
    validity = if (ctl$consume_bool()) "nasty" else "strict",
    names = ctl$consume_bool()
  )
  bytes <- data[-seq_len(min(4L, length(data)))]

  x <- gen$draw(spec, bytes = bytes)[[1L]]
  if (is.null(x)) {
    return(invisible()) # a list at full depth can still fall back to NULL (#98)
  }
  check(within_limits(x, spec), "a drawn object breaks its spec's limits")

  corpus <- tempfile("zufuzz-self-seed-")
  on.exit(unlink(corpus, recursive = TRUE), add = TRUE)
  path <- gen$as_seed(x, corpus)
  saved <- readBin(path, "raw", n = file.info(path)$size)
  check(
    identical(saved, bytes),
    "as_seed() wrote other bytes than the object's"
  )
  check(
    identical(
      basename(path),
      digest::digest(bytes, algo = "sha1", serialize = FALSE)
    ),
    "as_seed() named the seed ",
    basename(path)
  )
  check(
    identical(gen$draw(spec, bytes = saved)[[1L]], x),
    "draw() from the saved seed gave another object"
  )
  check(
    identical(gen$object_from(path, spec), x),
    "object_from() of the saved seed gave another object"
  )
}

fuzz(test_one_input, quiet = TRUE)
