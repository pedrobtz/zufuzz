# Writes tests/testthat/fixtures/objects/known-answers.rds: bytes and the
# exact objects object assembly gives for them (#150).
#
#   Rscript tools/objects/known-answers.R
#
# Run from the package root, and only when the decoding changes on purpose:
# after bumping `provider_version` (R/fdp.R and src/zufuzz_core.h) or
# `generator_version` (R/objects.R). The test that reads the fixture fails
# until then, which is its point. Review the change in the objects before
# committing the new file.
#
# The bytes are stored, not the seeds: expand_seed() is draw()'s, and the
# fixture pins assembly, not the seed expansion.

pkgload::load_all(".", quiet = TRUE)
ns <- asNamespace("zufuzz")

specs <- list(
  list(),
  list(validity = "strict"),
  list(types = "logical", max_len = 8L),
  list(types = "integer", max_len = 8L),
  list(types = "double", max_len = 8L),
  list(types = "character", max_len = 8L),
  list(types = "character", max_len = 8L, validity = "strict"),
  list(types = c("list", "NULL"), max_len = 3L, max_depth = 3L),
  list(
    types = c("logical", "integer", "double", "character", "list", "NULL"),
    max_len = 4L,
    max_depth = 2L,
    names = FALSE
  )
)

cases <- list()
for (s in seq_along(specs)) {
  spec <- do.call(r_object, specs[[s]])
  inputs <- c(
    list(raw(0), as.raw(0xff)),
    lapply(seq_len(8L), function(i) {
      ns$expand_seed(1000L * s + i, 1L, min(512L, ns$bytes_needed(spec)))
    })
  )
  for (bytes in inputs) {
    cases[[length(cases) + 1L]] <- list(
      spec = specs[[s]],
      bytes = bytes,
      object = fuzzed_data_provider(bytes)$consume_object(spec)
    )
  }
}

fixture <- list(
  provider = ns$provider_version,
  generator = ns$generator_version,
  cases = cases
)
path <- file.path(
  "tests",
  "testthat",
  "fixtures",
  "objects",
  "known-answers.rds"
)
saveRDS(fixture, path, version = 2L)

# What the cases reach, so a regenerated fixture that stopped reaching a
# shape is noticed before it is committed.
leaves <- function(x) {
  if (is.list(x)) unlist(lapply(x, leaves), FALSE) else list(x)
}
all <- unlist(lapply(cases, function(k) leaves(k$object)), recursive = FALSE)
has <- function(f) sum(vapply(all, function(x) isTRUE(f(x)), logical(1)))
cat(sprintf("%d cases written to %s\n", length(cases), path))
cat(sprintf(
  "leaves: %d NA, %d NaN, %d -0, %d infinite, %d named, %d latin1, %d bytes-marked, %d NULL\n",
  has(function(x) anyNA(x) && !is.list(x)),
  has(function(x) is.double(x) && any(is.nan(x))),
  has(function(x) is.double(x) && any(x == 0 & 1 / x < 0, na.rm = TRUE)),
  has(function(x) is.double(x) && any(is.infinite(x))),
  has(function(x) !is.null(names(x))),
  has(function(x) is.character(x) && any(Encoding(x) == "latin1")),
  has(function(x) is.character(x) && any(Encoding(x) == "bytes")),
  has(is.null)
))
