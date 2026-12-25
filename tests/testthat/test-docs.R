# README and vignettes show only what a reader can call (roadmap Stage 11).
#
# The sanitizers vignette once told readers to call sanitizer_options() and
# sanitizer_status() while they were internal (#120): every example on the page that
# used them failed with "could not find function". The chunks are
# eval = FALSE, so building the vignette could not notice.

test_that("the helper finds an internal call and passes an exported one", {
  code <- c(
    "```r",
    "env <- afl_sanitizer_options(env)",
    "fuzz_file('h.R', env = env)",
    "#> output",
    "```",
    "```sh",
    "afl-fuzz -i corpus -o out -- Rscript harness.R",
    "```",
    "```{r, eval = FALSE}",
    "paste0('a', counter_probe(1))",
    "```"
  )
  path <- withr::local_tempfile(fileext = ".Rmd")
  writeLines(code, path)

  shown <- doc_r_code(path)
  expect_false(any(grepl("afl-fuzz", shown, fixed = TRUE)))
  expect_setequal(
    unexported_calls(shown),
    c("afl_sanitizer_options", "counter_probe")
  )
})

test_that("README and vignettes call only exported functions", {
  sources <- doc_sources()
  skip_if(!length(sources), "no README or vignette source is reachable")

  for (path in sources) {
    expect_identical(
      unexported_calls(doc_r_code(path)),
      character(0),
      label = basename(path)
    )
  }
})
