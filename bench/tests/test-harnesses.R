# The bench harnesses end in fuzz(), so the tests take only their target
# functions: the lines from the first definition to entry().
harness_functions <- function(name) {
  l <- readLines(file.path("..", "harnesses", paste0(name, ".R")))
  from <- grep("^[a-z_]+ <- function", l)[[1L]]
  to <- grep("^entry <- ", l)
  env <- new.env()
  eval(parse(text = l[from:to]), env)
  env
}

test_that("the branch-heavy target never errors, so its runs reach their budget", {
  # bench.yaml run 51531595525: libFuzzer stopped after 7042 executions on
  # an integer overflow (total * 2L past .Machine$integer.max gives NA),
  # so the per-execution cost row measured a crash, not the budget.
  env <- harness_functions("branchy")
  worst <- as.raw(c(
    0x61,
    0x61,
    0x9f,
    0xfb,
    0x9f,
    0x61,
    0x9f,
    0xfb,
    0x9f,
    rep(0xfb, 25),
    0x61,
    0x9f,
    0x9d
  ))
  expect_true(is.finite(env$entry(worst)))
  withr::local_seed(12)
  for (i in 1:300) {
    data <- as.raw(sample.int(256L, sample.int(200L, 1L), TRUE) - 1L)
    expect_true(is.finite(env$entry(data)))
  }
  expect_true(is.finite(env$entry(as.raw(rep(0xfb, 4096)))))
  expect_true(is.finite(env$entry(as.raw(rep(c(0x03, 0xfb), 2048)))))
})

test_that("the nested target errors on its prefix and nowhere else", {
  env <- harness_functions("nested")
  expect_error(env$entry(charToRaw("zufz")), "reached the nested prefix")
  expect_error(env$entry(charToRaw("zufzzz")), "reached the nested prefix")
  for (x in c("", "z", "zu", "zuf", "zufa", "Zufz", "azufz")) {
    expect_null(env$entry(charToRaw(x)))
  }
})
