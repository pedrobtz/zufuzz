# The workload for .github/workflows/alloc-failure.yaml (#52): r-actions'
# alloc-failure.yml runs it once per allocation, failing a different one
# each time. It runs every C path that allocates native memory: providers
# created over empty, small and large inputs and consumed by every method
# (src/fdp.c: a calloc and a malloc each), object generation through
# draw(), and counter regions allocated, frozen by an engine attaching,
# thawed and resized (src/counters.c), with a function instrumented and
# run against them. Keep it short; the sweep multiplies it.
#
# Run from anywhere, with zufuzz installed. Every error goes to the handler
# below, which prints the condition's class and message before R stops.
# The workflow reads that line: an injected failure must end in zufuzz's
# zufuzz_alloc_error or in R's own allocation error. A failed stopifnot()
# is a wrong result after an absorbed failure, and the sweep reports it.
# That a failed allocation leaks nothing is the driver's check
# (tools/fdp/driver.cpp counts the blocks live after each one).

suppressPackageStartupMessages(library(zufuzz))
# instrument() loads digest on first use. Loaded here, as in the workflow's
# baseline, so the sweep spends its failures on zufuzz's paths rather than
# on R finding and reading another package.
loadNamespace("digest")

withCallingHandlers(
  {
    # Providers: every method, over inputs of 0, 1, 8 and 4096 bytes.
    for (n in c(0, 1, 8, 4096)) {
      fdp <- fuzzed_data_provider(as.raw(seq_len(n) %% 251))
      b <- fdp$consume_bytes(3)
      i <- fdp$consume_int_in_range(-5, 5)
      d <- fdp$consume_number_in_range(-1, 1)
      s <- fdp$consume_string(4)
      stopifnot(
        length(b) == min(n, 3),
        i >= -5,
        i <= 5,
        d >= -1,
        d <= 1,
        is.character(s),
        fdp$remaining_bytes() >= 0
      )
      fdp$reset()
      stopifnot(fdp$remaining_bytes() == n)
    }

    # Objects, through draw() and through a provider.
    spec <- r_object(max_len = 3, max_depth = 1)
    x <- draw(spec, n = 2, seed = 1)
    stopifnot(
      length(x) == 2,
      identical(draw(spec, bytes = attr(x[[1]], "zufuzz_bytes"))[[1]], x[[1]])
    )

    # Counter regions: allocate, resize, freeze by attaching, thaw.
    zufuzz:::counter_thaw()
    zufuzz:::counter_alloc(64)
    zufuzz:::counter_alloc(1024)
    target <- function(v) if (v > 0) "pos" else "neg"
    instrument("target")
    stopifnot(identical(target(1), "pos"), identical(target(-1), "neg"))
    zufuzz:::counter_attach("none")
    stopifnot(zufuzz:::counter_frozen())
    zufuzz:::counter_thaw()
    uninstrument()
    zufuzz:::counter_alloc(0)
  },
  error = function(e) {
    cat(
      "alloc-exercise: ",
      paste(class(e), collapse = "/"),
      ": ",
      conditionMessage(e),
      "\n",
      sep = "",
      file = stderr()
    )
  }
)
