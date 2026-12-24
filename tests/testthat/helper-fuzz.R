# Helpers for test-fuzz.R, here so a shuffled run defines them first.

# A stand-in for the companion's libfuzzer_engine(): it records what fuzz()
# handed it and returns, where the real one never does.
recording_engine <- function() {
  seen <- new.env()
  list(
    seen = seen,
    engine = function(run_input, args, harness, wrapper, coverage = NULL) {
      seen$run_input <- run_input
      seen$args <- args
      seen$harness <- harness
      seen$wrapper <- wrapper
      seen$coverage <- coverage
      seen$called <- TRUE
      seen$sink <- counter_sink()
      "returned"
    }
  )
}
