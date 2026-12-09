# Helpers for the object generator tests (see helper-launch.R for why
# they live here).

random_bytes <- function(n) as.raw(sample.int(256, n, replace = TRUE) - 1L)
