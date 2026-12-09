# Run a fuzzing harness in a child process

The way to start a campaign from a live session or from CI: the harness
runs in its own process, so a finding that kills that process is a
result rather than the end of yours.

## Usage

``` r
fuzz_file(
  path,
  corpus = NULL,
  args = character(),
  ...,
  engine = c("auto", "none", "afl", "libfuzzer"),
  time_limit = Inf,
  runs = Inf,
  artifact_dir = NULL,
  env = character(),
  coverage = FALSE,
  quiet = FALSE
)
```

## Arguments

- path:

  Path to the harness script.

- corpus:

  Corpus directory, or `NULL`.

- args:

  Extra arguments passed through to the harness.

- ...:

  Engine flags, as named arguments.

- engine:

  Which engine to run under; `"auto"` picks the best available.

- time_limit:

  Seconds before the campaign is stopped.

- runs:

  Maximum inputs to try.

- artifact_dir:

  Where findings are collected. A temporary directory by default, so a
  run cannot quietly litter the working directory.

- env:

  Named character vector of extra environment variables.

- coverage:

  Report coverage over the corpus after the run.

- quiet:

  Suppress the summary.

## Value

A `zufuzz_result`.
