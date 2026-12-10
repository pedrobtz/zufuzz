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

  Engine flags, as named arguments. `timeout` is in seconds on every
  engine; under `"afl"` it becomes afl-fuzz's `-t` in milliseconds.

- engine:

  Which engine to run under; `"auto"` picks the best available.

- time_limit:

  Seconds before the campaign is stopped, or `Inf`.

- runs:

  Maximum inputs to try, or `Inf`. Under `"none"` the harness runs at
  most this many of its inputs; under `"afl"` it is `-E`.

- artifact_dir:

  Where findings are collected. A temporary directory by default, so a
  run cannot quietly litter the working directory.

- env:

  Named character vector of extra environment variables. To preload a
  sanitizer runtime, or the companion's
  `zufuzz.libfuzzer::preload_path()`, into the child (design section 10,
  Configuration B), give `LD_PRELOAD`; on macOS it is passed on as
  `DYLD_INSERT_LIBRARIES` too, which System Integrity Protection removes
  before R starts, so Linux is where it takes effect. When `env` asks
  for sanitizer options and preloads something, the warning about an
  unsanitized campaign is judged in a fresh R started with that
  environment, not in this one.

- quiet:

  Suppress the summary.

## Value

A `zufuzz_result`.
