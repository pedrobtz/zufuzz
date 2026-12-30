# Run a fuzzing harness

The entry point a harness script calls. What it does depends on the
engine:

## Usage

``` r
fuzz(
  test_one_input,
  args = commandArgs(trailingOnly = TRUE),
  ...,
  engine = c("auto", "none", "afl", "libfuzzer"),
  before_each = NULL,
  rng_seed = NULL,
  gc_torture = FALSE,
  artifact_dir = NULL,
  coverage_out = NULL,
  quiet = FALSE
)
```

## Arguments

- test_one_input:

  A function of one argument, called with a raw vector. Its return value
  is ignored; an escaped error is a finding, and so is any condition it
  raises with [`stop()`](https://rdrr.io/r/base/stop.html), an error or
  not.

- args:

  Character vector of inputs: file paths, or directories whose files are
  each run once. Defaults to the command line, so a harness run as
  `Rscript harness.R corpus/` does the obvious thing.

- ...:

  Engine flags as named arguments, passed to libFuzzer as `-name=value`
  and validated by it. Under `"none"` and `"afl"` they are ignored: an
  AFL++ supervisor takes its flags on its own command line. Run-once
  reads one flag from `args`, libFuzzer's `-runs=N`: run at most N
  inputs.

- engine:

  Which execution model to use. `"auto"` is `"afl"` under an attached
  AFL++ supervisor and `"none"` otherwise; the companion is used only
  when asked for by name.

- before_each:

  A zero-argument function run before each input. Not counted as
  coverage. An error in it is the harness's, not a finding: run-once
  raises it, and an AFL++ child reports it and dies of `SIGABRT` with no
  artifact.

- rng_seed:

  Integer. When given, R's RNG state is restored to this seed before
  every input, so a target that samples is still reproducible.

- gc_torture:

  `TRUE`, or an integer step for
  [`gctorture2()`](https://rdrr.io/r/base/gctorture.html). Makes missing
  `PROTECT`s in native code fail loudly. Expect a large slowdown;
  restored on exit.

- artifact_dir:

  Where findings are written. Defaults to `.zufuzz/artifacts`. The
  environment variable `ZUFUZZ_ARTIFACT_DIR` outranks it:
  [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md),
  [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
  and
  [`minimize()`](https://pedrobtz.github.io/zufuzz/reference/minimize.md)
  set it, and read the child's findings from there.

- coverage_out:

  Path to write a coverage report for this run.

- quiet:

  Suppress the progress summary.

## Value

For `engine = "none"`, a `zufuzz_run` summarising the inputs, invisibly.
Other engines do not return.

## Details

- `"none"` — run each listed input once and return. No engine needed,
  works everywhere, and never terminates the process. This is how
  [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
  runs an artifact and how coverage over a corpus is reported. Each
  input is written to `inflight-<pid>-<n>` in `artifact_dir` while it
  runs, so an input that kills the process (a native crash, say) is left
  on disk; run the harness through
  [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
  to have it, and any input that hangs, made into an artifact and the
  rest of the inputs run.

- `"afl"`, `"libfuzzer"` — a campaign. These require an engine that is
  not part of this package: an AFL++ supervisor, or the zufuzz.libfuzzer
  companion package, which runs libFuzzer in this process. A campaign
  never returns, so `fuzz()` refuses to start one from an interactive
  session.

## Examples

``` r
target <- function(data) {
  if (length(data) > 2 && data[[1]] == as.raw(0x7a)) "z" else "other"
}
corpus <- tempfile()
dir.create(corpus)
writeBin(as.raw(c(0x7a, 0x75, 0x66)), file.path(corpus, "seed"))

fuzz(target, args = corpus, engine = "none", artifact_dir = tempfile())
#> <zufuzz run> engine none, 1 input(s)
#>   no findings
```
