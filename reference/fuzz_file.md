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
  Under `"none"` it is the per-input timeout, 25 seconds unless given
  (`Inf` for none): an input still running after it is stopped and
  becomes a `timeout-<sha1>` finding.

- engine:

  Which engine to run under. `"none"` runs each input of `corpus` and
  `args` once. `"afl"` starts an `afl-fuzz` campaign and needs AFL++
  (see
  [`engines()`](https://pedrobtz.github.io/zufuzz/reference/engines.md)).
  `"auto"` is `"none"` in this release: it never starts an `afl-fuzz`
  campaign on its own, so ask for `"afl"` by name. `"libfuzzer"` returns
  an `infrastructure` result in this release: to run under the
  zufuzz.libfuzzer companion, call `fuzz(engine = "libfuzzer")` in the
  harness and launch it with `engine = "none"`, which hands the process
  to the companion.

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

A `zufuzz_result`, a list with:

- `engine`: the engine resolved from `engine`.

- `stop_reason`: `"budget"`, `"finding"`, `"interrupted"` or
  `"infrastructure"`, read from the artifact directory first and the
  exit status second.

- `findings`: one entry per new artifact, each a list of `artifact` (its
  path), `kind` (`"crash"`, `"timeout"` or `"oom"`), `fingerprint` (`NA`
  when it has none) and `sidecar` (the parsed JSON, or `NULL`).

- `finding`: the first of `findings`, or `NULL`.

- `elapsed`: seconds.

- `status`: the child's exit status.

- `timed_out`: whether `time_limit` stopped it.

- `artifact_dir`: where the artifacts are.

- `stdout`, `stderr`: the child's output.

## Details

**Hangs and deaths under `"none"`.** Run-once writes the input it is
about to run to `inflight-<pid>-<n>` in the artifact directory and
removes it when the input returns. `fuzz_file()` watches that file. An
input that runs past `timeout` is stopped by killing the child, and
becomes `timeout-<sha1>`. An input that ends the R process (a segfault,
a fatal sanitizer report, a C stack overflow,
[`quit()`](https://rdrr.io/r/base/quit.html)) becomes `crash-<sha1>`,
described from one re-run of it. Either artifact holds exactly the
input's bytes, has a sidecar and is reported among `findings`, and the
rest of the inputs then run in a fresh child. A timeout's fingerprint is
the same for every timeout: nothing says where it hung. Reaching
`time_limit` is not a finding, and what was in flight then is discarded.
