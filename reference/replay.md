# Re-run one artifact through its harness, in a fresh process

Runs `Rscript <harness> <input>`, which reaches
[`fuzz()`](https://pedrobtz.github.io/zufuzz/reference/fuzz.md)'s
run-once mode: no engine, no campaign, and a process that returns rather
than dying.

## Usage

``` r
replay(harness, input, instrument = FALSE, expect = NULL, timeout = 60)
```

## Arguments

- harness:

  Path to the harness script that produced the artifact.

- input:

  Path to the artifact.

- instrument:

  Run with instrumentation on. The default is off, which is the claim
  worth making; `TRUE` is for telling instrumentation-dependent
  behaviour apart from history-dependent behaviour.

- expect:

  Fingerprint this replay should confirm. Usually taken from the
  artifact's sidecar; give it explicitly to check against something
  else.

- timeout:

  Seconds before the child is killed. Every `timeout` in zufuzz is in
  seconds. Left out for a `timeout-` artifact whose sidecar records the
  per-input timeout it was found with, that one is used.

## Value

A `zufuzz_replay`, a list with:

- `outcome`: `"error"` (an R error escaped, and the child wrote its
  sidecar), `"sanitizer"` (a sanitizer report), `"signal"` (a death with
  no report), `"timeout"`, `"normal"` (the input ran to completion) or
  `"infrastructure"` (the harness did not run).

- `fingerprint`: this run's fingerprint, or `NULL`. A `"timeout"` has
  the fingerprint every timeout has, which a recorded timeout confirms.

- `confirmed`: whether it equals `expected`, the fingerprint asked for.

- `condition`, `traceback`: for `"error"`, from the child's sidecar.

- `native`: for `"sanitizer"` and `"signal"`, the parsed report.

- `status`, `stderr`: the child's exit status and error output.

- `environment_mismatches`: how this session differs from the one the
  sidecar recorded: first the data provider's or object generator's
  version, when either differs (then the same bytes may be a different
  input, so a `"normal"` outcome may only mean the finding moved), then
  R version, platform, OS, locale and package versions, and any recorded
  preload missing here. Each is a note; none stops the replay.

- `harness`, `input`: the paths given.
