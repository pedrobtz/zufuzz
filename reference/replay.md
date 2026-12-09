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
  seconds.

## Value

A `zufuzz_replay`.
