# Shrink a finding to a smaller input that fails the same way

Each candidate is re-run through
[`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md) in a
fresh process and kept only if it reproduces the *same* fingerprint. A
candidate that fails differently is rejected, however much smaller it
is.

## Usage

``` r
minimize(
  harness,
  finding,
  out = NULL,
  runs = 1000,
  accelerate = TRUE,
  timeout = 60
)
```

## Arguments

- harness:

  Path to the harness that produced the finding.

- finding:

  Path to the artifact.

- out:

  Where to write the minimized artifact. Defaults to a file beside
  `finding` with a `.min` suffix.

- runs:

  Maximum number of runs, at least 3, or `Inf` for no limit. Each run is
  a fresh process, so this is the real cost control. One run confirms
  the finding and one is kept back to reconfirm the result, so a budget
  the reducer exhausts still ends with a confirmed answer.

- accelerate:

  Shrink with an engine's own minimizer first, then finish with the
  gated reducer: libFuzzer's `-minimize_crash` when the zufuzz.libfuzzer
  companion is installed and the harness runs under it, otherwise
  `afl-tmin` when AFL++ is available. Each runs under the fingerprint
  gate, and its answer is never trusted on its own.

- timeout:

  Seconds allowed for each run, as in
  [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md).

## Value

A `zufuzz_minimize`. Its `stats` give the sizes before and after, the
fingerprint kept, the runs used, and `accelerator`: `"libfuzzer"` or
`"afl-tmin"` when that minimizer's candidate was kept, otherwise `NA`.
