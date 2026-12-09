# Changelog

## zufuzz 0.0.0.9000

- Documentation (roadmap Stage 11): a README, a getting-started vignette
  covering the oracle, instrumentation’s holes, the three
  reproducibility claims, choosing an engine and sanitizer setup, a
  `pkgdown` reference index, and a `fuzz-smoke` workflow that runs a
  real bounded campaign on every push.

- [`fuzzed_data_provider()`](https://pedrobtz.github.io/zufuzz/reference/fuzzed_data_provider.md),
  [`r_object()`](https://pedrobtz.github.io/zufuzz/reference/r_object.md),
  [`draw()`](https://pedrobtz.github.io/zufuzz/reference/draw.md),
  [`as_seed()`](https://pedrobtz.github.io/zufuzz/reference/as_seed.md)
  and
  [`object_from()`](https://pedrobtz.github.io/zufuzz/reference/object_from.md)
  (roadmap Stage 8). Fuzzed bytes become typed values and whole R
  objects, deterministically: the same bytes always give the same
  object, in any session and on any platform. Works with no engine
  installed.

- [`minimize()`](https://pedrobtz.github.io/zufuzz/reference/minimize.md)
  (roadmap Stage 7): shrinks a finding by delta debugging, with every
  candidate confirmed against the original fingerprint, so it stops
  rather than shrink into a different bug. Works with no engine
  installed and on Windows; `afl-tmin` is used as an accelerator when
  available.

- AFL++ support (roadmap Stage 6): `fuzz(engine = "afl")` runs a harness
  as a deferred fork server under an `afl-fuzz` supervisor, and
  `fuzz_file(engine = "afl")` drives a campaign and imports its findings
  under zufuzz’s own artifact names. The same harness file runs under
  AFL or as run-once with nothing changed.

- [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md),
  [`fuzz_function()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_function.md),
  [`engines()`](https://pedrobtz.github.io/zufuzz/reference/engines.md)
  and
  [`engine_available()`](https://pedrobtz.github.io/zufuzz/reference/engines.md)
  (roadmap Stage 5).
  [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
  runs a harness in its own process and classifies the outcome from the
  artifact directory, with the exit code only corroborating — engines
  disagree about exit codes, but all of them write an artifact when they
  find something.

- [`fuzz()`](https://pedrobtz.github.io/zufuzz/reference/fuzz.md)
  run-once mode, crash artifacts with JSON sidecars, error fingerprints,
  and
  [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
  (roadmap Stage 4). Run-once needs no engine, returns rather than
  terminating, and works on every platform — it is what
  [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
  and coverage reporting are built on.

- [`instrument()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md),
  [`instrument_package()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md),
  [`instrument_all()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md),
  [`instrumentation_report()`](https://pedrobtz.github.io/zufuzz/reference/instrumentation_report.md)
  and
  [`uninstrument()`](https://pedrobtz.github.io/zufuzz/reference/uninstrument.md)
  (roadmap Stage 3) — the first user-facing functions. Rewrites a
  closure’s body so reaching a branch records a hit, preserving value,
  visibility, laziness, evaluation order, error propagation,
  `return`/[`break`](https://rdrr.io/r/base/Control.html)/[`next`](https://rdrr.io/r/base/Control.html)
  and `on.exit`.

- Instrumentation planning (roadmap Stage 2): the AST walk that decides
  where probes go, selection resolution over namespaces and S3 method
  tables, and a manifest digest. Pure R, and it changes nothing — Stage
  3 executes a plan. Still internal.

- Coverage counter region with its three sink modes (roadmap Stage 1),
  and the `R_RegisterCCallable()` interface the companion engine package
  uses to reach it. Still internal: no user-facing functions yet.

- Package foundation (roadmap Stage 0). No user-facing functions yet;
  the native layer registers its routines, reports whether this build
  can attach to an AFL supervisor, and is guarded by a symbol scan
  asserting that it cannot end the R process, signal it, write to its
  standard streams, or reference a fuzzing-engine or sanitizer symbol.
