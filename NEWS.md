# zufuzz 0.0.0.9000

* Native correctness (roadmap Stage 13):
  * Under AFL++, each forked child now ends with `SIGKILL` after telling the
    fork server it finished, instead of `quit()`. R's exit path deleted the
    session's `tempdir()`, which the child shares with the fork server, and
    ran exit finalizers, so every input after the first that wrote a
    temporary file was reported as a crash (#39).
  * The fork server reads and writes its 4-byte words in full, however a pipe
    splits them, and says when the supervisor closes mid-word (#79).
  * The AFL map size is checked against the shared-memory segment: an
    `AFL_MAP_SIZE` larger than the segment is refused with a message instead
    of letting probes write past it, and a size that is not a power of two
    is rounded down (#48). Attaching again releases the previous mapping.
    More instrumented sites than map slots is a `zufuzz_map_wrap` warning.
  * An AFL input larger than 1e7 bytes is refused, with class
    `zufuzz_input_too_large`, whether it arrives on stdin or in a file;
    stdin used to truncate it silently (#80).
  * `coverage_out` no longer reports a site hit 256 times as unreached:
    run-once counters saturate at 255 (#47).
  * `fuzzed_data_provider()`: `consume_int_in_range()` refuses bounds an R
    integer cannot hold instead of returning `NA` or an undefined value;
    `consume_number_in_range(-DBL_MAX, DBL_MAX)` returns finite numbers
    instead of `Inf`; `consume_bytes(NA)` is refused instead of consuming
    everything, and a negative count takes nothing; `consume_int(bits)`
    refuses `bits` outside 1 to 32 instead of reading 32. Refusals have class
    `zufuzz_bad_argument`, and a provider restored from `serialize()` gives
    `zufuzz_invalid_provider` (#40, #70).
  * Unloading zufuzz restores every instrumented binding and frees its
    native state (#51).

* Documentation (roadmap Stage 11): a README, a getting-started vignette
  covering the oracle, instrumentation's holes, the three reproducibility
  claims, choosing an engine and sanitizer setup, a `pkgdown` reference
  index, and a `fuzz-smoke` workflow that runs a real bounded campaign on
  every push.
* `fuzzed_data_provider()`, `r_object()`, `draw()`, `as_seed()` and
  `object_from()` (roadmap Stage 8). Fuzzed bytes become typed values and
  whole R objects, deterministically: the same bytes always give the same
  object, in any session and on any platform. Works with no engine installed.
* `minimize()` (roadmap Stage 7): shrinks a finding by delta debugging, with
  every candidate confirmed against the original fingerprint, so it stops
  rather than shrink into a different bug. Works with no engine installed and
  on Windows; `afl-tmin` is used as an accelerator when available.
* AFL++ support (roadmap Stage 6): `fuzz(engine = "afl")` runs a harness as a
  deferred fork server under an `afl-fuzz` supervisor, and
  `fuzz_file(engine = "afl")` drives a campaign and imports its findings under
  zufuzz's own artifact names. The same harness file runs under AFL or as
  run-once with nothing changed.
* `fuzz_file()`, `fuzz_function()`, `engines()` and `engine_available()`
  (roadmap Stage 5). `fuzz_file()` runs a harness in its own process and
  classifies the outcome from the artifact directory, with the exit code only
  corroborating — engines disagree about exit codes, but all of them write an
  artifact when they find something.
* `fuzz()` run-once mode, crash artifacts with JSON sidecars, error
  fingerprints, and `replay()` (roadmap Stage 4). Run-once needs no engine,
  returns rather than terminating, and works on every platform — it is what
  `replay()` and coverage reporting are built on.
* `instrument()`, `instrument_package()`, `instrument_all()`,
  `instrumentation_report()` and `uninstrument()` (roadmap Stage 3) — the
  first user-facing functions. Rewrites a closure's body so reaching a branch
  records a hit, preserving value, visibility, laziness, evaluation order,
  error propagation, `return`/`break`/`next` and `on.exit`.
* Instrumentation planning (roadmap Stage 2): the AST walk that decides where
  probes go, selection resolution over namespaces and S3 method tables, and a
  manifest digest. Pure R, and it changes nothing — Stage 3 executes a plan.
  Still internal.
* Coverage counter region with its three sink modes (roadmap Stage 1), and
  the `R_RegisterCCallable()` interface the companion engine package uses to
  reach it. Still internal: no user-facing functions yet.

* Package foundation (roadmap Stage 0). No user-facing functions yet; the
  native layer registers its routines, reports whether this build can attach
  to an AFL supervisor, and is guarded by a symbol scan asserting that it
  cannot end the R process, signal it, write to its standard streams, or
  reference a fuzzing-engine or sanitizer symbol.
