# zufuzz (development version)

* `fuzz_file()` under run-once stops an input that runs past a per-input
  `timeout`, in seconds and 25 by default, and records it as a
  `timeout-<sha1>` finding holding that input, with a sidecar and a
  fingerprint shared by every timeout; the rest of the inputs then run in
  a fresh child. `replay()` confirms a recorded timeout, under the timeout
  it was found with (#205).
* Run-once writes each input to `inflight-<pid>-<n>` in the artifact
  directory while it runs, so an input that kills R (a segfault, a fatal
  sanitizer report, a C stack overflow) is no longer lost. `fuzz_file()`
  turns it into a `crash-<sha1>` finding described from one re-run, and
  runs the inputs after it; a harness run directly leaves the file (#208).

# zufuzz 0.1.0

First release.

* Versions (#150):
  * Sidecars are schema 4: `decoding` records the data provider's and the
    object generator's versions, both 1, that the artifact's bytes were
    read under. `replay()` notes, first among its
    `environment_mismatches`, a version that differs from the running one,
    since the same bytes may then be a different input, and replays anyway.
  * Object assembly is checked against a committed fixture of bytes and the
    exact objects they give, so a change to the decoding fails until a
    version is bumped.
  * The interface the zufuzz.libfuzzer companion is built against (its two
    C entry points and `libfuzzer_engine()`) has a version, 1, for the
    companion to check. The AFL++ fork-server protocol has none: AFL++
    versions its own handshake.

* Review (roadmap Stage 21):
  * A target that calls `stop()` with a condition that is not an error,
    which `tryCatch(error =)` does not catch, is now a finding on every
    engine. Before, run-once raised it out of `fuzz()`, and an AFL++ child
    reached R's exit path, deleting the fork server's `tempdir()` so that
    every later input failed. An error in `before_each()` under AFL++ is
    reported and the child dies of `SIGABRT`, with no artifact (#152).
  * `instrument()` again instruments the closure a binding holds now: a
    reassigned function or a reloaded namespace is no longer instrumented
    as the old code, and `uninstrument()` leaves a binding you reassigned
    since instead of putting the old function back. The latest
    `compare =` wins (#153).
  * `fuzz_file()` reports a crash it finds again into a reused
    `artifact_dir` as a finding, not a clean `budget` (#154).
  * `ZUFUZZ_ARTIFACT_DIR`, which `fuzz_file()`, `replay()` and
    `minimize()` set, now outranks a harness's own `artifact_dir`, so all
    three see what the harness found (#155).
  * Engine flags are written as the engines read them: `max_len = 100000`
    as `-max_len=100000`, not `1e+05`, and `TRUE` as `1`. A value that is
    not one string, whole number or logical is refused (#157).
  * A comparison site reached from inside a comparison hint, as with
    `instrument_all(include_base = TRUE)` under the companion, no longer
    starts another hint, and another, until the C stack runs out (#156).
  * A fingerprint no longer depends on the locale: a non-ASCII string in
    the call that raised the error is written as `\u` escapes, so a
    finding made in a UTF-8 locale replays under `LC_ALL=C`; `replay()`
    reports a different locale among its environment mismatches (#158).
  * A corpus directory's files run in byte order in every locale, so
    `-runs=N` picks the same inputs everywhere (#159).

* Release readiness (roadmap Stage 20):
  * `sanitizer_options()` and `sanitizer_status()` are exported: the
    options a campaign over a sanitized R build needs, and whether a
    sanitizer runtime is really in this process (#120).
    `vignette("sanitizers")` uses them again.
  * `instrument_package(recursive = TRUE)` no longer instruments base and
    recommended packages it reaches through the dependency closure, as
    `instrument_all()` already did not (#144).
  * `?fuzz_file`, `?fuzz` and the README say what `engine = "auto"` does:
    run-once, unless the harness is under an AFL++ supervisor; an AFL
    campaign is asked for by name (#142). `?fuzz_file` and `?replay`
    document their result fields, and `?r_object` no longer claims ALTREP
    forms or a spec recorded in the sidecar (#145, #146).

* Instrumentation reaches every copy of a package's closures that loading
  and attaching make (#135, #138):
  * After `library(pkg)`, `instrument_package("pkg")` instruments the
    attached exports too, so an unqualified call is counted.
    `uninstrument()` restores them, including copies `library()` took
    after instrumenting, which used to stay instrumented and write another
    plan's counters.
  * An S3 method registered on another package's generic is counted even
    when it was dispatched before instrumenting.
  * `instrumentation_report()$aliases` names an attached export someone
    reassigned, which is left alone, and any copy of an original elsewhere
    on the search path.

* Assurance (roadmap Stage 18):
  * `minimize(accelerate = TRUE)` no longer leaves a `.zufuzz/` directory
    in the working directory when it runs `afl-tmin`, and its `stats` name
    the accelerator whose candidate it kept (`accelerator`, `NA` for none)
    (#66).
  * The AFL edge map and both kinds of shared memory are checked against
    `afl-showmap`, and `dict`, `memory` and `power` against what `afl-fuzz`
    reports reading (#56, #65).

* Documentation and the smoke campaign (roadmap Stage 11):
  * `fuzz-smoke.yaml` runs the toy harness under the zufuzz.libfuzzer
    companion as well as AFL++, and fails when the finding came from any
    engine but the one asked for, which is what a harness that fell back to
    run-once looks like.
  * The README and the Getting started vignette show how to run a harness
    under the companion, what comparison tracing does there, and that
    `engines()` does not look for the companion yet.
  * `vignette("sanitizers")` says what `fuzz_file()` checks.

* Sanitizer configurations (roadmap Stage 10):
  * A native finding gets a sidecar (schema 3): the `sanitizer` field holds
    the report's kind, category, `SUMMARY:` line and frames, the exit status
    and signal, and the sanitizer options and preload in effect, read from
    the campaign's log under the in-process engine or from one re-run of the
    artifact under AFL++. The log is saved beside it as `crash-<sha1>.log`,
    and a bare signal has no fingerprint.
  * `replay()` runs a native finding under the options it recorded, and says
    when a recorded preload is missing.
  * `minimize()` refuses a sanitizer finding with the reason, instead of
    reporting that it no longer reproduces (#119).
  * `fuzz_file(engine = "afl")` adds `symbolize=0` and `abort_on_error=1` to
    the sanitizer options it gives `afl-fuzz`, which refused to start on the
    documented ones (#101).
  * A clang-built sanitized R, whose runtime is linked into its executable,
    is read as sanitized (#113).
  * `docker/Dockerfile` builds the reference image on
    `rocker/r-devel-ubsan-clang`, with AFL++, the zufuzz.libfuzzer companion
    and a native fixture; `docker/verify-image.R` checks the worker path and
    both companion configurations in it. `use_sigaltstack=0` is not needed,
    and turns a stack overflow into a bare signal.

* Comparison tracing (roadmap Stage 9). Within instrumented closures,
  `==`, `!=`, `identical()`, `%in%`, `startsWith()`, `endsWith()`, the
  string form of `switch()` and `grepl()`/`regexpr()` with `fixed = TRUE`
  in conditions are evaluated from C in the caller's frame, unchanged, and
  under the zufuzz.libfuzzer companion their operands reach libFuzzer as
  comparison hints, so magic strings and table lookups are solved in a few
  thousand executions. A hint is read only from operands already
  evaluated (literals, `c()` of literals, forced variables), never from a
  call, and tables of more than 64 elements send none.
  `instrument(compare = FALSE)`, and the same argument of
  `instrument_package()` and `instrument_all()`, place coverage probes
  only. Under `engine = "none"` and `"afl"` a comparison site costs about
  635 ns against about 280 ns for a probe.

* `uninstrument()` is refused with class `zufuzz_region_in_use` while a
  libFuzzer campaign holds the counter region, which it keeps reading
  (#74).

* A finding's fingerprint no longer fails on an error raised in a call
  that contains a function literal, and is the same whether the code was
  instrumented or not.

* `fuzz_file(env =)` with sanitizer options and a preload (`LD_PRELOAD`,
  `AFL_PRELOAD` or `DYLD_INSERT_LIBRARIES`) asks a fresh R started with that
  environment whether it is sanitized, instead of warning that the calling
  R has no runtime (#101). On macOS `LD_PRELOAD` is also passed to the child
  as `DYLD_INSERT_LIBRARIES`. `vignette("sanitizers")` shows Configuration B
  with the companion's `preload_path()`.

* `minimize(accelerate = TRUE)` runs libFuzzer's `-minimize_crash` first
  when the zufuzz.libfuzzer companion is installed and the harness runs under
  it, under the fingerprint gate, before `afl-tmin` and the gated reducer.

* `fuzz(engine = "libfuzzer", coverage_out =)` writes the coverage report
  during the campaign: the companion keeps the hit counts across inputs and
  rewrites the report whenever they change, so it is current when a
  timeout, a crash or a finding ends the process. It is refused under
  `-fork`, `-jobs` and `-merge` (`zufuzz_bad_argument`), and asks for a
  newer companion when the installed one cannot write it
  (`zufuzz_engine_unavailable`). The report is renamed into place, never
  left half-written.

* `fuzz(engine = "libfuzzer")` hands the campaign to the zufuzz.libfuzzer
  companion when it is installed: zufuzz builds the libFuzzer arguments and
  supplies the per-input call that reports an escaped error and writes its
  sidecar; the companion runs libFuzzer in the process. Without the
  companion it is an error of class `zufuzz_engine_unavailable`.

* Native checks (roadmap Stage 15):
  * gcc's UndefinedBehaviorSanitizer reports, which end without a `SUMMARY`
    line, are read: they used to parse to nothing, so a gcc UBSan finding
    had no category, location or fingerprint (#57).
  * A provider or counter region that cannot be allocated is an error of
    class `zufuzz_alloc_error`, and a failed provider holds no memory (#52).
  * The provider is checked against LLVM's `FuzzedDataProvider.h` on 10^6
    inputs per method; where it departs from LLVM is listed in the design
    (#62). No values change.

* R-layer correctness (roadmap Stage 14):
  * Breaking: `fuzz_file()` loses its `coverage` argument, which was never
    read. Coverage over a corpus is `fuzz(coverage_out =)`, and its report is
    zufuzz's own JSON, not `covr`-compatible; the claim is dropped from the
    documentation (#49, #61).
  * Breaking: every `timeout` is in seconds. `fuzz_file(engine = "afl",
    timeout = 5)` used to reach `afl-fuzz` as `-t 5`, five milliseconds; it
    is now converted to `-t 5000` (#81). `timeout`, `time_limit` and `runs`
    are checked, with class `zufuzz_bad_argument`.
  * `fuzz_file(engine = "none", runs = n)` runs at most n inputs: the harness
    reads libFuzzer's `-runs=n` (#81).
  * An R error's fingerprint no longer includes its message, which often
    quotes the input or is translated, so one defect was a new finding per
    input and per locale. The call that raised the condition, as written,
    keeps two `stop()`s in one function apart, and is recorded in the sidecar
    as `condition.site` (#50). Fingerprints from earlier versions do not
    match.
  * Sanitizer frames are classified by the file or module they are in, not by
    their symbol, so a package function named `do_*`, `R_*`, `str*` or
    `mem*` is no longer dropped and two such defects no longer share a
    fingerprint (#43). Signal numbers are the platform's: SIGBUS on Linux is
    7 (#58).
  * `minimize()` accepts `runs = Inf`, and keeps its last run for the
    reconfirmation, so a budget the reducer exhausts still returns the
    smallest confirmed input (#42).
  * `fuzz_function()`'s harness loads and instruments the package before it
    fetches the target, so the target's own branches count, and runs under
    whichever engine it is launched with instead of always run-once (#44).
  * `instrument()` that fails partway leaves every binding and its undo
    record as they were (#45).
  * `fuzz(gc_torture =)` restores the caller's `gctorture2()` step instead of
    turning torture off, and `fuzz(rng_seed =)` leaves no `.Random.seed`
    behind in a session that had none (#46, #72).
  * `draw()` works for `max_len` up to `.Machine$integer.max` (#41).
    `r_object()` refuses a `max_len` or `max_depth` that is not a whole
    number, and a `max_depth` over 100, with `zufuzz_bad_argument` (#76).
  * Sidecars (schema 2) write absent values as `null`, so every field reads
    back with `jsonlite` as it was written (#60).
  * `fuzz_file()`, `replay()` and `minimize()` kill the whole process tree
    they started, so a target's own children do not outlive a stopped or
    interrupted run (#73).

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
