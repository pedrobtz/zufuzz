# Assurance

How this package meets the shared `assurance.md` rules. CI checks this
file (r-actions `assurance.yml`), so keep the headings and table
columns as they are.

- **Statuses:** a cell is a fact, `gap #<issue>` or `n/a: <reason>`.
- **Written:** 2026-12-08, from the code, by reading each test's
  assertion. Stage 13's to 16's rows updated 2026-12-09, Stage 10's
  2026-12-23, Stage 18's and #135's 2026-12-24, #150's 2026-12-25. A row
  says what a test compares, not what the design promises.

## Kinds

`compiled` `untrusted-input` `spec` `lifecycle` `emits`

## Required checks

`Where` names the workflow file under `.github/workflows/` that runs the
check. Add `(own)` when that workflow is the package's own rather than a
call to r-actions.

| Check         | Status | Where              |
| ------------- | ------ | ------------------ |
| sanitizers    | done   | native-checks.yml  |
| valgrind      | done   | native-checks.yml  |
| rchk          | done   | native-checks.yml  |
| gctorture     | done   | native-checks.yml  |
| analyzers     | done   | native-checks.yml  |
| alloc-failure | done   | alloc-failure.yaml |
| mutation      | done   | mutation.yaml      |
| fuzz          | done   | fuzz.yaml          |
| fuzz-reach    | done   | fuzz.yaml          |

`sanitizer.yaml` (own) adds an ASan build of the AFL worker path, with a
planted overflow whose report must parse to a known answer, and in the full
profile builds `docker/Dockerfile`'s image and runs `docker/verify-image.R`
in it: the worker path and both companion configurations over a fixture
with known defects, each finding's `SUMMARY:` line compared across campaign,
sidecar and replay (Stage 10).
`fuzz-smoke.yaml` (own) runs a short real campaign under AFL++ and under
the zufuzz.libfuzzer companion (Stage 11). Neither is
`fuzz` in the standard's sense: the smoke target has no oracle beyond
"a planted crash is found".

`fuzz.yaml` fuzzes the C provider and counters against LLVM's
FuzzedDataProvider.h and a model (`tools/fdp/harness.cpp`, through
r-actions `fuzz.yml`, with its reach floor), runs the differential
driver at 10^6 inputs per method, and runs zufuzz on itself under AFL++
over three R harnesses with oracles (`tools/fuzz/`, design §14).
`mutation.yaml` mutates `src/fdp.c` and `src/counters.c` against that
driver. Its first run (51619935658, 2026-12-24) killed 167 of 178; of the
11 survivors, two were missing oracles in the driver, now fixed (#133, a
tolerance that was infinite on a split double range; #134, a read of one
lead byte past the input), and nine are equivalent mutants: `>` against
`>=` or `<` against `<=` where both sides give the same value (a swap of
equal bounds, a clamp to the value it already has, a mask of 32 bits on a
32-bit read, an empty copy). Re-run on Stage 21's branch (51746023181,
2026-12-25, #168) after a dispatch that timed out in Mull's warm-up and
reported no mutants at all (51745586412): 169 of 178 killed, the two
fixed survivors (`fdp.c:195` and `:285`) among them, and the nine
survivors are those nine. `src/protocol_afl.c` is not mutated: it needs a
supervisor, which the driver does not have, and the mock-AFL and
afl-engine tests are its oracle. The fuzz reach report's lines no input reaches
are the allocation-failure exits, which the driver and `alloc-failure.yaml`
fail on purpose, and two rounding clamps no input has reached. Of the
native coverage job's functions no test enters, five run in a forked AFL
child or on unload, where gcov records nothing (the `afl-engine` job and
`tests/testthat/test-instrument.R`'s unload test reach them), and
`zf_hint_error()` is the C backstop behind `cmp_hint()`'s own `tryCatch()`,
whose promise, that a hint never signals, `tests/testthat/test-compare.R`
checks. None of these is a missing oracle.
`alloc-failure.yaml` fails each allocation of
`tools/alloc-exercise.R`, and the driver fails each core allocation and
counts the blocks left.

The C refusals R never reaches through its wrappers (a negative, NA or
infinite region size, an unknown sink mode, a NULL or wrongly typed AFL
map, a non-raw provider input) are called directly by
`tests/testthat/test-counters.R` (#166). Two kinds of branch are left
unreached, each for a recorded reason. `protocol_afl.c`'s `read()`,
`write()`, `pipe()` and `fork()` failures need the kernel to fail a call
on a descriptor the supervisor owns; the mock supervisor can close early,
which is tested, but not make `read()` return `EIO`, and each such exit
returns a status word R reports rather than anything held. And the
`#ifndef NDEBUG` site-id check in `zufuzz_probe()` is built on no CI leg,
because R's `Makeconf` adds `-DNDEBUG` to every `R CMD INSTALL`; only
pkgbuild's debug compile under `devtools::test()` builds it, where
`test-counters.R` asserts its message. On CI the same test asserts the
release behaviour, a dropped out-of-range hit.

`targets.yaml` (own) runs zufuzz on a real package: zutoml, built with
ASan and UBSan, under a seeded AFL++ campaign with a fixed execution
budget (`tools/targets/zutoml/`, design §14), on dispatch and in the full
profile. Its oracles know the answer (validate against parse, the round
trip, Python's `tomllib`), and three planted defects, one per oracle, must
each be caught.
The same harness and oracles run under the companion, and three planted
defects must each be caught by the companion's own campaign. Its
guided-against-unguided comparison (`bench/zutoml/`) checks every
campaign's arm against the counters libFuzzer loaded, and the guided
arm's `cov:` against the reach the coverage pass measures.

## Boundaries

One row per boundary the package crosses. An oracle knows the answer:

- a conformance suite or test vectors;
- a reference implementation;
- a round trip;
- equivalent inputs compared;
- the bytes the other side received.

"No crash" is not an oracle.

<!-- markdownlint-disable MD013 -->
| Boundary | Oracle | Carried by |
| -------- | ------ | ---------- |
| AFL++ fork server, fds 198/199 (hello, go, pid, status) | real AFL++ is the other side: a campaign must end in `finding` or `budget` | tests/testthat/test-afl.R (`afl-engine` job); fuzz-smoke.yaml |
| In-process libFuzzer (the companion's `libfuzzer_engine()` handoff) | real libFuzzer is the other side: a seeded campaign with a fixed `-runs` must end in `finding`, the finding's sidecar must name `libfuzzer`, not run-once, and a fresh uninstrumented replay must confirm it | inst/smoke/run-smoke.R (fuzz-smoke.yaml `smoke-libfuzzer`); the companion's own tests |
| AFL fork server, short or partial 4-byte words | the bytes the other side received: a mock supervisor (fixtures/mock-afl.R, a subprocess) sends 3+1, 3, 4 and 5 bytes and closes early, and records every word the worker writes and its exit | tests/testthat/test-afl.R |
| AFL shared-memory attach (SysV id, POSIX name) | real AFL++ is the other side: afl-showmap creates the segment, hands the target its id and reads the map back, from the apt build (a System V id) and from the same release built with USEMMAP (a POSIX name), and the id the target received is recorded and checked for its kind | tests/testthat/test-afl.R (`afl-engine` job; tools/ci/install-afl-engine.sh builds afl-showmap-posix) |
| AFL edge map `map[id ^ prev]`, `prev = id >> 1` | real AFL++ reads the map: afl-showmap's raw counts for two inputs down two branches equal AFL's documented edge formula over the sites the counters report for the same inputs under run-once, collisions included; the formula helper against a hand-worked run | tests/testthat/test-afl.R (`afl-engine` job) |
| AFL `crashes/` and `hangs/id:*` import | real AFL output imported in the campaign test; layout also from a hand-made tree | tests/testthat/test-afl.R |
| afl-fuzz argv (`-x -t -m -s -p -V -E`) | real afl-fuzz reads them back: the number of tokens it loaded from the `dict` file, the power schedule it reports for `power`, and, read by the target from `/proc/self/limits`, the address-space limit `memory` set, in bytes from megabytes; `-t` by a slow target that must not time out (#81); `-i -o -V -E -s` by the campaigns. `fuzzer_stats` records none of `-x -m -p` but the command line | tests/testthat/test-afl.R (`afl-engine` job) |
| afl-tmin accelerator (`minimize(accelerate = TRUE)`) | real afl-tmin under the fingerprint gate: its candidate is smaller than the planted crash, and a fresh replay gives the crash's fingerprint; through `minimize()`, the kept answer is afl-tmin's (`stats$accelerator`), has the fingerprint and is no larger than the pure-R reducer's, and nothing is written to the caller's directory | tests/testthat/test-minimize.R (`afl-engine` job) |
| Sanitizer report text (ASan, UBSan, LSan) | vectors: captured logs, and an end-to-end planted overflow that must give asan, heap-buffer-overflow, SIGABRT and a stable fingerprint; real Linux reports from gcc and clang under ASan and UBSan, inside R, each read to its known kind, category, location, function and frames; a report built from fuzzed fields parses back to those fields | tests/testthat/test-sanitizer.R (fixtures/sanitizer/linux-*.log, linux-captured.PROVENANCE); docker/capture-sanitizer-logs.R and docker/verify-sanitizer-path.R (sanitizer.yaml); tools/fuzz/harness-sanitizer.R (fuzz.yaml) |
| Native finding sidecar (schema 3, from the log) | the process that died knows what killed it: a fixture that raises a real SIGSEGV with no report is recorded as a bare SIGSEGV with no fingerprint, under run-once with libFuzzer's marker and under real AFL++; in the image, a real ASan heap overflow under the worker path and both companion configurations gives a sidecar whose `SUMMARY:` line equals its `.log`'s and its replay's, and the replay confirms the fingerprint; the campaign log captured there, with its crashing input, is described from the log, not by a re-run (fixtures/sanitizer/image-captured.PROVENANCE); round trip: every `sanitizer` field reads back as written, absent ones as null | tests/testthat/test-native-findings.R; tests/testthat/test-afl.R (`afl-engine` job); docker/verify-image.R (sanitizer.yaml `docker-image`, full profile) |
| Replay under the recorded sanitizer options | the child itself: the fixture writes the `ASAN_OPTIONS`, `UBSAN_OPTIONS`, `LD_PRELOAD` and `HOME` it ran under; the recorded options arrive, a recorded `HOME` does not, and a recorded preload that is missing is left out and reported | tests/testthat/test-native-findings.R |
| afl-fuzz and the sanitizer options (#101) | real AFL++ is the other side: a campaign under `sanitizer_options()` must start and end in `budget`, which AFL++'s `check_asan_opts()` refused before; in the image, AFL++ over the sanitized R finds the planted overflow | tests/testthat/test-afl.R (`afl-engine` job); docker/verify-image.R (sanitizer.yaml `docker-image`) |
| Runtime linked into the R executable (#113) | the compiler: a program built with `-fsanitize=address` carries the runtime's entry points and one built without does not, read through `sanitizer_status(exe =)`; in the image, clang-built R-devel is read as sanitized while its map alone names no runtime | tests/testthat/test-sanitizer.R; docker/verify-image.R (sanitizer.yaml `docker-image`) |
| Sanitizer fingerprint (frame filter) | round trip: real reruns hash the same; differential: the real in-process capture with its package frame renamed `do_*`, `R_*`, `str*`, `mem*` and moved fingerprints apart pair by pair, and each rerun the same; frame classes by location over real R, sanitizer, libc and package frames | tests/testthat/test-sanitizer.R |
| Child environment: a preloaded runtime (`fuzz_file(env =)`, Configuration B) | the child itself: a fresh R started with the preload reads its own `/proc/self/maps` (gcc's `libasan`), against a control run without it and a preload the dynamic linker cannot load; the macOS `DYLD_INSERT_LIBRARIES` name checked as the child environment built, since SIP strips it before R starts | tests/testthat/test-sanitizer.R |
| Signal from exit status | real children: `sh` killed by SIGSEGV, SIGABRT, SIGBUS and SIGKILL, decoded from processx's status and from a shell's 128 + n, against the number `kill -l` gives on that platform | tests/testthat/test-sanitizer.R |
| R-error fingerprint across processes | round trip in a fresh Rscript; differential: two inputs reaching one `stop()` or one translated base error, under `LANGUAGE=en` and `fr`, share one digest, and two `stop()`s in one function do not | tests/testthat/test-fingerprint.R |
| Artifact name `crash-<sha1>` | vectors: the FIPS 180-4 examples ("", "abc", the 448-bit message, a million "a"); reference implementation: `sha1sum` or `shasum` over the written file | tests/testthat/test-sidecar.R |
| JSON sidecar | round trip: every field read back with `jsonlite` is identical to the one written, with and without optional fields, and equals the finding it records; schema 4's `decoding` is the running provider and generator versions, and a replay of an artifact recorded under another provider version reports it as a note and still runs (#150) | tests/testthat/test-sidecar.R; tests/testthat/test-replay.R |
| `coverage_out` JSON (zufuzz's own format; the covr claim was dropped, design §6) | known answer: the exact sites a deterministic fixture reaches, read back from the file; `fuzz_file()` has no `coverage` argument left to ignore | tests/testthat/test-coverage.R |
| FuzzedDataProvider bytes to values (claimed LLVM-compatible) | reference implementation: LLVM 18.1.8's FuzzedDataProvider.h (vendored, tools/fdp/PROVENANCE) on the same bytes, 10^6 random inputs per method and call sequences, no difference outside deviations D1 to D7 (design §11); the R face's refusals and ranges under AFL++ | tools/fdp/driver.cpp and tools/fdp/harness.cpp (fuzz.yaml); tools/fuzz/harness-provider.R (fuzz.yaml); tests/testthat/test-fdp.R |
| UTF-8 filter (RFC 3629) | round trip: random code points through `intToUtf8()` kept byte for byte; vectors: Markus Kuhn's stress file (vendored, CC BY 4.0) filtered as an independent `validUTF8()` reference filters it; reference implementation: every input of one to three bytes against an RFC 3629 decoder | tests/testthat/test-fdp.R; tools/fdp/driver.cpp (fuzz.yaml) |
| Object generator (`r_object()`, `draw()`) | known answer: four objects worked by hand from the documented algorithm, and a committed fixture of 90 byte vectors under nine specs with the exact objects they give, compared by `serialize()` so `-0` and encoding marks count, made under the provider and generator versions it records (#150); round trip: `as_seed()` to bytes to `draw()` gives an identical object, also under AFL++ over fuzzed specs, with the seed named by its SHA-1 and the spec's limits held; specs that can generate `NULL` are skipped, gap #98 | tests/testthat/test-objects.R (fixtures/objects/known-answers.rds, from tools/objects/known-answers.R); tools/fuzz/harness-draw.R (fuzz.yaml) |
| AST rewrite keeps semantics | reference implementation: the original closure (`expect_same`); on real code, digest's, withr's, glue's and vctrs' documented examples, auto-printed values included, give the same output instrumented as in two uninstrumented runs either side, with instrumented sites reached; a planted defect (every value made invisible) must show a difference in withr and digest. The examples call the attached exports, which `instrument_package()` instruments itself since #135 | tests/testthat/test-transform.R; bench/gate-b-packages.R (gate-b.yaml (own), full profile); bench/tests/test-gate-b.R (bench.yaml) |
| Comparison sites keep semantics (`C_zufuzz_cmp`, design §5) | reference implementation: the original closure, on value, visibility, conditions (after `unrewrite()`), evaluation count and order, `return`/`break`/`next`, S4 and S3 dispatch, `sys.call()`, `substitute()` and the stack; fingerprints of instrumented and uninstrumented runs equal | tests/testthat/test-compare.R |
| Comparison hints (hook ABI, design §6) | known answer: the hints a recording hook receives equal the operands' bytes, per kind, and none for the excluded operands; libFuzzer's own tables (TORCW, MMT, TORC8) hold the forwarded pair | tests/testthat/test-compare.R; tools/fdp/check.h C_HOOK; the companion's tools/bridge/driver.cpp "compare" and tests/testthat/test-compare.R (the fixtures solved, the baselines not) |
| Generated harness (`fuzz_function()`) | the counter region: after one input through the generated harness the target's own sites have hits; real AFL++ runs it to `budget` | tests/testthat/test-fuzz-function.R; tests/testthat/test-afl.R (`afl-engine` job) |
| `stop_reason` from processx | known answer from planted fixtures under run-once; real AFL for `budget` and `finding` | tests/testthat/test-launcher.R; tests/testthat/test-afl.R |
| Run-once hangs and deaths (`inflight-` file, #205, #208) | the bytes the other side received: a fixture that hangs, and one that kills its own R, on one input of a batch leave a `timeout-`/`crash-` artifact whose bytes equal that input; the input after it still runs (its R error is found); a fresh replay hangs or dies again (`SIGKILL` read back on Unix) and confirms a timeout | tests/testthat/test-run-once-deaths.R |
| zufuzz over a real package's R surface (zutoml, worker path, ASan and UBSan) | reference implementation: Python's `tomllib` reads the corpus as TOML 1.0.0 and must accept exactly what zutoml accepts with the same toml-test tagged values, outside three listed deviations; round trip: `toml_parse(toml_emit(v))` gives `v` and the same text again; equivalent inputs: `toml_validate()` agrees with `toml_parse()` under both TOML versions; the reference's own reading checked against toml-test's expected values; one planted defect per oracle, each caught | tools/targets/zutoml/harness.R and reference.py (targets.yaml (own), dispatch and full profile) |
| zufuzz over a real package's R surface under the companion (zutoml, in-process, comparison tracing) | the same three oracles, and one planted defect per oracle caught by an input the companion's engine ran; known answer: libFuzzer's loaded counters equal the plan's sites, and its last `cov:` equals the sites a run-once pass over the corpus reaches | tools/targets/zutoml/run.R `--engine=libfuzzer` (targets.yaml (own) `companion`, dispatch and full profile) |
| Guided against unguided on zutoml (Gate C) | known answer: the analysis functions on hand-built runs and real companion logs; every campaign's arm checked against the counters libFuzzer loaded; every predeclared seed present in every cell | bench/tests/test-zutoml.R (bench.yaml); bench/zutoml/compare.R (targets.yaml (own) `compare`) |
<!-- markdownlint-enable MD013 -->

## Objects

One row per object that outlives the call that made it. "Sequences" is
the test of its out-of-order use (abort then read, use after end, use
after free). The guard columns name the test, or say why the guard
cannot apply.

<!-- markdownlint-disable MD013 -->
| Object | Sequences | Fork | Unwind | Owner |
| ------ | --------- | ---- | ------ | ----- |
| Counter region (`zf_region`, `zf_n`, `zf_frozen`, src/counters.c) | tests/testthat/test-counters.R: alloc, attach, thaw, alloc; uninstrument then a captured alias; ids n - 1, n, n + 1; tools/fdp/driver.cpp and tools/fdp/harness.cpp: random sequences of every operation against a model, with guard bytes past each block | n/a: a forked child gets a copy-on-write copy; under AFL the probes write the shared map | n/a: leaf C, which errors before any state change | `counter_alloc()` and `uninstrument()`; `R_unload_zufuzz()` on unload (tests/testthat/test-instrument.R) |
| AFL sink (`zf_afl_map`, holder, `prev`) | tests/testthat/test-counters.R: attach twice, AFL then thaw then probe, AFL then none | tests/testthat/test-afl.R: `prev == 0` in each forked child, through the mock supervisor | n/a: leaf C | the preserved raw vector is released on thaw, re-attach and unload (tests/testthat/test-instrument.R) |
| Shared-memory map (src/protocol_afl.c) | tests/testthat/test-afl.R: a bogus id, a size larger than the segment (SysV and POSIX), and double attach leaving one mapping (`/proc/self/maps`, Linux) | n/a: shared with every child on purpose | n/a: no R calls | the supervisor; unmapped on re-attach and on unload, the sink moved off it first |
| Fork server fds 198/199 and the forked child | real protocol in the `afl-engine` job; the mock supervisor in tests/testthat/test-afl.R | tests/testthat/test-afl.R: the parent's `tempdir()` survives each child, no exit finalizer runs, and a real campaign over such a target ends in `budget` | n/a: the child exits after one input by design | the child ends by SIGKILL after a done byte, reported as exit 0; the parent exits on EOF |
| FuzzedDataProvider external pointer (src/fdp.c) | tests/testthat/test-fdp.R: exhaustion, reset, use after `serialize()` and `saveRDS()` (`zufuzz_invalid_provider`), and a copy test that fails on a borrow; tools/fdp/driver.cpp: call sequences against LLVM, and each allocation failed in turn leaves no block | n/a: per-input heap, private to the child | n/a: create frees before it errors | C finalizer, `onexit = TRUE` |
| Instrumented bindings and the `state` environment (R/instrument.R) | tests/testthat/test-instrument.R: a model-based sequence of instrument, uninstrument, a transform mocked to fail partway and calls, against a model of which bindings are instrumented and locked; uninstrument twice and after an engine attached; tests/testthat/test-instrument-attached.R, over an installed fixture package: the attached copies and S3 table entries against `identical()` to the original and the counters, attached before and after instrumenting, detached and attached again in between, a replacement mocked to fail partway, a copy the user reassigned, and a stale copy's counter writes under the next plan | n/a: the child is killed after one input | tests/testthat/test-instrument.R: a failure partway leaves bindings, locks and the undo record as before the call | `uninstrument()`, and `.onUnload()` (tests/testthat/test-instrument.R) |
| Fuzz state (`state$in_fuzz`, gctorture, `.Random.seed`) | tests/testthat/test-fuzz.R: re-entry, RNG restore with and without a seed, the caller's gctorture step | n/a: the parent's state, unchanged by a child | tests/testthat/test-fuzz.R: a `before_each` that errors leaves `in_fuzz` FALSE, the caller's step and the caller's `.Random.seed`, absent if it was absent | `on.exit()` in `fuzz()` |
| processx children (launcher, replay, minimize) | tests/testthat/test-launcher.R: a run stopped by `time_limit` and a launcher interrupted by SIGINT leave neither the harness nor a grandchild in a process group of its own (`ps`) | n/a: processx owns the fork | `cleanup_tree = TRUE` on every run (tests/testthat/test-launcher.R); the SysV segment of a killed afl-fuzz is not checked, gap #95 | processx |
| CCallable region pointer, `zf_cmp_hook` (companion) | tests/testthat/test-instrument.R: "issue #74: uninstrument() is refused while libFuzzer holds the region"; tools/fdp/check.h C_HOOK and C_CLEAR: the hook gets its arguments unchanged and is cleared; the companion's tests/testthat/test-compare.R: refused under a running campaign, which then completes with no ASan report | n/a: no fork in the companion path | n/a: leaf C | `uninstrument()` refuses with `zufuzz_region_in_use` while the libFuzzer sink holds the region (#74) |
<!-- markdownlint-enable MD013 -->

## Limits

One row per limit the package enforces. "Straddled by" is the test of
`limit - 1`, `limit` and `limit + 1` on every path that reaches it.

<!-- markdownlint-disable MD013 -->
| Limit | Unit | Straddled by |
| ----- | ---- | ------------ |
| `clamp_count()` cap 1e6 (`consume_*_list(n)`) | items | tests/testthat/test-fdp.R |
| `consume_bytes()` and `consume_string()` n against the bytes left | bytes | tests/testthat/test-fdp.R |
| `consume_int(bits)`, 1 to 32 | bits | tests/testthat/test-fdp.R |
| `consume_int_in_range()` result fits an R integer | integer range | tests/testthat/test-fdp.R |
| `consume_number_in_range()` width fits a double | double range | tests/testthat/test-fdp.R |
| `r_object(max_len)`, 0 to `.Machine$integer.max` | items | tests/testthat/test-objects.R: reached exactly and never exceeded through `draw()` and `consume_object()`; the limit and one past it |
| `r_object(max_depth)`, 0 to 100 | depth | tests/testthat/test-objects.R: depths 0 to 3 reached exactly and never exceeded by both routes; 99, 100, 101 and 1e4 |
| Recursion depth of the generator, against the C stack | depth | tests/testthat/test-objects.R: bytes that nest at every level reach depth 100 |
| Generated string lengths, 0 to 16 (values) and 0 to 8 (names) | bytes | tests/testthat/test-objects.R: reached exactly, never exceeded |
| `draw()` `bytes_needed` cap 65536 | bytes | tests/testthat/test-objects.R: 65535, 65536 and 65537, the specs below, at and above it, and `max_len = 2^24` |
| Counter width, saturating at 255 under `none`, wrapping at 256 under `libfuzzer` | hits | tests/testthat/test-counters.R; tests/testthat/test-coverage.R |
| AFL map size, a power of two, at least 2 | bytes | tests/testthat/test-counters.R; tests/testthat/test-afl.R |
| AFL default map size 65536 | bytes | tests/testthat/test-afl.R |
| 64K sites before the edge map wraps | sites | tests/testthat/test-counters.R |
| Counter region size n, at most 2^31 sites (an integer id's reach) and allocatable | sites | tests/testthat/test-counters.R: 2^31 + 1, 2^64, 1e19 and the largest double are `zufuzz_alloc_error` before any allocation; 1e6 allocates; 2^31 and 2^31 - 1 are not run (2 GB) |
| Fork-server words, 4 bytes | bytes | tests/testthat/test-afl.R |
| AFL input cap 1e7, stdin and file alike | bytes | tests/testthat/test-afl.R |
| `minimize(runs)`, at least 3, or `Inf` | runs | tests/testthat/test-minimize.R: 2 and 0 refused; 3, `Inf` and a budget the reducer exhausts end reconfirmed |
| `minimize()` and `replay()` `timeout` | seconds | tests/testthat/test-launcher.R: a target sleeping 2 s under a 15 s and over a 1 s timeout |
| `fuzz_file(time_limit)` | seconds | tests/testthat/test-launcher.R: a target sleeping 2 s under a 15 s and over a 1 s limit |
| `fuzz_file(runs)` | executions | tests/testthat/test-launcher.R: 1, 2, 3 and `Inf` over three crashing inputs under `engine = "none"` |
| `fuzz_file(timeout)` under run-once, per input | seconds | tests/testthat/test-run-once-deaths.R: a hanging input under a 2 s and a 1 s timeout ends as a `timeout-` finding; a 60 s timeout under a 2 s `time_limit` ends in `budget`; 0, -1, NA, a string and two values refused |
| `fuzz_file(timeout)` under AFL (`-t`) | seconds, passed as milliseconds | tests/testthat/test-launcher.R (the conversion); tests/testthat/test-afl.R (`afl-engine` job: `timeout = 5` over a target taking 0.5 s ends in `budget`) |
| `comparison_table_max`, 64 table elements (`%in%`, `switch`) | elements | tests/testthat/test-compare.R: 63 and 64 send every element, 65 sends none |
| Integer hint range, `[-2^63, 2^63)` | values | tests/testthat/test-compare.R: at the C entry point, 2^63 (one past the top) is refused and -2^63 (the first value) and 2^62 are sent; through an instrumented `==` the same, and -2^63 - 2^11 is not sent (#164) |
| Byte hint word, 64 bytes (libFuzzer's `Word::kMaxSize`) | bytes | the companion's tools/bridge/driver.cpp "compare": random lengths across 64, padded pairs read back from TORCW |
| R traceback, 20 frames | frames | tests/testthat/test-fingerprint.R: 19, 20 and 21 frames, directly and through a real recursion |
| Sanitizer top frames, 5 | frames | tests/testthat/test-sanitizer.R: 4, 5 and 6 package frames in the real capture |
<!-- markdownlint-enable MD013 -->
