# Assurance

How this package meets the shared `assurance.md` rules. CI checks this
file (r-actions `assurance.yml`), so keep the headings and table
columns as they are.

- **Statuses:** a cell is a fact, `gap #<issue>` or `n/a: <reason>`.
- **Written:** 2026-12-08, from the code, by reading each test's
  assertion. Stage 13's rows updated 2026-12-09. A row says what a test compares, not what the design
  promises.

## Kinds

`compiled` `untrusted-input` `spec` `lifecycle` `emits`

## Required checks

`Where` names the workflow file under `.github/workflows/` that runs the
check. Add `(own)` when that workflow is the package's own rather than a
call to r-actions.

| Check         | Status  | Where             |
| ------------- | ------- | ----------------- |
| sanitizers    | done    | native-checks.yml |
| valgrind      | done    | native-checks.yml |
| rchk          | done    | native-checks.yml |
| gctorture     | done    | native-checks.yml |
| analyzers     | done    | native-checks.yml |
| alloc-failure | gap #52 |                   |
| mutation      | gap #53 |                   |
| fuzz          | gap #54 |                   |
| fuzz-reach    | gap #55 |                   |

`sanitizer.yaml` (own) adds an ASan build of the AFL worker path, with a
planted overflow whose report must parse to a known answer.
`fuzz-smoke.yaml` (own) runs a short real AFL++ campaign. Neither is
`fuzz` in the standard's sense: the smoke target has no oracle beyond
"a planted crash is found".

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
| AFL fork server, short or partial 4-byte words | the bytes the other side received: a mock supervisor (fixtures/mock-afl.R, a subprocess) sends 3+1, 3, 4 and 5 bytes and closes early, and records every word the worker writes and its exit | tests/testthat/test-afl.R |
| AFL shared-memory attach (SysV id, POSIX name) | partial: a `budget` run implies AFL saw a non-empty map; the POSIX branch never runs | gap #56 |
| AFL edge map `map[id ^ prev]`, `prev = id >> 1` | none: test-counters.R checks values worked out from the code's own formula | gap #56 |
| AFL `crashes/` and `hangs/id:*` import | real AFL output imported in the campaign test; layout also from a hand-made tree | tests/testthat/test-afl.R |
| afl-fuzz argv (`-x -t -m -s -p -V -E`) | partial: `-i -o -V -s` reach real afl-fuzz; `-x -m -p` are checked as strings only | gap #65 |
| afl-tmin accelerator (`minimize(accelerate = TRUE)`) | none: never run | gap #66 |
| Sanitizer report text (ASan, UBSan, LSan) | vectors: captured logs, and an end-to-end planted overflow that must give asan, heap-buffer-overflow, SIGABRT and a stable fingerprint | tests/testthat/test-sanitizer.R; docker/verify-sanitizer-path.R (sanitizer.yaml); gap #57 for gcc and Linux UBSan logs and the hand-written `asan-linux-over-r.log` |
| Sanitizer fingerprint (frame filter) | round trip: real reruns hash the same; nothing checks that different defects stay apart | gap #43 |
| Signal from exit status | none: a table worked out by hand | gap #58 |
| R-error fingerprint across processes | round trip in a fresh Rscript, with fixed messages only | tests/testthat/test-fingerprint.R; gap #50 |
| Artifact name `crash-<sha1>` | none: checked with `digest`, the code that wrote it | gap #59 |
| JSON sidecar | partial round trip: only `sha1` and field presence come back | gap #60 |
| `coverage_out` JSON (claimed covr-compatible) | none: read back for `schema` and hit or miss only | gap #61 |
| FuzzedDataProvider bytes to values (claimed LLVM-compatible) | none for the claim: three hand-worked vectors for `consume_int_in_range`; `consume_int`, `consume_probability` and `consume_double` differ from LLVM | gap #62 |
| UTF-8 filter (RFC 3629) | partial: `validUTF8()` confirms the output is valid; nothing checks that valid input is kept | gap #63 |
| Object generator (`r_object()`, `draw()`) | round trip: `as_seed()` to bytes to `draw()` gives an identical object | tests/testthat/test-objects.R |
| AST rewrite keeps semantics | reference implementation: the original closure (`expect_same`); Gate B diffs real packages' examples, in bench only | tests/testthat/test-transform.R; gap #64 |
| Generated harness (`fuzz_function()`) | none: the text is grepped; nothing checks the target is instrumented or that it runs under AFL | gap #44 |
| `stop_reason` from processx | known answer from planted fixtures under run-once; real AFL for `budget` and `finding` | tests/testthat/test-launcher.R; tests/testthat/test-afl.R |
<!-- markdownlint-enable MD013 -->

## Objects

One row per object that outlives the call that made it. "Sequences" is
the test of its out-of-order use (abort then read, use after end, use
after free). The guard columns name the test, or say why the guard
cannot apply.

<!-- markdownlint-disable MD013 -->
| Object | Sequences | Fork | Unwind | Owner |
| ------ | --------- | ---- | ------ | ----- |
| Counter region (`zf_region`, `zf_n`, `zf_frozen`, src/counters.c) | tests/testthat/test-counters.R: alloc, attach, thaw, alloc; uninstrument then a captured alias; ids n - 1, n, n + 1 | n/a: a forked child gets a copy-on-write copy; under AFL the probes write the shared map | n/a: leaf C, which errors before any state change | `counter_alloc()` and `uninstrument()`; `R_unload_zufuzz()` on unload (tests/testthat/test-instrument.R) |
| AFL sink (`zf_afl_map`, holder, `prev`) | tests/testthat/test-counters.R: attach twice, AFL then thaw then probe, AFL then none | tests/testthat/test-afl.R: `prev == 0` in each forked child, through the mock supervisor | n/a: leaf C | the preserved raw vector is released on thaw, re-attach and unload (tests/testthat/test-instrument.R) |
| Shared-memory map (src/protocol_afl.c) | tests/testthat/test-afl.R: a bogus id, a size larger than the segment (SysV and POSIX), and double attach leaving one mapping (`/proc/self/maps`, Linux) | n/a: shared with every child on purpose | n/a: no R calls | the supervisor; unmapped on re-attach and on unload, the sink moved off it first |
| Fork server fds 198/199 and the forked child | real protocol in the `afl-engine` job; the mock supervisor in tests/testthat/test-afl.R | tests/testthat/test-afl.R: the parent's `tempdir()` survives each child, no exit finalizer runs, and a real campaign over such a target ends in `budget` | n/a: the child exits after one input by design | the child ends by SIGKILL after a done byte, reported as exit 0; the parent exits on EOF |
| FuzzedDataProvider external pointer (src/fdp.c) | tests/testthat/test-fdp.R: exhaustion, reset, use after `serialize()` and `saveRDS()` (`zufuzz_invalid_provider`), and a copy test that fails on a borrow | n/a: per-input heap, private to the child | n/a: create frees before it errors | C finalizer, `onexit = TRUE` |
| Instrumented bindings and the `state` environment (R/instrument.R) | partial: double instrument, relock and restore in test-instrument.R; gap #71 for a transform failing partway, uninstrument twice, uninstrument after attach; gap #45 for the lost undo record | n/a: the child is killed after one input | the binding lock is restored by `on.exit()`, untested; gap #71 | `uninstrument()`, and `.onUnload()` (tests/testthat/test-instrument.R) |
| Fuzz state (`state$in_fuzz`, gctorture, `.Random.seed`) | partial: re-entry and RNG restore in test-fuzz.R; gap #72 for a session with no seed | n/a: the parent's state, unchanged by a child | gap #72: no test makes `fuzz()` unwind; gap #46 for the gctorture step | `on.exit()` in `fuzz()` |
| processx children (launcher, replay, minimize) | partial: timeout in test-launcher.R; gap #73 for interrupt and grandchildren | n/a: processx owns the fork | gap #73: no `cleanup_tree`, so a killed afl-fuzz leaks its SysV segment | processx |
| CCallable region pointer, `zf_cmp_hook` (companion) | gap #74: `uninstrument()` frees a region a registered engine holds | n/a: no fork in the companion path | n/a: leaf C | the freeze is the guard, and `uninstrument()` bypasses it; gap #74 |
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
| `r_object(max_len)` | items | gap #76: `<= 5` only; never reached exactly, never through `draw()` |
| `r_object(max_depth)` | depth | gap #76: asserts `<= 3` for a maximum of 2 |
| Recursion depth of the generator, against the C stack | depth | gap #76: `max_depth` is unbounded |
| Generated string lengths, 0 to 16 (values) and 0 to 8 (names) | bytes | gap #76 |
| `draw()` `bytes_needed` cap 65536 | bytes | gap #41: overflows to NA before the cap |
| Counter width, saturating at 255 under `none`, wrapping at 256 under `libfuzzer` | hits | tests/testthat/test-counters.R; tests/testthat/test-coverage.R |
| AFL map size, a power of two, at least 2 | bytes | tests/testthat/test-counters.R; tests/testthat/test-afl.R |
| AFL default map size 65536 | bytes | tests/testthat/test-afl.R |
| 64K sites before the edge map wraps | sites | tests/testthat/test-counters.R |
| Counter region size n | sites | tests/testthat/test-counters.R |
| Fork-server words, 4 bytes | bytes | tests/testthat/test-afl.R |
| AFL input cap 1e7, stdin and file alike | bytes | tests/testthat/test-afl.R |
| `minimize(runs)`, at least 3 | candidates | partial: 2 and 0 refused in test-minimize.R; gap #42 for 3, `Inf` and a budget that runs out |
| `minimize()` and `replay()` `timeout` | seconds | gap #81 |
| `fuzz_file(time_limit)` | seconds | gap #81: only the argv is checked |
| `fuzz_file(runs)` | executions | gap #81: ignored under `engine = "none"` |
| `fuzz_file(timeout)` under AFL (`-t`) | milliseconds | gap #81: the one timeout not in seconds |
| R traceback, 20 frames | frames | gap #82: tested at limit 5 only |
| Sanitizer top frames, 5 | frames | gap #82 |
<!-- markdownlint-enable MD013 -->
