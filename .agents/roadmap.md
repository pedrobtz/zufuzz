# zufuzz 0.1.0 implementation roadmap

**Status:** planned, fourth revision, 2026-12-09 (CRAN package + companion
engine package). Re-planned after the standards retrofit (#37, #38) and the
assurance audit (#83): the audit's 13 bugs and 31 test gaps become Stages
13–15, zutoml becomes the first real target (Stages 16–17), and the release
ends with the portfolio's closing stages (Assurance, Full CI, v0.1.0
readiness, Review). Stages 0–12 keep their numbers. Amended 2026-12-23:
0.1.0 goes to r-universe first, from `main`, and CRAN is decided later;
Stage 22 moved to [After 0.1.0](#after-010).
**Design:** [design.md](design.md) (packaging is §13, layering §15,
execution models §4, sanitizers §10)
**Release target:** `zufuzz 0.1.0` on r-universe from `main`, CRAN-shaped
so that a later submission needs no code change; `zufuzz.libfuzzer 0.1.0`
on r-universe
**Tracking:** [v0.1.0 (#16)][i16], with one sub-issue per stage.
[CRAN-submission (#92)][i92] was closed on 2026-12-23 as a CRAN-only
concern; a submission, when decided, goes through `pkg-submit`.

Each stage leaves the package installable and tested, and does not pull work
forward from later stages. A stage may be one commit or one pull request; it is
not merged while its completion criteria are unmet.

Two packages, two tracks. The CRAN core does not wait for the companion;
Gate A now gates the companion only.

```text
zufuzz (CRAN)                         zufuzz.libfuzzer (r-universe)
  0-8  done                             E0  vendored libFuzzer
 13  native correctness  (now)          E1  bridge: driver, unwind, signals
 14  R-layer correctness (now)          E2  sidecars, gate, controls
 15  native checks       (now)              Gate A — bridge viable in R
 16  zutoml, AFL++       (now)          E3  preload, Configuration B
       Gate B — trustworthy R feedback (needs the companion)
  9  comparison tracing (companion)
 10  sanitizer configurations, Docker image
 11  docs, CRAN preparation, CI smoke
 12  benchmarks
 17  zutoml under the companion
       Gate C — useful exploration
 18  assurance  19  full CI  20  v0.1.0 readiness  21  review
```

## Working rules

- Complete stages in order unless marked parallel.
- Keep public APIs internal until the stage that documents and exports them.
- Every stage adds deterministic tests. No unit test may depend on the fuzzer
  randomly finding an input; feedback tests use fixed `-seed` and `-runs` (or
  AFL's `-s` and `-E`) and fixtures designed to be solved well inside that
  budget.
- Anything that can kill the process (crash fixtures, hangs, `pskill`,
  `abort()`) runs only in subprocess tests via `fuzz_file()`/`processx`, never
  in the `testthat` process.
- **`zufuzz.so` never calls `exit`, `abort`, `_exit`, or writes to stdio.**
  The Stage 0 symbol scan is a test; it is a CRAN gate as well as a layering
  gate.
- Every engine-dependent test is `skip_if_not(engine_available(...))`. CI
  installs AFL++ on one Ubuntu job and the companion on Ubuntu and macOS; the
  Windows job and one Ubuntu job run with no engine at all, and that is the
  configuration `R CMD check --as-cran` is judged on.
- `src/libfuzzer/` in the companion is vendored verbatim from a pinned LLVM
  release recorded in `src/libfuzzer/VERSION`; never patch it — work around
  in the bridge. The companion builds against libFuzzer's documented
  interface only.
- Run `air format .` after changing R code; `devtools::document()` after
  changing roxygen or native registration.
- Record user-facing changes in `NEWS.md` from Stage 1 on.
- A failed gate means revise scope or architecture, not build on top.

## Reading a red CI run

Two things make a red build mean less than it looks, both observed. The
first describes the workflows before CI moved to r-actions on 2026-12-08
(#38); r-actions now owns the repository setup, so it is history, kept for
its lesson about assertions.

- **`error-on: "warning"` promotes transient network failures.**
  `R CMD check` consults every configured repository when it checks for
  unstated dependencies; an unreachable index becomes
  `checking for unstated dependencies ... WARNING` and fails the job. The gate
  is worth keeping -- it is what catches real warnings -- but **read the log
  before concluding anything about the code**. A red `afl-engine` job was once
  assumed to be the fork-server protocol and was actually Bioconductor being
  unreachable.

  After this happened three times in half an hour, both jobs now point every
  repository at CRAN before checking. zufuzz depends on nothing from
  Bioconductor, so consulting it was never useful here.

  **The lever is `R_REPOSITORIES`, not `options(repos)`,** and getting that
  wrong is instructive. The first attempt appended `options(repos=)` to
  `Rprofile.site` and asserted that a fresh `Rscript` saw it. The assertion
  passed; the build still went red. Check's dependency step runs under
  `--vanilla`, which skips site profiles and falls back to the repositories
  *file* named by `R_REPOSITORIES` -- so the assertion had confirmed a
  process that was not the one doing the work. **An assertion is only worth
  what it exercises.** The current one runs
  `tools:::.get_standard_repository_URLs()` in a `--vanilla` child, which is
  the exact call check makes, and both of its guards were checked against a
  deliberately broken override before being trusted.

  That function uses `getOption("repos")` only when `CRAN`, `BioCsoft`,
  `BioCann` and `BioCexp` are all present and `CRAN` is not `"@CRAN@"`;
  otherwise it reads the file. Giving all four names a CRAN URL satisfies it
  without resolving a Bioconductor host and without leaving an `NA`, which
  `available.packages()` fails on -- the second thing the step asserts.

- **The AFL campaign test used `-V` where this file's own rule says `-E`.**
  `tests/testthat/test-afl.R` ran with `time_limit = 60`, a wall-clock
  budget, so how far through AFL's fixed mutation sequence it got depended
  on the runner. Since Gate B (2026-12-10) it uses `runs = 2000` (`-E`)
  with `AFL_BENCH_UNTIL_CRASH=1`, which ends the campaign at its first
  finding: a fixed number of executions whatever the machine's speed.

## Release scope

`zufuzz 0.1.0` delivers: `fuzz(engine =)`, `instrument()`,
`instrument_package()`, `instrument_all()`, `instrumentation_report()`,
`coverage_out`, `fuzzed_data_provider()`, `r_object()`, `draw()`,
`as_seed()`, `object_from()`, `engines()`, `engine_available()`,
`fuzz_file()`, `fuzz_function()`, `replay()`, `minimize()`,
`uninstrument()`; R coverage
feedback on two engines; the AFL++ child protocol; crash/timeout/oom
artifacts with JSON sidecars on every engine; documented sanitizer
configurations and a Docker image; a CI smoke workflow; benchmarks; a clean
`R CMD check --as-cran` on Linux, macOS, and Windows.

`zufuzz.libfuzzer 0.1.0` delivers: the in-process libFuzzer engine for Linux
and macOS with comparison tracing, `-fork`/`-jobs`/`-minimize_crash` through
the re-exec wrapper, and `preload_path()`.

0.1.0 excludes: native coverage as a supported feature, the `adversarial`
validity level, `sanitizer_build()`, `install_engine()`, a LibAFL backend,
comparison tracing on AFL++, an R custom-mutator API, regex hooks,
S4/R6/RC instrumentation, and any campaign engine on Windows.

0.2.0's scope is design §17 (property testing on the same bytes: `forall()`,
the example database, in-process shrinking, coverage-steered generation). It
has no stages here: a new roadmap plans it after Stage 21, from §17's
proposed stage table and Gate P.

## Stages

Stages 13–16 need no companion and are the work to do now; 9, 10, 12 and
17 wait for it. Gates are recorded in their sections, not as stages.

<!-- markdownlint-disable MD013 MD060 -->
| Stage | Title | CI | Issue | Pull request | Done |
| --- | --- | --- | --- | --- | --- |
| 0 | [Package foundation, CRAN-shaped](#stage-0--package-foundation-cran-shaped) | quick | [#17][i17] | | done |
| 1 | [Counter region and sink modes](#stage-1--counter-region-and-sink-modes) | quick | [#18][i18] | | done |
| 2 | [Instrumentation planning](#stage-2--instrumentation-planning) | quick | [#19][i19] | | done |
| 3 | [Transformation, binding replacement, `coverage_out`](#stage-3--transformation-binding-replacement-coverage_out) | quick | [#20][i20] | | done |
| 4 | [`fuzz()` run-once mode, sidecars, fingerprints, `replay()`](#stage-4--fuzz-run-once-mode-sidecars-fingerprints-replay) | quick | [#21][i21] | | done |
| 5 | [Launcher, `engines()`, `zufuzz_result`, `fuzz_function()`](#stage-5--launcher-engines-zufuzz_result-fuzz_function) | quick | [#22][i22] | | done |
| 6 | [AFL++ worker protocol](#stage-6--afl-worker-protocol) | quick | [#23][i23] | | done |
| 7 | [`minimize()`](#stage-7--minimize) | quick | [#24][i24] | | done |
| 8 | [FuzzedDataProvider and R object generation](#stage-8--fuzzeddataprovider-and-r-object-generation) | quick | [#25][i25] | | done |
| 9 | [Comparison tracing (companion engine)](#stage-9--comparison-tracing-companion-engine) | full | [#26][i26] | [#111][i111] | 2026-12-10 |
| 10 | [Sanitizer configurations and Docker image](#stage-10--sanitizer-configurations-and-docker-image) | full | [#27][i27] | [#121][i121] | 2026-12-23 |
| 11 | [Documentation, CRAN preparation, CI smoke workflow](#stage-11--documentation-cran-preparation-ci-smoke-workflow) | quick | [#28][i28] | [#122][i122] | 2026-12-24 |
| 12 | [Benchmarks](#stage-12--benchmarks) | quick | [#29][i29] | [#123][i123] | 2026-12-24 |
| 13 | [Native correctness: fork server, map and provider](#stage-13--native-correctness-fork-server-map-and-provider) | full | [#84][i84] | [#94][i94] | 2026-12-09 |
| 14 | [R-layer correctness: fingerprints, minimize and instrumentation](#stage-14--r-layer-correctness-fingerprints-minimize-and-instrumentation) | quick | [#85][i85] | [#96][i96] | 2026-12-09 |
| 15 | [Native checks: alloc-failure, mutation and fuzzing zufuzz](#stage-15--native-checks-alloc-failure-mutation-and-fuzzing-zufuzz) | quick | [#86][i86] | [#99][i99] | 2026-12-09 |
| 16 | [First real target: zutoml under AFL++](#stage-16--first-real-target-zutoml-under-afl) | quick | [#87][i87] | [#100][i100] | 2026-12-09 |
| 17 | [zutoml under the companion](#stage-17--zutoml-under-the-companion) | quick | [#88][i88] | [#126][i126] | 2026-12-24 |
| 18 | [Assurance](#stage-18--assurance) | quick | [#89][i89] | [#137][i137] | 2026-12-24 |
| 19 | [Full CI](#stage-19--full-ci) | full | [#90][i90] | [#139][i139] | 2026-12-24 |
| 20 | [v0.1.0 readiness](#stage-20--v010-readiness) | full | [#30][i30] | [#151][i151] | 2026-12-25 |
| 21 | [Review](#stage-21--review) | full | [#91][i91] | [#196][i196] | 2026-12-25 |
<!-- markdownlint-enable MD013 MD060 -->

Gate B (passed with a named deviation) and Gate C (passed), and the companion
track (E0–E3, Gate A, Track N), are below.

## Stage 0 — Package foundation, CRAN-shaped

**Depends on:** nothing
**Status:** [x] done — all seven checks green on CI

Work:

- Fill `DESCRIPTION`: title, description, `Authors@R`, MIT license,
  `R (>= 4.1)`, `SystemRequirements: AFL++ (optional, for engine = "afl")`,
  URLs. No `OS_type`.
  **A dependency is declared by the stage that first uses it, not here** —
  `R CMD check` NOTEs an unused `Imports`, and Stage 0 has no R code at all.
  So `digest` arrived with the manifest digest in Stage 2, `jsonlite` arrives
  with the sidecars in Stage 4, `processx` with the launcher in Stage 5, and `Suggests: zufuzz.libfuzzer` plus
  `Additional_repositories:` only once the companion exists and is
  installable (Stage 11) — declaring a Suggests on a package that does not
  yet exist is an immediate check NOTE.
- `src/`: `init.c` with routine registration (`R_useDynamicSymbols(FALSE)`,
  `R_forceSymbols(TRUE)`); stubs for `counters.c`, `protocol_afl.c`,
  `fdp.c`; a shared `zufuzz.h` carrying the platform guard. One `Makevars`
  for every platform; `protocol_afl.c` compiles to no-ops where System V
  shared memory is absent, with an internal `.Call` reporting which.
  No C++, no `Makevars.win`, no `configure`.
  The companion reaches the counter region through `R_RegisterCCallable()` /
  `R_GetCCallable()` (Stage 1), **not** through `library.dynam(local =
  FALSE)`: the second revision needed `RTLD_GLOBAL` because the engine lived
  in this DLL, and that reason left with the engine.
- **Symbol scan test**: after build, `nm` (or `dumpbin` on Windows) over
  `zufuzz.so` asserts no reference to `exit`, `_exit`, `abort`, `printf`,
  `puts`, `fprintf`, `fputs`, `fwrite`, `write`, or any `__sanitizer_*`
  symbol. This enforces design §15's layering and CRAN's compiled-code rule
  at once, from the first commit.
- `NEWS.md`, `.Rbuildignore`/`.gitignore` entries for `.zufuzz/`, `fuzz/`,
  `bench/`, `docker/`, `cran-comments.md`.
- CI: `R CMD check --as-cran` on ubuntu release/devel/oldrel, macOS, Windows,
  all with no engine installed.
  **Amended at Stage 3:** the gate was `error-on: '"note"'`, which stopped
  working once `unlockBinding` entered the package — that NOTE is inherent to
  replacing a binding in a locked namespace, and the alternatives were hiding
  the call from the reviewer or never adding an expected note again. CI now
  gates on `"warning"`, and the architectural invariant is enforced by
  `tests/testthat/test-symbols.R` directly, which is the more precise gate:
  a failing test fails the check.

Complete when the package installs and loads on all CI platforms, the symbol
scan passes on all of them, `R CMD check --as-cran` reports no compiled-code
NOTE anywhere, and `devtools::document()`/`devtools::test()` are clean.

Status: **done**. All seven checks green on the first CI run — macOS,
Windows, and Ubuntu release/devel/oldrel-1 — each `Status: OK` with
`checking compiled code ... OK`, under `error-on: '"note"'`.

One qualification worth carrying forward: the symbol scan **runs** on Linux
and macOS and **skips** on Windows (`SKIP 2 | PASS 6`), because Rtools puts no
`nm` on the PATH and a PE DLL has no undefined-symbol table to read. Windows
is covered by R's own "checking compiled code" step instead. So the layering
rule is machine-enforced on two platforms of three, and if a future stage
needs it enforced on Windows the tool to reach for is `objdump -p` over the
import table, not `nm`. The scan was verified to fail on an injected
`exit()`/`fprintf()` rather than assumed to work.

## Stage 1 — Counter region and sink modes

**Depends on:** Stage 0
**Status:** [x] done

Work:

- Allocate one `uint8_t` region from a declared site count; refuse resizing
  after a campaign starts.
- Probe routine with three sink modes, fixed at attach time: `none`
  (`region[id]++`), `afl` (`map[id ^ prev]++; prev = id >> 1` into an
  externally supplied 64 KiB map), `libfuzzer` (`region[id]++`, region
  registered by the companion). `id` validated in debug builds only.
- Exported C accessor `zufuzz_counter_region(&start, &end)` and an R-level
  `.zufuzz_attach_sink(mode, map_ptr)` for engines. `counters.c` references
  no `__sanitizer_*` symbol in any mode; the symbol scan keeps it that way.
- Comparison forwarding routines are declared here with a `none`/`afl`
  no-op body; their `libfuzzer` bodies live in the companion (Stage 9).
- On Windows everything compiles and `none` mode is fully functional.

Complete when a fixture that bumps counter *k* on input byte *k* reads back
the expected region in `none` mode on all platforms; the `afl` mode writes the
expected edge for a known `(prev, id)` sequence into a caller-supplied buffer;
a fake companion (a test-only shared object) can obtain `(start, end)` through
the accessor; and the symbol scan still passes.

Two things settled during implementation, both worth not rediscovering:

- **Counters wrap at 256; they do not saturate.** An inline 8-bit counter is
  `*p += 1` in sancov and `map[loc]++` in AFL, and both engines bucket the
  result, so a site hit exactly 256 times reads as never hit. Saturating
  would be friendlier but would make zufuzz's counters mean something
  different from the native ones libFuzzer sees in the same process. The
  test asserts the wrap so nobody "fixes" it later.
- **The fake companion is not a second shared object.** Building one inside
  `R CMD check` is not worth the portability cost. Instead an internal
  `.Call` resolves the accessor through
  `R_GetCCallable("zufuzz", "zufuzz_counter_region")` — the exact path the
  companion uses — and reports the region it sees. That exercises the
  registration, which is the part that can break.

## Stage 2 — Instrumentation planning

**Depends on:** Stage 1
**Status:** [x] done

Pure-R planning pass; modifies nothing.

Work:

- Walk function entry, block statements, `if` outcomes, loop-body entry;
  descend per design §5; identify comparison-call sites in `if`/`while`
  conditions and in supported statement positions.
- Dense site IDs from (binding name, AST position) in deterministic order.
  Dense ids are also what makes the AFL edge map collision-free below 64 K
  sites.
- Selection resolution: `pkg::fn`, `pkg:::fn`, local names, package-wide with
  S3 table entries, `exclude`; report primitives, missing bindings, duplicates,
  unsupported constructs.
- `instrument_package(recursive = TRUE)` over `Imports`/`Depends`, and
  `instrument_all(include_base = FALSE)` over loaded namespaces. `zufuzz` is
  excluded unconditionally in both — a test must assert that no zufuzz binding
  is ever selected, since instrumenting the provider or the worker loop would
  feed engine execution back as target coverage.
- Manifest digest over instrumentation version, selections, and body digests.

Complete when exact site maps are asserted for empty functions, nested
branches, loops, assignments, quoted code, comparison sites, and unsupported
constructs; the digest is stable across sessions; `instrument_package()` on a
real small CRAN package plans without error and reports its skips;
`instrument_all()` never selects a `zufuzz` binding; `recursive = TRUE`
resolves a dependency graph without cycles or duplicates.

Settled during implementation:

- **A site's address is a path string**, `"2.3"` meaning `body[[2]][[3]]`,
  `""` the body itself. Stage 3 converts it back with `path_indices()`. A
  string is what makes an expected site map readable in a test, and asserting
  the whole map rather than a count is the point: a rule that moves a probe
  one node is a different instrumentation, and the digest says so.
- **Nested function literals are reported, not instrumented.** Rewriting
  inside one would change what `substitute()` sees of the argument it is
  usually passed as. But the walk still *reads* call arguments looking for
  them, so a closure-heavy package gets thin coverage it can explain rather
  than thin coverage it cannot. This is the Gate B "closure-heavy" case, and
  the report is what will make it diagnosable.
- **A comparison is a site only when it can be decided statically.** `switch`
  qualifies in its string form, `grepl`/`regexpr` only with a literal
  `fixed = TRUE`. A false negative costs some feedback; a false positive
  would rewrite a call that means something else.

## Stage 3 — Transformation, binding replacement, `coverage_out`

**Depends on:** Stage 2
**Status:** [x] done

Work:

- Rewrite bodies from the plan with probes as `.Call(<NativeSymbolInfo>, id)`.
- Preserve formals, environment, attributes, visibility, invisible `NULL` from
  `if` without `else`, `return`/`break`/`next`, `on.exit`, laziness.
- Replace namespace bindings and S3 table entries, handling locked bindings;
  no-op under `ZUFUZZ_NO_INSTRUMENT=1`.
- `instrumentation_report()` and the startup summary.
- `coverage_out` as a run-once feature: run a set of inputs in `none` mode and
  write the hit set against the site map in a `covr`-compatible shape. This
  is engine-free and runs inside `R CMD check`.
- JIT: rely on R's recompilation; record `enableJIT` level.

Complete when original/transformed fixtures agree on value, visibility, side
effects, lazy args, errors, and control transfers (including byte-compiled
originals and S3 methods called through the generic); aliases captured before
instrumentation are reported as uninstrumented; `coverage_out` over a fixed
corpus names exactly the sites a deterministic fixture reaches, on all three
platforms.

Found by building it, and worth not rediscovering:

- **Never rebuild an assignment with `out[[3L]] <- rhs`.** Assigning `NULL`
  into a call *removes* that element, so `x <- NULL` silently becomes a
  one-argument `` `<-`(x) `` that deparses identically and fails only when
  evaluated. `x <- NULL` is ordinary R; the bug surfaced on
  `testthat:::o_apply`, whose first line it is. Calls are rebuilt with
  `as.call(list(...))`, which keeps a `NULL` element as an element, and there
  is a regression test asserting arity rather than deparse.
- **The planner/transformer cross-check earns its keep.** `transform_function()`
  compares the sites it emitted against the plan's and refuses if they differ.
  It caught a wiring bug immediately — sites read from `out$sites` instead of
  `out$st$sites` — that would otherwise have produced a site map describing
  coverage the target never had.
- **The undo record is written per binding, not at the end.** A failure
  part-way through a package must still be reversible; assembling the record
  and storing it after the loop leaves the session permanently
  half-instrumented.
- **`instrument_all()` is not applied inside the test process.** It would
  rewrite testthat, rlang and pkgload while they are on the call stack. The
  criterion is about what is *selected*, so that is what the test asserts.

## Stage 4 — `fuzz()` run-once mode, sidecars, fingerprints, `replay()`

**Depends on:** Stage 3
**Status:** [x] done

Work:

- `fuzz(test_one_input, engine =)`: validate; resolve the engine per design
  §3; refuse campaigns when `interactive()`; run-once mode over positional
  files and directories with `before_each`, `rng_seed`, `gc_torture`
  (restored on exit), and `coverage_out`. Run-once never kills the process.
- Escaped-error handling shared by every mode: `==zufuzz==` diagnostic,
  bounded traceback, fingerprint (kind, classes, message, normalized call),
  sidecar JSON per design §8 with SHA-1 names from `digest`, artifact copy of
  the input. `ZUFUZZ_EXPECT_FINGERPRINT` gate: mismatching errors are treated
  as normal.
- Nested-`fuzz()` detection; interactive refusal message.
- `replay(path, input)`: `Rscript path input` in a fresh process with
  `ZUFUZZ_NO_INSTRUMENT=1` — run-once mode, no engine — with structured
  outcome, fingerprint, and environment comparison against the sidecar;
  `instrument = TRUE` variant.

Complete when a sidecar validates against its schema and names the artifact
that exists on disk; the fingerprint is byte-identical across two processes;
the gate makes a two-error fixture record only the expected one; `rng_seed`
makes a `sample()`-dependent fixture deterministic; a PROTECT-bug fixture
crashes under `gc_torture = TRUE` and not without it (subprocess test); a
deterministic error artifact replays with the same fingerprint; a normal input
reports `normal`; a history-dependent fixture is reported as not confirmed;
all of it on Windows too.

Settled, and one criterion deliberately deferred:

- **A fingerprint must not depend on the input.** The originating call usually
  carries the offending value, so keeping it verbatim would make every input
  its own finding and nothing would ever match anything -- no confirmation, no
  gated minimization. The call is normalised to `function/arity`
  (`parse(text = x)` becomes `parse/1`). It does still distinguish the same
  `stop()` raised from different functions, which is correct and caught a test
  of mine that assumed otherwise.
- **A traceback starts at the target.** `sys.calls()` in the handler returns
  the whole stack, so twenty frames of testthat or an IDE would bury the one
  frame that matters. `invoke_target()` records the stack depth on entry and
  drops everything above it.
- **`processx` arrives here, not at Stage 5.** `replay()` needs a genuinely
  fresh process; that is its first use.
- **`ZUFUZZ_ARTIFACT_DIR`** lets a parent process decide where a harness
  writes its findings, without the harness script knowing. `replay()` uses it
  to read the child's sidecar rather than parsing the child's stderr -- a
  harness may print anything, but a sidecar has a schema.
- **Subprocess tests need an installed zufuzz.** They skip under
  `devtools::test()` (pkgload's copy is invisible to a child) and run under
  `R CMD check`, which is what CI gates on. A local `devtools::check()` is
  therefore the only way to exercise them.
- **Deferred: the PROTECT-bug fixture.** Proving `gc_torture = TRUE` makes a
  missing `PROTECT` crash needs deliberately memory-unsafe native code, which
  must not ship in the CRAN package. What zufuzz owns -- enabling torture
  around the call and restoring it afterwards, including on error -- is tested
  here; the crash itself moves to Stage 10, where the Docker image already
  carries native fixtures that misbehave on purpose.

## Stage 5 — Launcher, `engines()`, `zufuzz_result`, `fuzz_function()`

**Depends on:** Stage 4
**Status:** [x] done

Work:

- `engines()` / `engine_available()`: the search order from design §3
  (option, env var, companion namespace, `Sys.which`), what was found where,
  and the install hint for what was not. On Windows: reports no campaign
  engine and points at WSL.
- `fuzz_file()` via `processx` with `--vanilla`, `R_NO_SEGV_HANDLER=1`, env
  passthrough, `time_limit`/`runs` mapping per engine, log capture,
  **artifact-directory classification** with the exit code as corroboration,
  sidecar-from-log for native/timeout/oom findings, `stop_reason`, `print()`
  method, interrupt handling that kills the child, `coverage = TRUE` running
  `coverage_out` over the final corpus.
- `tests/fixtures/fake-engine.R`: a supervisor test double that writes
  artifacts and exit codes on cue, so every `stop_reason` is exercised inside
  `R CMD check` with no engine.
- `fuzz_function()`: resolve `fn` by namespace name or serialize it, validate
  `expect` (reject generic classes), generate the harness with the `input`
  adapter and `instrument_package()` call, run through `fuzz_file()`, report
  the harness path.

Complete when each `stop_reason` is produced by the fake engine; interrupting
the launcher leaves no child; results from quiet and verbose runs are
identical; a missing package in the harness is `infrastructure`, not
`finding`; running on a machine with no engine is `infrastructure` with a
message naming `engines()`; `fuzz_function()` over a fixture package's parser
with `expect` set finds a planted non-expected error under the fake engine; a
closure that references a global helper yields `infrastructure` naming the
missing object; `expect = "error"` is rejected up front.

## Stage 6 — AFL++ worker protocol

**Depends on:** Stage 5
**Status:** [x] done — verified green by the afl-engine CI job

Modelled on python-afl's `afl.pyx` (235 lines) and its 22-line launcher.

Work:

- `protocol_afl.c`: `shmat` of `__AFL_SHM_ID`; fork server on fds 198/199
  (hello, go, fork, pid, wait, status); `next_input` reading stdin or the `@@`
  file; persistent-mode counter. Leaf routines; nothing evaluates R.
- `fuzz()` under `engine = "afl"` (or `auto` with `__AFL_SHM_ID` set):
  attach after instrumentation, switch the sink to `afl`, then the R-level
  `repeat` loop from design §4. Escaped error → sidecar → `tools::pskill(SIGABRT)`.
- `fuzz_file(engine = "afl")`: `afl-fuzz -i -o -t -x -m … -- Rscript --vanilla
  harness.R`, `AFL_SKIP_BIN_CHECK=1`, `-V`/`-E` for `time_limit`/`runs`,
  `-M`/`-S` for `jobs`; import `crashes/`/`hangs/` into `.zufuzz/artifacts/`
  under `crash-`/`timeout-` names; AFL's directory kept verbatim.
- `afl-cmin` and `afl-tmin` thin wrappers (used by Stage 7).
- CI: one Ubuntu job installs `afl++` from apt; all AFL tests are
  `skip_if_not(engine_available("afl"))`.

Fixtures (subprocess, `fuzz/fixtures/`): always-passes; errors on prefix
`"zf"`; C routine that dereferences NULL; R `repeat {}`; C busy loop that
never calls `R_CheckUserInterrupt`.

Complete when, under `afl-fuzz` on the Ubuntu job: the error fixture yields an
imported `crash-<sha1>` with the exact bytes and a sidecar written by the
child; the NULL-dereference fixture yields a crash (proving `R_NO_SEGV_HANDLER`
and `pskill` both reach the supervisor); both hang fixtures yield `hangs/`
entries imported as `timeout-`; the nested-prefix fixture is solved with a
fixed `-s` seed inside a fixed `-E` budget and not by an all-zero bitmap in
that budget; `-M/-S` runs two workers; the fork server survives a harness that
loads three packages before `fuzz()`; the persistent loop runs 10 000 inputs
without growth in RSS beyond the supervisor's own reporting.

Scope and verification, decided here:

- **Deferred fork server, no persistent mode.** Persistent mode saves one
  `fork()` per input but doubles the protocol state machine, and for an R
  target the fork is not the expensive part -- R startup is, and the deferred
  server already pays that once. Stage 12's benchmarks are what should decide
  whether it earns the complexity, not a guess now.
- **The shm attach handles both flavours.** `__AFL_SHM_ID` carries a System V
  segment id on most Linux builds and a POSIX shared-memory *name* on builds
  compiled with `USEMMAP`, which is the default on macOS. Trying the integer
  form and falling back to `shm_open()` is how one binary copes with both.
- **`SIGABRT`, written as 6.** `tools` exports SIGKILL and SIGTERM but not
  SIGABRT. The choice matters: SIGKILL is what AFL sends a child that overran
  its timeout, so a self-inflicted SIGKILL would be filed as a hang; SIGUSR1
  (python-afl's default) hits R's own handler, which saves a workspace and
  exits cleanly, which AFL reads as "this input was fine". R installs no
  SIGABRT handler and AFL counts any signal death as a crash.
- **`engine = "afl"` with no supervisor is an error, not a silent no-op.**
  Without `__AFL_SHM_ID` the handshake fails on its first write and the
  harness would return having done nothing -- a harness that appears to work
  and tests nothing.
- **The campaign test must not depend on the fuzzer getting lucky.** The
  first version seeded `"aa"` and asked AFL to find a nested `"zf"` prefix in
  45 seconds. It passed once and failed once -- a stochastic test, which the
  working rules above forbid, because a red build then means nothing. AFL++
  also skips its deterministic mutation stage by default, so "reachable by a
  byte increment" is not the guarantee it appears to be. The test now seeds
  one byte from the crash with AFL's RNG fixed, and asserts what it is
  actually for: the worker speaks the protocol, a crash is detected as a
  crash, and the artifact is imported with a sidecar. Whether guided search
  beats unguided is Gate C's question, measured over many seeds in Stage 12.
- **This stage cannot be verified on a developer machine without AFL++.** The
  tests split: command-line construction, flag mapping, artifact import,
  attach failure and handshake refusal run everywhere; the campaign tests are
  `skip_if_not(engine_available("afl"))` and execute only in the new
  `afl-engine` CI job. A protocol cannot be verified against a mock of
  itself.

## Stage 7 — `minimize()`

**Depends on:** Stage 6
**Status:** [x] done

Work: the gated R-side reducer (delta debugging over bytes, each candidate
confirmed by `replay()` with `ZUFUZZ_EXPECT_FINGERPRINT`); refuse unconfirmed,
timeout, and truncated-fingerprint findings; `accelerate = TRUE` runs
`afl-tmin` first when AFL++ is available (and `-minimize_crash=1` once the
companion exists), then finishes with the gated reducer; reconfirm the output;
report sizes and status. (2026-12-09: the `-minimize_crash` accelerator was
wired in for companion Stage E2, ahead of `afl-tmin`; design §9.)

Complete when a reducible fixture shrinks and reconfirms with no engine, on
Windows; a fixture whose smaller variants raise a *different* error does not
shrink past that point; the original artifact is byte-identical afterwards;
`runs < 3` is rejected; the accelerated path yields a result the gated
reducer accepts unchanged.

Settled here:

- **The accelerator runs *under* the gate, not beside it.** `afl-tmin` only
  knows "did the child die", so left alone it will walk from the bug being
  minimized into a smaller different one and report success.
  `ZUFUZZ_EXPECT_FINGERPRINT` makes the child treat any other error as a
  normal run, and whatever `afl-tmin` produces is then re-checked and
  finished by the R reducer. A wrong answer from the accelerator costs time,
  never correctness.
- **`runs` is a process budget, not an iteration count.** Every candidate is
  a fresh `Rscript`, so the budget is the only real cost control; it is
  decremented by the confirmation and reconfirmation runs too, because those
  are processes as well.
- **Refusals are results, not errors.** No sidecar, no fingerprint, a
  timeout, or a finding that no longer reproduces each come back as a
  `zufuzz_minimize` carrying the reason. Minimizing any of them would produce
  a confident answer about nothing.

## Stage 8 — FuzzedDataProvider and R object generation

**Depends on:** Stage 0 · **parallel** with Stages 1–7
**Status:** [x] done

Work: `src/fdp.c` cursor and every method from design §11; `R/fdp.R` object;
written consumption spec in the roxygen docs; property tests that consumed
lengths never exceed remaining bytes.

Then the R object generator from the same section: `r_object()` spec,
`$consume_object()`, assembly for `strict` and `nasty` levels (including `NA`
of every type, encoding marks, and both ALTREP and materialized forms), and the
interactive surface `draw()` / `as_seed()` / `object_from()`. `draw(seed =)`
expands through an internal PRNG and must not touch `.Random.seed`. The
`adversarial` level is out of 0.1.

Complete when every method is tested on empty input, one byte, exhausted
state, and boundary ranges; results match the written spec byte for byte on
hand-constructed inputs; `consume_string` never errors on any byte sequence;
integers never produce `NA`; the same bytes yield an `identical()` object in a
fresh session; `draw()` leaves `.Random.seed` untouched; `as_seed()` output
reloads to the same object; `object_from()` on a crash artifact reproduces the
failing object; generation never errors for any byte sequence at `strict` or
`nasty`; `draw()` and `fdp$consume_object()` return `identical()` objects for
the same bytes (one implementation, two front doors — design §15); the whole
surface works with no engine installed and on Windows.

## Gate B — Trustworthy R feedback

**Depends on:** Stages 6, 8; companion E1
**Status:** [x] passed, with a named deviation (2026-12-10) — the engine
half is recorded below; AFL++'s guided-vs-unguided comparison moved to
Stage 12 and Gate C

Evidence so far, from `bench/gate-b-packages.R` (one package per process, on
macOS, R 4.6.1):

| package | style | functions | sites | topics | unstable | mismatches |
| --- | --- | --- | --- | --- | --- | --- |
| digest | thin `.Call` wrapper | 86 | 547 | 7 | 0 | **0** |
| withr | closure-heavy, pure R | 140 | 1004 | 28 | 3 | **0** |
| glue | native + NSE | 54 | 363 | 10 | 0 | **0** |
| vctrs | S3-heavy, 366 methods | 1415 | 5630 | 99 | 1 | **0** |

Zero behavioural differences across 1695 instrumented functions and 7544
sites, over 144 documented examples of code written by people who had never
heard of zufuzz. The unit tests prove each transformation rule on fixtures
built to exercise it; this proves the whole thing on real code.

Two things about the method, both learned by getting them wrong first:

- **The control arm is not optional.** Without it, four topics looked like
  instrumentation had changed the package -- `with_tempfile`, `with_libpaths`,
  `with_timezone` and one in vctrs. All four print a path, a timezone or a
  temporary file name and differ between two *identical* uninstrumented runs.
  The script now runs the examples twice before instrumenting and compares
  only the topics that were reproducible to begin with. Reporting those four
  as breakage would have been a false and expensive claim.
- **The timings in that script do not measure probe overhead**, and must not
  be quoted as if they did. The first run pays JIT compilation and lazy
  loading, so the instrumented run often looks *faster*. Gate B's overhead
  criterion belongs to Stage 12, with repetition and a warm baseline.

Still outstanding for a full pass: all Stage 2-6 tests under **both** engines,
the nested-prefix fixture solved by each with a fixed seed and budget and by
neither unguided baseline, and published probe overhead. All three need the
companion engine package, which does not exist yet.

**Engine half (2026-12-10, opening Stage 9).** Recorded from evidence the
stages already produce, not from a new run:

- *Stage 2–6 tests under both engines.* The AFL++ leg runs the whole suite
  with AFL++ installed on Ubuntu (`test-afl.R` and the engine-dependent
  tests of Stages 2–6); the companion's suite runs the bridge, the gate and
  the per-input controls on Ubuntu, macOS and under ASan (companion E1, E2,
  Gate A, E5).
- *The nested-prefix fixture.* Under the companion, a four-byte nested
  prefix (`harness-nested.R`, coverage only, no comparison hints) is solved
  at `-seed=1 -runs=200000` and is not solved by the uninstrumented
  baseline at the same budget (the companion's `test-compare.R`). On macOS
  it was solved at 26 217 executions with seed 1, and between 38 933 and
  about 65 000 with seeds 2 to 5.
- *Probe overhead.* Measured and published in Stage 12 (3.9x worst case,
  about 270 ns a probe), and remeasured for comparison sites in Stage 9.
- *Three real packages.* The table above.

**Deviation (2026-12-10).** The nested prefix is solved by the companion
and not by its baseline; AFL++ is not run against an unguided baseline
here. AFL++ is a supervisor this repository does not ship, its campaigns
cannot be run on the development machine, and a fixed-seed AFL++ campaign
measures AFL++'s scheduler as much as zufuzz's feedback; the claim that
belongs to zufuzz, that the AFL map is written correctly, is Stage 5's and
Stage 13's tests. The AFL++ arm, guided against unguided over at least 30
seeds, is Stage 12's work and a Gate C condition.

Pass when all Stage 2–6 tests pass on Linux and macOS under **both** engines
(AFL++ on the Ubuntu job; the companion on Ubuntu and macOS); the
nested-prefix fixture is solved by each engine with fixed seed and budget and
by neither unguided baseline; probe overhead on the branch-heavy benchmark is
measured and published (not necessarily small); and `instrument_package()`
succeeds on three real packages of different styles (S3-heavy, closure-heavy,
thin `.Call` wrapper) with their own test suites still passing under
instrumentation. If semantic differences appear, narrow the supported subset
before continuing.

## Stage 9 — Comparison tracing (companion engine)

**Issue.** [#26][i26], sub-issue of [v0.1.0][i16].

**CI.** `full — rewrites base comparisons in every instrumented function;
Gate B's differential and the sanitizers must see it.`

**Tests.**

- Wrapper semantics: original and wrapped calls agree on value, visibility,
  conditions and S4 `==` dispatch, the original closure being the reference;
  `test-transform.R`.
- Guidance: the magic-string, `%in%`, `switch` and fixed-`grepl` fixtures
  solved under the companion with fixed `-seed`/`-runs`, and not by the
  baseline; the companion's tests.
- Fingerprints of instrumented and uninstrumented runs match;
  `test-fingerprint.R`.
- The registered region ([#74][i74]): `uninstrument()` while the
  companion holds the region is refused, and ASan reports nothing; companion
  C test and `test-counters.R`.

**Depends on:** Gate B; companion E2
**Status:** [x] done (2026-12-10)

What was built, against the plan below:

- A comparison site is `.Call(<C_zufuzz_cmp>, id, info, quote(<call>),
  environment())`: C evaluates the original call in the caller's frame, so
  no frame is added and S4 and S3 dispatch, `sys.call()`, `substitute()`
  and conditions see what they saw before. "Strip wrapper frames" therefore
  has nothing to strip; what remains is the rewritten call text in the
  call of a condition raised by `if`, `while` or `switch` itself, which
  `unrewrite()` maps back before fingerprinting (design §5).
- Hints are computed in R (`cmp_hint()`) only after a normal return and
  only while an engine has installed a hook, and reach the companion
  through `zufuzz_set_cmp_hook()` (design §6). The companion's forwarding
  is pedrobtz/zufuzz.libfuzzer's Stage 9 pull request.
- `instrument(compare = FALSE)` keeps the Stage 3 probes alone.
- [#74][i74]: `uninstrument()` is refused, with class
  `zufuzz_region_in_use`, while the libFuzzer sink holds the region.

Overhead, from `bench/overhead.R` section 1b (macOS, R 4.6.2, 15
repetitions, median): a comparison site costs about 635 ns an execution
under both the `none` and `afl` sinks (1.85x on a loop of two comparison
sites and little else), against about 280 ns for a coverage probe. Under
`afl` the sites are pure overhead: no hook is installed, and
`test-compare.R` shows `cmp_hint()` is never called.

Work (in `zufuzz`, the rewrite; in the companion, the forwarding):

- Wrappers for `==`, `!=`, `identical`, `%in%`, `startsWith`, `endsWith`,
  string `switch`, fixed `grepl`/`regexpr` that evaluate the original call
  and forward per design §5 through the routines declared in Stage 1. The
  companion supplies the `libfuzzer` bodies (`__sanitizer_weak_hook_memcmp`
  etc., synthetic `pc` per site); `none`/`afl` bodies stay no-ops in 0.1.
- Strip wrapper frames from reported tracebacks and fingerprints.
- Bound table forwarding; skip vectorized operands.

Complete when the magic-string fixture (`x == "zufuzz-secret"`), a `%in%`
fixture, a `switch` fixture, and a fixed-`grepl` fixture are each solved under
the companion with fixed `-seed`/`-runs` and none is solved by the baseline;
an S4 `==` method fixture still dispatches correctly on every engine;
fingerprints of instrumented and uninstrumented runs of the error fixture
match; and the same wrappers under `afl` are measured as pure overhead with no
semantic change.

## Stage 10 — Sanitizer configurations and Docker image

**Issue.** [#27][i27], sub-issue of [v0.1.0][i16].

**CI.** `full — sanitizer configurations are what the stage tests.`

**Tests.**

- In the Docker image, a heap-overflow fixture's replay reproduces the same
  `SUMMARY:` line under the worker path and both companion configurations;
  `docker/verify-image.R`, run by `sanitizer.yaml`'s `docker-image` job
  (`docker/verify-sanitizer-path.R` keeps the worker path on a stock runner).
- Stock R is reported unsanitized, never a silent pass, and a clang R with the
  runtime linked into its executable is reported sanitized (#113);
  `test-sanitizer.R`, and `docker/verify-image.R`'s `status` and `stock`
  parts.
- A bare signal is recorded but not fingerprinted, and `minimize()` refuses
  it; `test-minimize.R`, `test-native-findings.R`, `test-afl.R`.
- A native death under either engine gets a sidecar from the log it died
  with, or from one re-run when the log has no report; the captured image log
  is the oracle for the campaign case; `test-native-findings.R`,
  `test-afl.R`.
- `afl-fuzz` gets `symbolize=0` and `abort_on_error=1`, and nothing else does
  (#101); `test-afl.R`.

**Depends on:** Stage 6; companion E3 for the preload part
**Status:** [x] done (2026-12-23) — verified in the Docker image by
`sanitizer.yaml`'s `docker-image` job

Done, and none of it needed the companion:

- `R/sanitizer.R` reads a report out of a dead process's log and turns it into
  the sidecar fields section 10 asks for: `kind`, category, the `SUMMARY:`
  line, the top frames that are not the sanitizer's own interceptors or R's
  evaluator, the signal, and the options in effect.
- `sanitizer_options()` supplies the documented option sets; `replay()`
  classifies a native death through them; `minimize()` refuses a bare signal
  and a leak report, each with its own reason.
- `sanitizer_status()` answers "is this actually sanitized", and `fuzz_file()`
  warns when sanitizer options are passed to an R that has no runtime loaded.
- `vignette("sanitizers")` documents the recommended worker configuration.

Four things settled during implementation:

- **The fixtures are real clang output, not written from memory**, and that
  caught two mistakes. UBSan's SUMMARY has no ` in <function>` part and a
  trailing space, so the obvious regex -- read off the ASan line -- silently
  drops the location for every UBSan finding. And LeakSanitizer's SUMMARY is
  a sentence, so the generic parse read `8 byte(s) leaked...` as category
  "8". A parser tested only against invented input proves nothing except that
  its author was consistent.
- **A leak report is a configuration fault, not a finding.** zufuzz disables
  LSan deliberately, so a leak means `detect_leaks=0` never arrived. Filing
  it as a defect sends someone after R's own exit behaviour.
- **The fingerprint must survive a different build tree.** The top frame
  carries an absolute path; a container, CI and a reviewer's checkout all
  differ, and keeping the path would report every confirmed reproduction as a
  different bug. Only the basename goes in.
- **`sanitized` is TRUE only when the runtime is mapped into the process.**
  Build flags and `LD_PRELOAD` say what was asked for. Treating either as
  proof is exactly the silent pass the criterion is about, so they are
  reported as evidence and `detectable` is FALSE where `/proc` does not
  exist -- "unknown" rather than a guess in either direction.

- **The unit tests could not have found the fingerprinting bug.** They parse
  captured logs, which proves zufuzz reads what a sanitizer writes; they say
  nothing about whether a real sanitized R produces a log of that shape.
  `docker/verify-sanitizer-path.R` closes that: it builds a package with one
  heap overflow behind a magic prefix, runs a control input that must
  survive, provokes the defect, and asserts what zufuzz makes of the result.
  On its first passing run it reported frame 1 as
  `memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29` -- glibc's
  inline fortified wrapper, which appears before the caller that got the
  length wrong and is byte identical for every `memcpy` overflow in every
  package. **The fingerprint was being built on it**, so two unrelated
  overflows would have been filed as one bug. No hand-written fixture would
  have shown this.
- **"Somewhere in the list" is not an assertion about the top of the list.**
  The check that let it through looked for the fixture's function anywhere in
  the frames, and passed while frame 1 was the wrapper. This is the same
  shape as the `--vanilla` repository assertion and the ASan runtime chosen by
  path rather than by loading it: each checked something *adjacent* to the
  mechanism. Exercise the mechanism, then look at what it produced.

**2026-12-10 (companion E3):** the image now waits for companion E3 to
merge, and its completion also closes E3's first exit criterion, which E3
moved here: the companion's preload object is installed from its `main`,
never a branch, so the image is built after E3. E3 shows Configuration B
with quick-tier evidence in the companion's own CI (stock Ubuntu R, the
preload ahead of the ASan runtime, a clang `-fsanitize=address,fuzzer-no-link`
target: native counters registered, a heap overflow found, its replay's
`SUMMARY:` line the same). zufuzz's part of E3 landed first: `fuzz_file(env
=)` judges a preloaded child, and passes `LD_PRELOAD` on as
`DYLD_INSERT_LIBRARIES` on macOS (design §10). What the image must still show
here: the worker path and **both** companion configurations in it,
Configuration A on the clang-built R being detection only (§10,
corrected 2026-12-10), sidecars from sanitizer logs on both engines, and the
`use_sigaltstack=0` question.

**Done 2026-12-23 ([#121][i121]).** `docker/Dockerfile` builds the image on
`rocker/r-devel-ubsan-clang` pinned by digest, with AFL++ v5.03c from source,
the companion from `main` at a recorded commit, and the fixture three ways;
`docker/verify-image.R` holds the evidence, part by part. In it the worker
path, Configuration A and Configuration B each find the fixture's heap
overflow, and each replay's `SUMMARY:` line equals the campaign's. Stock R
warns that it is unsanitized and records the overflow as a bare SIGABRT,
which `minimize()` refuses. Native deaths get sidecars from their logs under
both engines (sidecar schema 3, a `sanitizer` field), and `replay()` applies
the options a finding was recorded with. The `use_sigaltstack=0` question is
answered in design §10: not needed, because with it a stack overflow becomes
a bare SIGSEGV with no report, under the worker path and in the companion.

**Deviations (2026-12-23).** None changes scope or the API.

- *The companion is built for RD with ASan only.* Its vendored libFuzzer
  trips UBSan under RD's flags (zufuzz.libfuzzer#34), so the image builds it
  with `-fsanitize=address`; R and the target keep UBSan.
- *The companion's stack overflow leaves no artifact* (zufuzz.libfuzzer#35).
  The image observes it and asserts only that `use_sigaltstack=0` gives no
  report; the exit criterion is the heap overflow, which every path finds.
- *`minimize()` refuses a finding with a sanitizer report too*, not only a
  bare signal: the reducer confirms candidates by an R error's fingerprint.
  Shrinking them, gated by the report's fingerprint, is #119.
- *On stock R the overflow is glibc's abort.* The fixture is built as Debian
  builds packages, with `_FORTIFY_SOURCE`, so the stock run gives a bare
  SIGABRT; the criterion's "reported unsanitized" and "recorded, not
  fingerprinted" both hold on it.
- *Engines shorten seeds by R's branches.* Where native code is not in the
  map (the worker path, Configuration A), AFL++'s trimming and libFuzzer's
  input reduction cut the fixture's prefix out of the seed; the image runs
  them with `AFL_DISABLE_TRIM=1` and `-reduce_inputs=0`.
- *Two filed defects are fixed here*: a clang R with the runtime linked into
  its executable read as unsanitized (#113), and `afl-fuzz` refused
  `sanitizer_options()` (#101).

Work (design §10 is the reference):

- **Worker path first**: document and test running `afl-fuzz` over a
  sanitized R build (`rocker/r-devel-san`, `rocker/r-devel-ubsan-clang`)
  with the `ASAN_OPTIONS`/`UBSAN_OPTIONS` from §10 — no preload, no
  companion. This is the recommended sanitized configuration.
- `docker/Dockerfile` on `rocker/r-devel-ubsan-clang` carrying zufuzz, AFL++,
  the companion and its preload object, and the native fixture package.
- Sidecars derived from sanitizer logs: `kind`, the `SUMMARY:` line, top
  non-R frames, exit code/signal, options in effect — on both engines.
- Companion path: Configuration B with `preload_path()` and the startup
  check on libFuzzer's `Loaded N modules (M inline 8-bit counters)` line;
  test whether `use_sigaltstack=0` is still needed under `R_NO_SEGV_HANDLER=1`.

Complete when, in the Docker image, a heap-overflow fixture built with
`-fsanitize=address` yields a `crash-` artifact whose replay reproduces the
same `SUMMARY:` line under the worker path and under both companion
configurations; the same run on stock R is reported as unsanitized rather
than silently passing; a bare signal with no sanitizer report is recorded but
not fingerprinted, and `minimize()` refuses it.

## Stage 11 — Documentation, CRAN preparation, CI smoke workflow

**Issue.** [#28][i28], sub-issue of [v0.1.0][i16].

**CI.** `quick`.

**Tests.**

- README and vignettes build from a clean install with no engine; the
  pkgdown workflow.
- README and vignettes call only exported functions, the namespace's
  exports being the reference; `test-docs.R`.
- The smoke campaign fails when the campaign never started, rather than
  passing, under AFL++ and under the companion, and when its finding came
  from another engine than the one asked for; `fuzz-smoke.yaml`.

**Depends on:** Stages 7–10
**Status:** [x] done (2026-12-24)

**Amended 2026-12-23: the CRAN-only parts are dropped.** 0.1.0 goes to
r-universe from `main` (the portfolio's `r-universe-plan.md`), so this stage
no longer covers the CRAN submission, the `0.1.0` tag, the GitHub release
or the `.9000` bump; those come from `pkg-submit` and `cran-release.yaml`
if zufuzz is ever submitted. The pkgdown URL's 404 and the
incoming-feasibility note are submission-time items and leave the
criteria with them. `Authors@R` is real (Pedro Baltazar, `aut`, `cre`,
`cph`), so that blocker is gone. What remains: the smoke campaign under
the companion as well as AFL++, README and vignettes checked against what
Stages 9 and 10 built, and the criteria below on the r-actions legs.

The checklist, as it actually stands:

| item | state |
| --- | --- |
| `R CMD check --as-cran`, six CI platforms, no engine installed | passes: 0 errors, 0 warnings |
| notes | two, both documented in `cran-comments.md` |
| `urlchecker::url_check()` | one 404: the pkgdown URL, which is unpublished until release |
| `spelling::spell_check_package()` | clean, against `inst/WORDLIST` (40 domain terms) |
| tests and examples write only under `tempdir()` | verified: the suite leaves the repository byte-identical |
| `R CMD check` never starts a campaign | the smoke campaign lives in its own workflow |
| `pkgdown::check_pkgdown()` | clean |
| real `Authors@R` | done: Pedro Baltazar, `aut`, `cre`, `cph` |

`urlchecker` and `spelling` are release-time checks run from the command
line, not per-push tests: a spelling test that varies with the runner's
hunspell dictionary would be exactly the kind of nondeterminism the testing
rules forbid. `inst/WORDLIST` is what keeps that check meaningful between
runs.

Work: reference docs for every export; README with the harness, the three
ways to run it (`Rscript` under the companion, `afl-fuzz`, `fuzz_file()`),
`engines()`, replay and minimize; a getting-started vignette covering expected
rejection, instrumentation scope and its holes, reproducibility levels,
choosing an engine, and sanitizer setup; a "Windows" section that says
exactly what works and what needs WSL; `_pkgdown.yml`; `cran-comments.md`;
`fuzz-smoke.yaml` running `fuzz_file()` with fixed seed and budget on the toy
harness under AFL++ and under the companion, uploading `.zufuzz/` on failure.
Then the CRAN checklist: `R CMD check --as-cran` on all platforms and
R-devel, `urlchecker`, spelling, no examples or tests writing outside
`tempdir()`, no engine required anywhere in check.

Complete when `pkgdown::check_pkgdown()` passes, README and vignette run from
a clean install with no engine, `R CMD check --as-cran` has no errors,
warnings, or NOTEs on any platform, and `R CMD check` does not start a campaign.

**Amended: "no NOTEs" is not achievable, and pretending otherwise would mean
hiding things from a reviewer.** Two remain and both are correct:

- `unlockBinding` in `R/instrument.R`. Replacing a binding in a locked
  namespace is what an instrumentation package does; covr and mockery carry
  the same note. Routing it through `get("unlockBinding", baseenv())` would
  make it vanish, but that note exists to tell a reviewer the package does
  binding surgery, and it does.
- `checking CRAN incoming feasibility`, reporting a new submission, the
  development version number, and the pkgdown URL 404ing because the site is
  not published yet. All three resolve at release.

Both are explained in `cran-comments.md`. The criterion is therefore "no
errors, no warnings, and only notes that are documented and justified".

The campaign that `R CMD check` must never start lives in
`.github/workflows/fuzz-smoke.yaml` instead: a bounded, seeded run over
`inst/smoke/harness.R` under AFL++, which fails loudly if the campaign never
started rather than passing quietly -- the failure mode that otherwise looks
exactly like a clean run.

**Done 2026-12-24 ([#122][i122]).** What the amendment left:

- *The smoke campaign under the companion.* `fuzz-smoke.yaml`'s
  `smoke-libfuzzer` job builds the companion at the commit
  `docker/Dockerfile` records and runs `inst/smoke/run-smoke.R libfuzzer`:
  the same harness, `ZUFUZZ_SMOKE_ENGINE=libfuzzer`, `-seed=1`,
  `-runs=100000`. Ubuntu on every pull request; macOS, the companion's
  other platform, in the full profile only (`ci.md`). Both arms now also
  fail when the finding's sidecar names another engine: a harness that fell
  back to run-once on a seed that already reaches the defect would pass the
  older checks.
- *README and vignettes against Stages 9 and 10.* Both now say how to run
  a harness under the companion and what comparison tracing does there.
  `vignette("sanitizers")` called `sanitizer_options()` and
  `sanitizer_status()`, which Stage 10 kept internal, so every example that
  used them failed for a reader; `eval = FALSE` hid it from the build.
  `test-docs.R` now holds every R block of the README and vignettes to the
  namespace's exports. The Getting started vignette's sanitizer line lacked
  `symbolize=0`, which `afl-fuzz` requires (#101); it now points at the
  sanitizers vignette, and the README's bare `afl-fuzz` line gains the
  `AFL_SKIP_BIN_CHECK=1` the launcher sets.
- *The criteria on the r-actions legs.* The quick profile's R CMD check,
  pkgdown and the smoke jobs on this stage's pull request.

Deviations (2026-12-24), neither changing scope or the API:

- *The companion smoke runs through `fuzz_file(engine = "none")`.*
  `fuzz_file()` cannot launch `"libfuzzer"`, and `engines()` reports it
  unavailable, because zufuzz does not name the companion before declaring
  it (design §4); the harness's own `fuzz()` hands the process over, as in
  the Docker image. Declaring it in `Suggests`, which design §4 placed in
  this stage, waits until the companion is installable from a repository.
- *Exporting `sanitizer_options()` and `sanitizer_status()`* is a public
  API change, so the vignette was made true without them; whether to
  export them stays open in [#120][i120].

## Stage 12 — Benchmarks

**Issue.** [#29][i29], sub-issue of [v0.1.0][i16].

**CI.** `quick`: benchmarks run from `bench/`, not in CI.

**Tests.**

- Results reproduce from repository scripts: a second run of each script
  gives the published numbers within the stated spread.

**Depends on:** Stage 11
**Status:** [x] results recorded (2026-12-24). Guided against unguided
reproduces under both engines; the per-execution rates do not reproduce
within the stated spread across runners (below)

Overhead, from `bench/overhead.R` (macOS, R 4.5.2, x86_64, 15 repetitions,
median):

| measurement | plain | instrumented | ratio | per unit |
| --- | --- | --- | --- | --- |
| probe, branch-heavy | 0.079 s | 0.308 s | **3.90x** | ~254 ns per probe execution |
| provider | — | 0.341 s | — | ~17 µs per input |
| object generation | — | 0.441 s | — | ~220 µs per object |

This is the probe overhead Gate B asks to be measured and published. 3.9x is
the **worst case**: branch-heavy code where nearly every statement is a probe
site, and the probe is a `.Call` per branch. Straight-line code pays
proportionally less, and any target doing real work per input pays less again.
Published as it is rather than tuned, because the roadmap asks for it measured
and "not necessarily small".

Three things the script gets right that a naive timing does not, each because
an earlier version got it wrong:

- **Warm up before timing.** R's JIT compiles a closure after a few calls, so
  a cold instrumented run against a warm plain one measures the JIT. That is
  exactly how `bench/gate-b-packages.R` came to show instrumented code as
  *faster*, and why its timings must not be quoted as overhead.
- **Clear the clock.** `proc.time()` resolves to about a millisecond; the
  first version timed 5 ms workloads and reported confident numbers derived
  from noise. Workloads are now sized so every reported measurement is
  hundreds of milliseconds, and anything still too fast prints "too fast to
  time reliably" instead of a number.
- **A ratio only where both sides do the same work.** The provider row
  compares "build a provider and consume two values" against "slice a vector".
  Printing 12x there invited precisely the wrong conclusion, so non-comparable
  rows report absolute cost only.

**Guided against unguided, per-execution cost and RSS (2026-12-24).**
Dispatched `bench.yaml` runs
[51576845141](https://github.com/pedrobtz/zufuzz/actions/runs/51576845141)
and [51576830928](https://github.com/pedrobtz/zufuzz/actions/runs/51576830928)
on `352e25e`, the head of pull request [#123][i123]. Their
CSVs, manifests, metrics and analyses are in `bench/results/`, the logs in
the runs' `bench-*` artifacts.

- **Guided against unguided** (`bench/guided.R` on
  `bench/harnesses/nested.R`, a four-byte nested prefix from the seed
  `aaaa`): 30 predeclared seeds per arm and engine, each campaign to its
  first finding or the wall-time budget, the equal-execution verdict read
  at the execution budget from the same run (`bench/config.R` says why
  that is the run `-runs`/`-E` would have made). Medians are over all 30
  campaigns, an unsolved one counted as never; run 51576845141 first,
  51576830928 in brackets:

  <!-- markdownlint-disable MD013 -->
  | engine | budget | arm | solved within executions | solved within wall time | median executions to solve | median seconds to solve | exec/s |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | libFuzzer | 200,000 executions, 60 s | guided | 29 (29) | 30 (30) | 60,820.5 (60,820.5) | 7.2 (8.2) | 7,120 (6,990) |
  | libFuzzer | 200,000 executions, 60 s | unguided | 0 (0) | 0 (0) | never | never | 35,700 (34,100) |
  | AFL++ | 15,000 executions, 900 s | guided | 21 (22) | 25 (23) | 9,275 (9,275) | 396 (458) | 23.7 (21.0) |
  | AFL++ | 15,000 executions, 900 s | unguided | 0 (0) | 0 (0) | never | never | 281 (294) |
  <!-- markdownlint-enable MD013 -->

  An unguided libFuzzer campaign made between 1.55 and 3.67 million
  executions in its 60 s, an unguided AFL++ one between 210,000 and
  460,000 in its 900 s; none solved. Per engine, guided against unguided:
  A12 on seconds to solve 1.0 (1.0) under libFuzzer and 0.92 (0.88) under
  AFL++, one-sided Fisher p on the solved counts below 10^-8 in every
  cell. The median executions to solve are identical across the runs
  because the engines' decisions depend on the seed, not on the machine;
  only the seconds move. Under AFL++ the guided arm runs at a twelfth to
  a fourteenth of the unguided arm's rate ([#125][i125]) and still wins
  on wall time.

  nested.R is a toy: a 2^-32 target that blind mutation essentially
  never hits. It shows that the feedback steers both engines, not by how
  much guidance helps on real code.
- **Per-execution cost** (`bench/engines.R`, seed 1, 100,000 executions
  under libFuzzer and 10,000 under AFL++; `entry-only` instruments the
  harness's entry alone), executions per second:

  <!-- markdownlint-disable MD013 -->
  | harness | libFuzzer instrumented | libFuzzer entry-only | AFL++ instrumented | AFL++ entry-only |
  | --- | --- | --- | --- | --- |
  | empty | 53,247 (33,380) | — | 370 (231) | — |
  | branchy | 885 (536) | 48,711 (31,026) | 19.9 (17.1) | 22.4 (18.2) |
  | dotcall | 38,686 (23,361) | 39,593 (24,817) | 290 (196) | 25.4 (22.2) |
  | package | 10,100 (6,487) | 27,367 (16,915) | 259 (183) | 240 (167) |
  <!-- markdownlint-enable MD013 -->

  On branch-heavy R under libFuzzer, instrumentation costs about 55x
  (58x), against the 3.9x of the probe row above: most of the cost is
  outside the probes ([#129][i129]). Under AFL++ even the empty harness
  runs about 140 times slower than under libFuzzer: the worker protocol's
  cost, which [#102][i102] put at about 90 ms an execution outside the
  target on zutoml. `dotcall`'s entry-only arm is slower than its
  instrumented one under AFL++, which #129 should also explain.
- **Sustained-run RSS** (`package`, instrumented, 600 s): no growth under
  AFL++ (75 MB throughout), 0.48 MB (0.83 MB) under libFuzzer, after the
  first 60 s.
- **Reproduction.** `Rscript bench/analyse.R --compare=` over the two
  runs (`bench/results/reproduction.md`): 22 of 32 metrics within
  `bench/config.R`'s spread, and the script exits 1. All 16
  guided-against-unguided metrics and both RSS metrics are within it; 10
  of the 14 per-execution rates are not. The runs landed on different
  runners (Intel Xeon Platinum 8573C and AMD EPYC 9V45 against AMD EPYC
  7763 and 9V74, from the manifests), and the second is 36–40% slower on
  every libFuzzer row, the empty harness included. Ratios within a run
  agree (branchy, instrumented against entry-only: 55x and 58x). A rate
  spread that holds across GitHub's runner types is not settled here.

Work per design §14: `bench/` harnesses (empty, branch-heavy R, thin `.Call`,
one real package); probe, provider, and per-execution overhead measured
separately and per engine (in-process vs worker); guided vs unguided with
≥ 30 predeclared seeds, equal `-runs`/`-E` and equal wall time; sustained-run
RSS; publish configuration, raw results, and the analysis script.

Complete when results reproduce from repository scripts.

## Stage 13 — Native correctness: fork server, map and provider

**Issue.** [#84][i84], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 8 · **Parallel:** needs no companion; start here.

**CI.** `full — changes how the forked AFL child exits and the provider's C
range arithmetic; ASan, valgrind and the afl-engine leg must see it.`

**Goal.** The C layer keeps every promise the assurance audit found it
breaking: a forked child leaves its parent's process state alone, the
provider's results are always in range, and the AFL map is the size of the
segment it writes.

**Work.**

- Fix [#39][i39] (a forked child's `quit()` deletes the parent's
  `tempdir()`), [#40][i40] (provider range results and
  `consume_bytes(NA)`), [#47][i47] (wrapping counters reported as
  unreached), [#48][i48] (map size trusted from `AFL_MAP_SIZE`) and
  [#51][i51] (no unload hook).
- A mock AFL supervisor for the tests: a subprocess that speaks the fork
  server's words over a pipe pair and can send short or partial words and
  close early. It observes every word the worker writes and its exit.
- The tests of the assurance gaps these fixes touch, listed below; each
  closes its issue.

**Tests.**

- Child state after fork ([#39][i39], [#69][i69]): an AFL
  campaign whose target writes a `tempfile()` and registers an exit
  finalizer on every input ends in `budget`, and the parent's `tempdir()`
  exists afterwards; in `test-afl.R` (afl-engine leg).
- Provider ranges ([#40][i40]): results at and either side of the
  int32 bounds and at `±DBL_MAX` lie in `[min, max]` and are never NA;
  bounds an integer cannot hold, and an NA count, are classed errors;
  known answers in `test-fdp.R`.
- Provider counts ([#75][i75]): `clamp_count()` at 1e6 - 1, 1e6,
  1e6 + 1; `consume_bytes()` at `remaining - 1`, `remaining`,
  `remaining + 1`; `consume_int(bits)` at 0, 1, 31, 32, 33; known answers
  in `test-fdp.R`.
- Provider pointer ([#70][i70]): `readRDS()` of a serialised provider
  gives the classed "no longer valid" error; a provider built from a
  temporary survives `gc()` under ASan; `test-fdp.R`.
- Map size ([#48][i48], [#77][i77]): sizes 1, 2, 63, 64, 65 and
  65536 through the argument and `AFL_MAP_SIZE`; a variable larger than a
  segment the test creates is refused; `test-counters.R`, `test-afl.R`.
- Sites and region bounds ([#78][i78]): plans of 65535, 65536 and
  65537 sites against a 64 KiB map; probes at ids n - 1, n, n + 1;
  `test-counters.R`.
- Counter region, AFL sink and shared-memory sequences ([#67][i67],
  [#68][i68]): alloc, freeze, attach, thaw, uninstrument and probe in
  out-of-order sequences, asserting the region after each step; `prev == 0`
  in each forked child; one mapping after a double attach
  (`/proc/self/maps`); `test-counters.R`, run under ASan by the sanitizer
  job.
- Reached at 256 hits ([#47][i47]): a branch executed 255, 256 and
  257 times is reported reached by `coverage_out`; `test-coverage.R`.
- Fork-server words ([#79][i79]): the mock supervisor sends 3, 4 and
  5 bytes and closes early; the worker's exit and message are the
  documented ones; `test-afl.R`, in a subprocess.
- AFL input cap ([#80][i80]): inputs of 1e7 - 1, 1e7 and 1e7 + 1
  bytes through stdin and through a file reach the target as the same bytes,
  or the same classed refusal; `test-afl.R`.
- Unload ([#51][i51]): `pkgload::unload()` in a subprocess restores
  every instrumented binding and frees the region; `test-instrument.R`.

**Exit criteria.**

- Every `**Tests.**` line exists, compares against the named answer, and was
  seen to fail against the unfixed code.
- The bug issues and gap issues above are closed by the pull request, and
  their rows in `.agents/assurance.md` name the tests instead of a gap.
- The full profile and the afl-engine leg are green on the pull request.

**Design.** [§4](design.md#4-execution-models) (worker protocol),
[§6](design.md#6-coverage-representation),
[§11](design.md#11-structured-inputs-bytes-to-r-values) (provider).

**Settled (2026-12-09).**

- A forked child ends with a done byte on a private pipe and
  `tools::pskill(SIGKILL)` from R; the fork server reports that SIGKILL as
  exit 0. `_exit()` would have been simpler and is forbidden in
  `zufuzz.so`.
- The fork server returns `c(code, detail)` instead of a logical; R words
  the message (`afl_forkserver_stopped()`).
- Run-once counters saturate at 255; under `libfuzzer` they still wrap, as
  sancov's do.
- Provider bounds: a reversed range is still swapped, not refused; a
  negative byte count takes nothing; `NA` counts, `bits` outside 1 to 32 and
  int bounds outside ±(2^31 - 1) or not whole are `zufuzz_bad_argument`.
- The provider's methods no longer keep the original input alive, so the
  copy test can tell a copy from a borrow.

**Deviations (2026-12-09).**

- Unload is tested with base `unloadNamespace()`, not `pkgload::unload()`:
  pkgload is not a dependency, and `unloadNamespace()` runs the same
  `.onUnload()`.
- Two rows are verified only in CI: the double-attach mapping count needs
  `/proc/self/maps` (Linux), and a probe at id n writing past the region is
  visible only under ASan. Neither was seen failing locally.

## Stage 14 — R-layer correctness: fingerprints, minimize and instrumentation

**Issue.** [#85][i85], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 8 · **Parallel:** needs no companion.

**CI.** `quick`.

**Goal.** The R layer gives the right answer at its edges: one defect has one
fingerprint and two defects have two, `minimize()` keeps its budget promise,
`instrument()` never loses its undo record, and the run-time state a campaign
changes comes back.

**Work.**

- Fix [#41][i41] (`draw()` overflow), [#42][i42] (`minimize()`
  budget), [#43][i43] (frame filter merges defects),
  [#44][i44] (`fuzz_function()` harness), [#45][i45]
  (`instrument()` undo record), [#46][i46] (gctorture step),
  [#49][i49] (unused `coverage` argument) and [#50][i50]
  (message in the R-error fingerprint).
- Decide the covr claim ([#61][i61]): make `coverage_out` readable by
  covr, or drop "covr-compatible" from design §3 and §6. Record the decision
  in the design.
- The tests of the assurance gaps these fixes touch.

**Tests.**

- Generator limits ([#41][i41], [#76][i76]): `bytes_needed` at
  65535, 65536 and 65537; `max_len = 2^24` draws; `max_len` and `max_depth`
  reached exactly and never exceeded through `draw()` and
  `consume_object()`; `max_depth = 1e4` errors cleanly or succeeds;
  `test-objects.R`.
- `minimize()` budget ([#42][i42]): `runs = 3`, `runs = Inf`, and a
  budget the reducer exhausts all end with a reconfirmed result;
  `test-minimize.R`.
- Distinct defects, distinct fingerprints ([#43][i43]): pairs of
  captured reports for different defects (including `do_*`, `R_*`, `str*`
  package frames) fingerprint apart; reruns of one defect fingerprint the
  same; `test-sanitizer.R`.
- Frame caps ([#82][i82]): tracebacks of 19, 20 and 21 frames and
  sanitizer reports with 4, 5 and 6 informative frames; `test-fingerprint.R`,
  `test-sanitizer.R`.
- R-error fingerprint ([#50][i50]): two inputs reaching one `stop()`
  with input in its message share a fingerprint, under `LANGUAGE=en` and
  `LANGUAGE=fr`; `test-fingerprint.R`.
- `fuzz_function()` ([#44][i44]): after one input the counters for the
  target's own sites have moved; `fuzz_function(engine = "afl")` ends in
  `budget`; `test-fuzz-function.R`, `test-afl.R`.
- Instrumentation sequences ([#45][i45], [#71][i71]): a
  model-based test over instrument, uninstrument, a transform mocked to fail
  partway, and calls, against a model of which bindings are instrumented and
  locked; `test-instrument.R`.
- Campaign state ([#46][i46], [#72][i72]): a `before_each` that
  errors leaves `in_fuzz` FALSE, the caller's gctorture step and the caller's
  `.Random.seed` (absent if it was absent); `test-fuzz.R`.
- Sidecar ([#60][i60]): every field read back with `jsonlite` equals
  the finding; `test-sidecar.R`.
- Signals ([#58][i58]): children killed by SIGSEGV, SIGABRT, SIGBUS
  and SIGKILL decode to the signal sent; `test-sanitizer.R`.
- Launcher children ([#73][i73]): an interrupted run and a target with
  a sleeping grandchild leave no process; `test-launcher.R`.
- Budgets and units ([#81][i81]): targets sleeping just under and just
  over each `timeout` and `time_limit`; `runs = n` under `engine = "none"`;
  one unit for `timeout`, decided and tested; `test-launcher.R`.
- `coverage` argument and covr ([#49][i49], [#61][i61]): per the
  decision, a report whose reached lines match `covr::package_coverage()` on
  a fixture package, or the argument and the claim removed;
  `test-coverage.R`.

**Exit criteria.**

- Every `**Tests.**` line exists, compares against the named answer, and was
  seen to fail against the unfixed code.
- The listed issues are closed by the pull request, and their rows in
  `.agents/assurance.md` name the tests.
- The quick profile is green.

**Design.** [§3](design.md#3-harness-and-public-api),
[§8](design.md#8-corpus-artifacts-metadata),
[§9](design.md#9-reproduction-findings-minimization),
[§10](design.md#10-native-code-sanitizers-native-coverage) (reports),
[§12](design.md#12-launcher-results-ci).

**Settled (2026-12-09).**

- An R error's fingerprint is classes + normalised call + the signalling
  call as written (design §9); the message is display only. Fingerprint
  version 2; sanitizer report version 2.
- Sanitizer frames are classified by file or module; symbols decide only for
  a frame with no location (design §10).
- `coverage_out` is not covr-compatible; `fuzz_file(coverage =)` is removed
  (design §6, #61, #49).
- Every `timeout` and `time_limit` is in seconds; AFL's `-t` gets
  milliseconds; run-once reads `-runs=N` (design §3, #81).
- `r_object(max_depth)` is capped at 100 and `max_len` at
  `.Machine$integer.max`, both `zufuzz_bad_argument` past the cap (design
  §11).
- Sidecar schema 2: absent values are `null` (design §8).
- `fuzz_file()`, `replay()` and `minimize()` run their children with
  processx's `cleanup_tree` (design §12).

**Deviations (2026-12-09).**

- #73's issue also asks that a killed afl-fuzz leave no SysV segment
  (`ipcs -m`). The roadmap's row (no process left) is met; the segment check
  needs a real afl-fuzz and is split into #95.
- Two rows are verified only in CI's `afl-engine` job: `fuzz_function(engine
  = "afl")` ending in `budget`, and the AFL `timeout` unit over a slow
  target. SIGBUS's Linux number was seen failing by swapping the table's
  entries on macOS, not on Linux itself.
- The `bytes_needed` straddle is 65535, 65536 and 65537 on the cap itself;
  through a spec the size moves in steps of 32, so the specs straddle it at
  65504, 65536 and 65568.

## Stage 15 — Native checks: alloc-failure, mutation and fuzzing zufuzz

**Issue.** [#86][i86], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 13 · **Parallel:** needs no companion.

**CI.** `quick`: the new workflows run on dispatch; their first dispatched
runs green are exit criteria.

**Goal.** The required checks the assurance file lists as gaps run, and
zufuzz fuzzes its own parsers with oracles.

**Work.**

- `alloc-failure.yaml` calling r-actions `alloc-failure.yml`, with
  `tools/alloc-exercise.R` ([#52][i52]).
- `tools/fdp/`: a C++ driver that compiles LLVM's header-only
  `FuzzedDataProvider.h` next to `src/fdp.c` and diffs them on random
  inputs, method by method, with intended deviations listed and reasoned
  ([#62][i62]). It builds without R, so `mutation.yaml` calls
  r-actions `mutation.yml` over `src/fdp.c` and `src/counters.c` with it
  ([#53][i53]).
- `fuzz.yaml` calling r-actions `fuzz.yml`, with zufuzz harnesses for
  `parse_sanitizer_log()`, the provider and `draw()`, and a reach floor
  ([#54][i54], [#55][i55]).
- Re-captured sanitizer logs from gcc and clang, ASan and UBSan, on Linux,
  with provenance; the hand-written `asan-linux-over-r.log` replaced
  ([#57][i57]).

**Tests.**

- Provider against LLVM ([#62][i62]): `tools/fdp/` diff, zero
  unlisted differences over 10^6 random inputs per method.
- Allocation failure ([#52][i52]): every allocation in
  `tools/alloc-exercise.R` failed in turn, each ending in a classed R error
  and no leak; seen failing by removing a `free()` before `Rf_error()`.
- Mutation ([#53][i53]): survivors read and triaged in the pull
  request; reported, never gated.
- Fuzz harnesses ([#54][i54]): the sanitizer parser re-parses its own
  formatted report to the same fields; provider results in range and equal
  to LLVM's; `draw()` round-trips through `as_seed()`; seen failing by
  re-introducing [#40][i40]'s NA.
- Artifact names ([#59][i59]): FIPS 180-4 SHA-1 vectors and
  `sha1sum` of a written artifact; `test-sidecar.R`.
- UTF-8 filter ([#63][i63]): random code points through
  `intToUtf8()` are kept exactly; the Markus Kuhn stress file's invalid
  sequences are removed; `test-fdp.R`.
- Sanitizer logs ([#57][i57]): the captured gcc and clang logs parse
  to their known kind, category, location and frames; `test-sanitizer.R`.

**Exit criteria.**

- The quick profile is green, and dispatched runs of `alloc-failure.yaml`,
  `mutation.yaml` and `fuzz.yaml` are green on the pull request's last
  commit.
- `.agents/assurance.md` marks `alloc-failure`, `mutation`, `fuzz` and
  `fuzz-reach` done, and the listed gap issues are closed.

**Design.** [§11](design.md#11-structured-inputs-bytes-to-r-values),
[§10](design.md#10-native-code-sanitizers-native-coverage),
[§14](design.md#14-validation-and-gates).

## Stage 16 — First real target: zutoml under AFL++

**Issue.** [#87][i87], sub-issue of [v0.1.0][i16].

**Depends on:** Stages 13, 14 · **Parallel:** needs no companion.

**CI.** `quick`: the campaign is the package's own `targets.yaml`, on
dispatch and in the full profile only.

**Goal.** zufuzz finds what a real package's own tests missed, or shows
with numbers that it looked: a seeded AFL++ campaign over zutoml with
oracles that know the answer.

**Work.**

- `tools/targets/zutoml/`: harnesses for `toml_parse()` with the
  validate-agrees-with-parse and round-trip oracles of design §14, a seed
  corpus from toml-test's valid and invalid documents, and a dictionary of
  TOML punctuation and keywords.
- `tools/targets/zutoml/reference.py`: replays a corpus through Python's
  `tomllib` and compares acceptance and toml-test tagged JSON values with
  zutoml's, with a deviations list for TOML-version features.
- `targets.yaml` (own): installs zutoml from GitHub, runs the campaign under
  the sanitized worker path with fixed `-s` and `-E`, then the reference
  replay over the corpus, and uploads the artifacts and the
  `coverage_out` report.
- Findings filed in `pedrobtz/zutoml` with their minimized artifacts; the
  campaign's numbers (executions, corpus size, sites reached of zutoml's R
  code, findings) recorded in this stage.

**Tests.**

- The oracles are not vacuous: a zutoml build with one planted defect per
  oracle (validate accepting what parse refuses; an emitter dropping a
  trailing newline in a multiline string; a value parsed differently from
  `tomllib`) is caught within the PR budget; the planted builds live in
  `tools/targets/zutoml/planted/`.
- The reference replay agrees with `tomllib` on toml-test's own corpus,
  except the listed deviations.
- The campaign is deterministic in its findings: two runs with the same
  `-s` and `-E` find the same fingerprints.

**Exit criteria.**

- A dispatched `targets.yaml` run is green and its artifacts are attached to
  the pull request.
- Every finding is an issue in zutoml, or the stage records that the budget
  found none, with the coverage reached.

**Design.** [§14, First real target: zutoml](design.md#first-real-target-zutoml).

**Done (2026-12-09).** Dispatched `targets.yaml` run
[48282988863](https://github.com/pedrobtz/zufuzz/actions/runs/48282988863)
on `0d0a1c3`, green, artifacts `zutoml-campaign` and `zutoml-planted`.
The work merged in two pull requests: [#100][i100] was merged while it
was still a draft of the harness, and the rest (fixes found by the first
dispatched runs, the records below) followed in a second.

- **Campaign.** zutoml at `22aad8d`, ASan and UBSan, `-s 1 -E 12000`, the
  745 toml-test seeds and the TOML dictionary: 12,000 executions in about
  25 minutes (14.5 per second), of which about 5,200 calibrate the seeds.
  The queue stayed at the 745 seeds, 79 map edges: the seeds already reach
  every branch of zutoml's R code that `toml_parse()`, `toml_validate()`
  and `toml_emit()` can reach with default arguments, 69 of its 575 sites
  (12%); the rest is options the harness does not vary (`select`,
  `data_frame`, the emitter's styles) and the argument checks. zutoml's
  parser is C, which zufuzz does not instrument, so AFL++ had no new edge
  to find: on this target the campaign is unguided, as design §14 expects
  of the AFL++ half until native coverage (track N).
- **Findings.** None in zutoml: no oracle failed, no sanitizer report, no
  hang, and `tomllib` agreed on all 694 distinct documents outside 4
  listed deviations (U+0000, `unrepresentable`). Nothing was filed in
  zutoml. In zufuzz: [#101][i101] (`afl-fuzz` refuses the documented
  `ASAN_OPTIONS`, which lack `symbolize=0`; `run.R` works around it) and
  [#102][i102] (the AFL worker spends about 90 ms per execution outside the
  target). `fuzz_file()` also warns "no sanitizer runtime is loaded" when
  the runtime reaches the child by `AFL_PRELOAD`, since it checks the
  parent; recorded in #101.
- **Planted defects** (`tools/targets/zutoml/planted/`): validate (26
  inputs, one fingerprint) and round trip (4 inputs) are caught by the
  harness on the seeds' run-once pass, before AFL++ starts; the octal
  defect by `reference.py` on 2 documents, and by neither harness oracle,
  which is what it was chosen to show.
- **Determinism.** The campaign ran twice with the same `-s` and `-E` and
  found the same fingerprints, none; the planted runs' fingerprints come
  from the seeds' run-once pass, one per defect.
- **Deviation (2026-12-09).** Not a sanitized R: zutoml is built with ASan
  and UBSan and the ASan runtime preloaded, sanitizer.yaml's configuration
  (design §14 has the reasons). And the planted defects are caught on the
  seeds, not by mutation: each is reachable from toml-test's own cases.

## Stage 17 — zutoml under the companion

**Issue.** [#88][i88], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 16; Stage 9; companion E3

**CI.** `quick`: as Stage 16, in `targets.yaml`.

**Goal.** The same zutoml harnesses under the companion with comparison
tracing, and the guided-vs-unguided comparison on a real package that
Gate C asks for.

**Work.**

- Run Stage 16's harnesses and corpus under the companion, and under the
  unguided baseline, at equal executions and equal wall time, over at least
  30 predeclared seeds.
- Publish the comparison script, raw results and configuration under
  `bench/zutoml/`.

**Tests.**

- The oracles and planted defects of Stage 16 under the companion.
- Coverage beyond wrapper entry: the sites reached in zutoml's R code under
  each arm, from `coverage_out`, compared at equal budget.

**Exit criteria.**

- The comparison reproduces from repository scripts and is recorded here.
- Findings filed in zutoml as in Stage 16.

**Design.** [§14](design.md#14-validation-and-gates).

**Done (2026-12-24).** Dispatched `targets.yaml` runs
[51598626054](https://github.com/pedrobtz/zufuzz/actions/runs/51598626054)
and [51598693608](https://github.com/pedrobtz/zufuzz/actions/runs/51598693608)
on `4cc6673`, both green; their CSVs, manifests and analyses are in
`bench/zutoml/results/`, the logs in the runs' `bench-zutoml-*`
artifacts. Pull request [#126][i126]. The decisions are in design §14
("Settled in Stage 17").

- **Under the companion** (`run.R --engine=libfuzzer`, job `companion`):
  zutoml at `22aad8d` built plain, the 745 toml-test seeds and the
  dictionary, `-seed=1 -runs=12000`: 12,000 executions in 52 s (235 per
  second), libFuzzer's `cov: 69` equal to the 69 of 575 sites the coverage
  pass measures, no finding, `tomllib` in agreement, and the same
  fingerprints (none) on the second run. The planted validate and round
  trip defects are caught by the companion's own campaign (at executions
  96 and 586, on seeds); the octal one by `reference.py`.
- **Guided against unguided** (`bench/zutoml/compare.R`, job `compare`):
  30 predeclared seeds, each campaign at 15,000 executions and,
  separately, 60 s, on Stage 16's corpus and on the one document
  `a = 1`. Sites of zutoml's R code reached (575 in all); executions per
  second, the median of run 51598626054 (51598693608's in brackets);
  campaigns with a finding, of 30, in both runs together:

  <!-- markdownlint-disable MD013 -->
  | corpus | budget | guided | unguided | guided exec/s | unguided exec/s | findings, guided / unguided |
  | --- | --- | --- | --- | --- | --- | --- |
  | toml-test | 15,000 executions | 69 | 69 | 298 (221) | 4,460 (3,290) | 3 / 0 |
  | toml-test | 60 s | 69 | 69 | 297 (223) | 5,010 (3,660) | 2 / 0 |
  | one seed | 15,000 executions | 64 | 64 | 294 (222) | 4,670 (3,500) | 0 / 0 |
  | one seed | 60 s | 64 | 64 | 298 (223) | 5,200 (3,790) | 0 / 0 |
  <!-- markdownlint-enable MD013 -->

  Every campaign of a cell reached the same set of sites, so A12 is 0.5
  in every cell, and no site was reached by one arm and never by the
  other. From one seed both arms reach 64; the five sites the toml-test
  corpus adds (two in `ztm_fault_message()`'s message for one fault kind,
  three in `ztm_localise()`) were reached by neither. The unguided arm's
  64 is not its seed's 46: libFuzzer's input reduction writes shorter
  inputs with its one feature, and those reach zutoml's error paths.
- **Reproduction.** `Rscript bench/zutoml/analyse.R --compare=` over the
  two runs: 20 of 20 metrics within `bench/zutoml/config.R`'s spread
  (`bench/zutoml/results/reproduction.md`). The rates differ by about a
  quarter between the runs, inside the stated 30%, from the runners.
- **Findings.** One, filed as [pedrobtz/zutoml#58][zt58]: a whole double
  between 2^53 and 2^63 (`a = 1e18`) is emitted as an integer, which
  reads back as `toml_bigint`. Found by the guided arm only, in 5 of its
  120 toml-test campaigns over the two runs (seeds 7, 24, 24, 26, 26;
  the first through the dictionary's `int_min`), and by no unguided
  campaign, with about sixteen times the executions. Not in
  `known-findings.tsv`: the round-trip oracle's fingerprint is one per
  oracle, and listing it would blind the clean campaigns to every
  round-trip failure. In zufuzz, [#127][i127]
  (`bench.yaml`'s analysis step is green when the analysis fails; this
  stage's step sets `pipefail`).
- **For Gate C.** On zutoml, guidance discovered no coverage beyond what
  the unguided baseline reaches, on either corpus at either budget, and
  ran at about a fifteenth of its rate; it did find the one defect.
  zutoml's parser is C, which zufuzz does not instrument, and the
  harness reaches 69 of its 575 R sites. Gate C's verdict is its own
  step.
- **Re-run with #140 (2026-12-24, [#141][i141]).** Stage 17's figures
  above were taken while the attached exports' own bodies went
  uninstrumented ([#135][i135]), so the harness reached 69 sites where it
  reaches 125. Dispatched `targets.yaml` runs
  [51667495492](https://github.com/pedrobtz/zufuzz/actions/runs/51667495492)
  and [51667511653](https://github.com/pedrobtz/zufuzz/actions/runs/51667511653)
  on `40f775d` (the #140 merge), both green; results in
  `bench/zutoml/results/51667495492/` and `.../51667511653/`, 20 of 20
  metrics within the spread. The companion job's clean campaign reaches
  125 of 575 sites, with no finding and `tomllib` in agreement. Sites
  reached, of 575, by every campaign of a cell unless stated; executions
  per second, the median of 51667495492 (51667511653's in brackets):

  <!-- markdownlint-disable MD013 -->
  | corpus | budget | guided | unguided | A12 | guided exec/s | unguided exec/s |
  | --- | --- | --- | --- | --- | --- | --- |
  | toml-test | 15,000 executions | 125 | 125 | 0.5 | 283 (247) | 4,310 (3,720) |
  | toml-test | 60 s | 125 | 125 | 0.5 | 267 (248) | 4,770 (4,190) |
  | one seed | 15,000 executions | 117 | 115 (117 in 2 of 30) | 0.967 | 280 (252) | 4,380 (3,900) |
  | one seed | 60 s | 117 | 115 (117 in 2 of 30) | 0.967 | 273 (247) | 4,920 (4,200) |
  <!-- markdownlint-enable MD013 -->

  From one seed the guided arm reaches 117 sites in all 60 of its
  campaigns over the two runs, and the unguided arm 115 in 56 of 60
  (Mann-Whitney p ≈ 4e-13 in each run); the two sites are a branch of
  `toml_emit()` and its block. No site is reached by one arm and never by
  the other. zutoml#58 (the same fingerprint) was found by 2 of the 120
  guided toml-test campaigns (seed 22, both budgets, the second run) and
  by none of the 120 unguided ones: one-sided Fisher p ≈ 0.25, not
  significant.
- **Deviation (2026-12-24).** A second seed corpus, the single document
  `a = 1`, is added to Stage 16's: on Stage 16's the arms can only tie,
  since its seeds already reach every site the harness can reach.

## Gate C — Useful exploration

**Depends on:** Stages 12, 17
**Status:** [x] passed (2026-12-24, re-read 2026-12-25 against the #140
figures, [#141][i141]) — guidance is shown on branch-heavy R under both
engines, and on zutoml it reaches more of the real package's R code from
one seed than the unguided baseline does. Profiling the probe and protocol
cost moves to after 0.1.0 ([#129][i129]). Decided by the maintainer,
2026-12-25.

Evidence, from the stages' recorded runs rather than a new one:

- *Wall-time advantage on branch-heavy R, under at least one engine.* Met
  under both (Stage 12, `bench/results/`, runs 51576845141 and
  51576830928). On `bench/harnesses/nested.R`, over 30 predeclared seeds
  per arm: under libFuzzer the guided arm solved 30 of 30 within 60 s
  (29 within 200,000 executions), median 7.2 s (8.2 s in the second run),
  and the unguided arm 0 of 30 in about 1.6 to 3.7 million executions a
  campaign; under AFL++ the guided arm solved 25 (23) of 30 within 900 s,
  median 396 s (458 s), and the unguided arm 0 of 30. The median
  executions to solve are the same in both runs (60,820.5 and 9,275), and
  every guided-against-unguided metric reproduces. nested.R is a 2^-32
  toy, so this shows that guidance works, not by how much.
- *Meaningful coverage beyond wrapper entry in the real package.* Met
  (Stage 17's re-run with #140, `targets.yaml` runs 51667495492 and
  51667511653, `bench/zutoml/results/`). From the toml-test corpus both
  arms reach 125 of zutoml's 575 R sites, well past the entry point, in
  every campaign (A12 0.5). From the one document `a = 1` the guided arm
  reaches 117 in all 60 of its campaigns and the unguided arm 115 in 56
  of 60, at equal executions and at equal wall time (A12 0.967,
  Mann-Whitney p ≈ 4e-13, in both runs); no site is reached by one arm
  and never by the other. zutoml's parser is C, which zufuzz does not
  instrument. The guided arm found [zutoml#58][zt58] in 2 of its 120
  toml-test campaigns and the unguided arm in none of its 120 (one-sided
  Fisher p ≈ 0.25), which is not significant, although in the
  equal-wall-time campaigns the unguided arm made about 17 times the
  executions.

The cost of guidance is large: a guided execution runs at about 250–280
per second on zutoml against 3,700–4,900 unguided, about a sixteenth, and
55x on Stage 12's branch-heavy fixture against the probes' 3.9x. It is
profiled after 0.1.0, before anything touches mutation or scheduling
([#129][i129]). A second Gate C harness, a package whose input handling is
branchy R code, is named after 0.1.0 ([#130][i130]); zutoml stays the
target for Gate N once native coverage exists.

*Superseded (2026-12-25).* The named deviation of 2026-12-24 (guidance
added no coverage on zutoml; the real-package condition rested on
zutoml#58 at p ≈ 0.03) was read at 69 sites, before #140. With the fix
both of its premises changed, and the maintainer recorded a plain pass.

Pass when guided search shows a wall-time advantage on branch-heavy R code
under at least one engine and discovers meaningful coverage beyond wrapper
entry in the real package harness (zutoml, Stage 17). If it fails, profile
probe and protocol cost before touching mutation or scheduling — those
belong to the engines.

## Stage 18 — Assurance

**Issue.** [#89][i89], sub-issue of [v0.1.0][i16].

**Depends on:** Stages 13–17; companion E2

**CI.** `quick`.

**Goal.** `.agents/assurance.md` has no open gap that 0.1.0 needs: every row
names a test that knows the answer, or is moved under "After 0.1.0" with a
reason.

**Work.**

- Close the AFL gaps that need a real afl-fuzz: the edge map and
  shared-memory attach against `afl-showmap` ([#56][i56]), `-x`, `-m`
  and `-p` read back from `fuzzer_stats` ([#65][i65]), and
  `minimize(accelerate = TRUE)` under afl-tmin ([#66][i66]), all in
  the afl-engine leg.
- Run Gate B's differential (`bench/gate-b-packages.R`) in the full profile
  ([#64][i64]).
- Read the mutation survivors, the fuzz reach report and the native
  coverage gap list; file each one that is a missing oracle.

**Tests.**

- Edge map ([#56][i56]): `afl-showmap` tuples equal the sites the
  counters report for a fixture harness, under SysV and POSIX shared
  memory; `test-afl.R`.
- afl-fuzz flags ([#65][i65]): `fuzzer_stats` records the dictionary,
  memory limit and power schedule passed; `test-afl.R`. *Amended
  2026-12-24:* `fuzzer_stats` records none of the three except in
  `command_line`, the argv echoed back, so afl-fuzz's own reading is the
  oracle instead: the number of tokens it reports loading, the schedule it
  reports using, and the address-space limit the target reads from
  `/proc/self/limits`.
- afl-tmin ([#66][i66]): the accelerated result has the planted
  crash's fingerprint and is no larger than the pure-R minimiser's;
  `test-minimize.R`.
- Rewrite semantics on real code ([#64][i64]): Gate B's packages show
  zero differences instrumented and not; `gate-b.yaml` (own), full profile.

**Exit criteria.**

- `assurance.yml` green, and every remaining `gap #<issue>` closed or moved
  under "After 0.1.0" with a reason.

**Design.** [§14](design.md#14-validation-and-gates).

**Done (2026-12-24).** What was settled and found:

- *Edge map.* afl-showmap's raw map equals AFL's edge formula over the
  sites the counters report, under the apt AFL++ (System V) and the same
  release built with `TEST_MMAP=1` (POSIX), which
  `tools/ci/install-afl-engine.sh` builds for the `afl-engine` job.
- *afl-tmin.* It had never run: `minimize()` gives it the gate, and every
  step that still failed wrote its artifact to `.zufuzz/` in the caller's
  working directory. It now writes to a directory of its own, and
  `minimize()` reports whose candidate it kept (`stats$accelerator`).
- *Gate B in CI.* `gate-b.yaml`, full profile. Wiring it in found three
  weaknesses in `bench/gate-b-packages.R`, each of which let a difference
  through: `utils::example(echo = FALSE)` prints no auto-printed value, and
  found nothing for a topic whose Rd file name is not an alias, so both
  arms printed the same nothing; a time printed by an example could fall in
  one second for both control runs and in the next for the instrumented
  one; and `instrument_package()` leaves the attached package's copies of
  the exports alone ([#135][i135]), so an example never ran an export's
  body instrumented. The script now sources each topic's extracted examples
  with `print.eval = TRUE`, runs the control arm on both sides of the
  instrumented one, and points the attached exports at the instrumented
  closures until #135 is decided. A planted defect (every value made
  invisible) is caught in withr and digest.
- *Mutation, reach and coverage.* Read in `.agents/assurance.md`. Two
  survivors were missing oracles in the driver, fixed here
  ([#133][i133], [#134][i134]); the rest are equivalent mutants or code
  only a forked child or an injected allocation failure runs.
- *Moved after 0.1.0:* [#95][i95] and [#98][i98], with their reasons under
  [After 0.1.0](#after-010).

## Stage 19 — Full CI

**Issue.** [#90][i90], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 18

**CI.** `full` (always).

**Goal.** The full r-actions profile is green on the default branch's code.

**Work.** Run the full profile (`full-ci`) and fix everything it finds:
valgrind, ASan, every platform leg, `nosuggests`, `nold`, cran-special.
Dispatch gctorture at step 20 and fix what it finds, with any open
`gctorture` issue.

**Tests.** No new behaviour; each fix carries the test that failed.

**Exit criteria.** A full-profile run green on the pull request, a
dispatched one green on the merge commit, and a dispatched step-20
gctorture run green on the pull request's last commit.

**Status:** [x] done (2026-12-24) — the full set dispatched on main at
`5d155c9` (Stage 18's merge) found nothing to fix: R-CMD-check
51630041476, native-checks 51630047849, sanitizer 51630059979,
alloc-failure 51630085626, fuzz 51630078831, fuzz-smoke 51630053937,
targets 51630066677, gate-b 51630072941 and gctorture 51630091682 are
green. gctorture ran at step 100, the r-actions default since v1.49.0,
which replaces step 20.

**Deviation (2026-12-24).** The full-profile and gctorture runs are on
`5d155c9`, not on this pull request. This pull request changes only
`.agents/roadmap.md` and `CLAUDE.md`, so the `changes` gate skips the
checks on it, and both commits hold the same package code. The
dispatched run on the merge commit still applies.

## Stage 20 — v0.1.0 readiness

**Issue.** [#30][i30], sub-issue of [v0.1.0][i16].

**Depends on:** Gates A, B, C; Stages 0–19; companion E3

**CI.** `full` (always).

Work: review every export, condition class, result field, sidecar schema, and
documented limitation against the implementation; freeze instrumentation,
provider, and protocol versions; run the Docker image tests and the
benchmarks; confirm generated data is build-ignored; set `Version: 0.1.0`
and the matching `NEWS.md` heading; `cran-comments.md` listing the r-actions
CI legs as test environments; `urlchecker::url_check()` and
`spelling::spell_check_package()` clean; tag `zufuzz.libfuzzer 0.1.0` and
confirm it builds on r-universe for Linux and macOS.

Companion E6 runs inside this stage (2026-12-10, design
[§13][d13order]), after Stage 9's forwarding has landed in the companion.
zufuzz is in `pedrobtz.r-universe.dev`'s `packages.json` by this stage at
the latest, from its default branch, moving to `*release` at the 0.1.0
tag, so the companion's universe install is checked before submission.

**Amended 2026-12-23: r-universe first.** No tag: neither zufuzz's nor
the companion's (the portfolio rule; a tag comes from `cran-release.yaml`
at a CRAN submission). Companion E6 is its own stage of the portfolio's
`r-universe-plan.md` (Stage 22, zufuzz.libfuzzer), run after zufuzz 0.1.0
is on r-universe, so the companion's universe install is checked there.
The `packages.json` entry is `pkg-universe`'s, after this stage.
`cran-comments.md` is a submission-time file and is not a criterion.

**Tests.** No new behaviour.

Complete when Gates A, B, C are recorded as passed, `R CMD check --as-cran`
reports no NOTE but the new-submission one and the documented
`unlockBinding` one, the companion installs from `Additional_repositories`
on a clean machine, the package claims nothing deferred, and a full-profile
run is green on the merge commit.

**Done (2026-12-25).** What was settled and found:

- *Exports.* `sanitizer_options()` and `sanitizer_status()` are exported
  ([#120][i120]), the expert recommendation the maintainer accepted;
  `sanitizer_status()` takes no arguments, and the reading over another
  map and executable is the internal `read_sanitizer_status()`.
  `vignette("sanitizers")` uses them again.
- *The review against the implementation.* Every export, condition
  class, result field, sidecar field and documented limitation was read
  against the code. One behaviour fix: `instrument_package(recursive =
  TRUE)` instrumented base and recommended packages through the dependency
  closure ([#144][i144]). Documentation now says what the code does:
  `fuzz_file(engine = "auto")` never starts an AFL campaign and
  `"libfuzzer"` is not launchable ([#142][i142]); `?fuzz_file` and
  `?replay` list their result fields, and `zufuzz_result` lacks design
  §12's parsed statistics ([#145][i145]); `?r_object` no longer claims
  ALTREP forms or a spec in the sidecar ([#146][i146]); design §3's
  signatures match the formals. Open, after 0.1.0: libFuzzer `timeout-`
  and `oom-` artifacts get no sidecar ([#143][i143]), about 30 refusals
  carry no class ([#147][i147]), sidecars write `[]` and `""` where the
  schema says `null` ([#148][i148]), and `fuzz_function(input =
  "string")`'s decoder ([#149][i149]).
- *Versions.* Frozen as design §15's table records them. Decided
  2026-12-25 ([#150][i150]): the provider is versioned and recorded with
  the generator in the sidecar's `decoding` (schema 4), the companion
  interface has `companion_api_version` for the companion to check, and the
  fork-server protocol stays unversioned.
- *Gate C re-read* ([#141][i141]): Stage 17's re-run with #140, and Gate
  C's plain pass, above.
- *Release files.* `Version: 0.1.0`, `# zufuzz 0.1.0`, `Language: en-US`,
  the spelling words in `inst/WORDLIST`, and `cran-comments.md` for a
  first submission. No `Remotes:`: zufuzz has no dependency outside CRAN,
  so r-universe needs none. `.Rbuildignore` keeps `bench/`, `docker/`,
  `tools/`, `.agents/` and `.zufuzz/` out of the tarball.
- *Docker image and benchmarks.* Run by the pull request's full profile
  (`sanitizer.yaml`'s `docker-image`, `bench.yaml`).

**Deviation (2026-12-25).** "The companion installs from
`Additional_repositories` on a clean machine" is not met: neither zufuzz
nor zufuzz.libfuzzer is on pedrobtz.r-universe.dev yet, and the companion
is not declared in `Suggests`. By the 2026-12-23 amendment, companion E6
runs after zufuzz 0.1.0 is on r-universe (the portfolio's
`r-universe-plan.md`), and that is where the install is checked.

## Stage 21 — Review

**Issue.** [#91][i91], sub-issue of [v0.1.0][i16].

**Depends on:** Stage 20

**CI.** `full` (always).

**Goal.** The release candidate is reviewed twice, in this order:

1. **Critical review**: `pkg-critical-review` (code, tests and style). Its
   blocking and required findings become sub-issues of the Review issue and
   are fixed together in one pull request that closes each of them.
2. **CRAN review**: `pkg-cran-review`, run after those fixes, every FAIL and
   WARN resolved.

**Tests.** Each fix carries its test.

**Exit criteria.** Every blocking and required review issue closed, the
`pkg-cran-review` table clean, `NEWS.md` reflecting any user-visible fix,
and a full-profile run green on the default branch, whose head becomes the
release commit. No pull request closes the Review issue; the review skills
do. The submission follows and is tracked in its own issue.

**Critical review (2026-12-25, on `eea27c4`).** `pkg-critical-review`'s
four passes (code, behaviour, tests, style) filed #152 to #195: four
blocking, fourteen required, and the rest suggestions, questions and three
roll-ups of notes. The blocking and required ones are fixed in one pull
request:

- *Blocking.* A non-error condition raised by `stop()`, and an error in
  `before_each()`, reached R's exit path in a forked AFL child and deleted
  the fork server's `tempdir()` ([#152][i152]). `instrument()` kept the
  first closure it saw for a name, so a reassigned binding or a reloaded
  namespace was instrumented as old code ([#153][i153]). A crash found
  again into a reused `artifact_dir` read as a clean `budget`
  ([#154][i154]), and a harness's own `artifact_dir` hid its findings from
  `fuzz_file()`, `replay()` and `minimize()` ([#155][i155]).
- *Required, code and behaviour.* A comparison hint through instrumented
  base code recursed until the C stack ran out ([#156][i156]); engine flags
  were written as `1e+05` and `TRUE` ([#157][i157]); a non-ASCII string in
  a site hashed differently by locale ([#158][i158]); a corpus sorted by
  locale ([#159][i159]). The fingerprint version stays `2`: only sites
  holding non-ASCII strings change, and none was ever released.
- *Required, tests.* Two skips reachable from the failure they guard
  ([#161][i161], [#162][i162]); a cap test that mirrored the constant
  ([#163][i163]); the integer hint range on the R path ([#164][i164]);
  fixture provenance ([#165][i165]); the C refusals R never reaches
  ([#166][i166]); the frame fallback ([#167][i167]); a mutation job that
  had been reporting no mutants at all ([#168][i168]); a self-fuzzing
  campaign that could pass having run nothing ([#169][i169]); two loops
  that passed over nothing ([#170][i170]).

**Deferred, with why each can wait.**

- [#169][i169]'s other half, a durable provider corpus: the corpus lives
  in r-actions `fuzz.yml`'s actions cache, and persisting it is that
  workflow's to change. A lapsed cache is not silent: the reach floor of 93
  fails the job when the corpus falls back to the seeds.
- The question [#160][i160] (unsymbolized ASan frames): the parser's
  behaviour was shown only on hand-written text, and the launcher's own
  configuration symbolizes reports outside AFL; it needs a real capture
  before anything changes.
- The suggestions and questions, #171 to #195, none a wrong result in a
  released path: argument validation that refuses less than it should
  (#171, a sibling of #97), sidecar robustness (#172, with #147 and #148),
  diagnostics (#173, #174, #177), questions about libFuzzer's corpus walk,
  `engines()`, selection and swallowed errors (#175, #188, #189, #190),
  test hygiene (#178 to #186), style (#187, #191, #192) and the three
  note roll-ups (#193 to #195). They go to the next version's roadmap.
- [#150][i150] (versioning the provider, protocol and companion interface)
  was decided by the maintainer and done in its own pull request.

**CRAN review (2026-12-25).** `pkg-cran-review` found two things to
resolve, both fixed here: no leg checked CRAN's Windows R-devel flavour
(now in `R-CMD-check.yaml`'s full-profile runners), and
`cran-comments.md` named the containers as R-release and had no method
references section.

## After 0.1.0

Work moved out of 0.1.0 with a dated reason. It is planned again in the
next version's roadmap, with its issue on that version's parent.

**2026-12-23: Stage 22 moved here.** zuproc is deferred in the portfolio's
r-universe plan (`pedrobtz/packages:r-universe-plan.md`, Stage 20), so its
Stage 9, which this stage waits for, will not land before zufuzz 0.1.0.
zufuzz 0.1.0 ships on processx, with the `ps` handle-leak suppression in
`tools/valgrind.supp` (#115) kept. [#116][i116] was removed from
[v0.1.0][i16]'s sub-issues and stays open for the next version.

**2026-12-24: two assurance gaps moved here (Stage 18).**

- [#95][i95], a killed afl-fuzz's System V segment. AFL++ marks its map
  `IPC_RMID` only in its exit handler, so a campaign the launcher kills
  (interrupted, or past the launcher's own timeout) leaves its 64 KiB
  segment behind; one that ends by `-V` or `-E` does not. Removing it needs
  the launcher to stop afl-fuzz with SIGTERM before the tree kill, which is
  the process handling Stage 22 replaces, and a leaked segment is
  recoverable with `ipcrm`. Nothing reads a wrong answer from it.
- [#98][i98], `draw()` and `object_from()` on a spec that can generate
  `NULL`. They fail with R's "attempt to set an attribute on NULL", never a
  wrong object, and the fix is a design §11 decision (refuse `"NULL"`, a
  wrapper, or the bytes kept beside the objects) that changes what
  `draw()` returns. `tools/fuzz/harness-draw.R` skips such specs, citing
  it.

### Stage 22 — Move from processx to zuproc

**Issue.** [#116][i116], no longer a sub-issue of [v0.1.0][i16]. Blocked by
[zuproc#13](https://github.com/pedrobtz/zuproc/issues/13), zuproc's Stage 9
(zufuzz acceptance).

**Depends on:** zuproc's Stage 9, and zuproc on r-universe.

**CI.** `full`: the child-process layer changes on every platform, and
valgrind is the check that drops the `ps` suppression.

**Goal.** zufuzz runs every child through zuproc; `processx`, and with it
`ps`, are gone from DESCRIPTION (design [§12](design.md#12-launcher-results-ci),
decided 2026-12-10).

**Work.**

- Replace `processx::run()` and `process$new()` in `R/launcher.R`,
  `R/minimize.R` and `R/replay.R` with zuproc's `run()` and `spawn()`,
  keeping `cleanup_tree` (#73) and `R_NO_SEGV_HANDLER=1`.
- `Imports:` swaps `processx` for `zuproc` (`Remotes:` until zuproc is on
  CRAN).
- Remove the `ps-find-if-env-handle` entry from `tools/valgrind.supp`
  (and the file, if it is the only one) and close #115.
- Drop the rchk `github-packages` entries for `ps` and `processx` here
  and in the companion.

**Tests.**

- The existing launcher, replay and minimize suites, unchanged, are the
  oracle: same `stop_reason`, artifacts and exit classification.
- #73's tree cleanup: a grandchild in its own session is gone after a
  run ends, times out and is interrupted.
- valgrind with no `ps` suppression: no leak reported.

**Exit criteria.**

- No `processx` or `ps` in zufuzz's DESCRIPTION or code.
- A full-profile run green, valgrind included, without the suppression.

**Design.** [§12](design.md#12-launcher-results-ci),
[§13](design.md#13-packaging-constraints).

---

## Companion track — `zufuzz.libfuzzer`

Its own repository; depends on `zufuzz`. These are the second revision's
Stages 0–2, Gate A, and the preload half of its Stage 11, unchanged in
substance.

Release order (2026-12-10, design [§13][d13order]): zufuzz enters the
r-universe from its default branch, so the companion's E6 can resolve
`Depends: zufuzz` before CRAN; E6 runs inside Stage 20, after Stage 9's
comparison forwarding has landed in the companion; and the remaining order
is Gate B engine-half → Stage 9 → 10 → finish 11 → 12 → 17 → Gate C → 18 →
19 → 20 (with companion E6) → 21 → companion E7.

### Companion E0 — Foundation with vendored libFuzzer

**Depends on:** zufuzz Stage 1 (the region accessor)
**Status:** [ ] not started

Work:

- `DESCRIPTION`: `Depends: zufuzz`, `Authors@R` including LLVM as `cph`,
  `SystemRequirements: C++17`, `OS_type: unix`.
- Vendor the libFuzzer file subset from a pinned LLVM release into
  `src/libfuzzer/` (omit Windows, Fuchsia, `FuzzerMain.cpp`,
  `FuzzerInterceptors.cpp`; keep `FuzzerBuiltinsMsvc.h`); `VERSION`,
  `LICENSE.note`, `inst/COPYRIGHTS`.
- `Makevars` with `CXX_STD = CXX17`, plus the `ZUFUZZ_LIBFUZZER_LIB` /
  `ZUFUZZ_CLANG` override; `Makevars.win` refuses with a message.
- **First CI job: system GCC on Ubuntu** compiles the vendored tree with
  R's default flags and asserts `LLVMFuzzerRunDriver` and
  `__sanitizer_cov_8bit_counters_init` are defined and `main` is absent. This
  gates the pin. Apple clang is already measured clean.

Complete when the package installs on Ubuntu (GCC) and macOS (Apple clang),
an internal `.Call` confirms `LLVMFuzzerRunDriver` is linked, the override
links an external archive instead, and `-pedantic` noise, if any, is
silenced locally rather than by patching sources.

### Companion E1 — Bridge: driver, artifacts, signals, unwind

**Depends on:** E0
**Status:** [ ] not started

Work: the in-process `fuzz()` method — argv, the re-exec wrapper script
(sets `R_NO_SEGV_HANDLER=1`), region registration through the accessor,
`LLVMFuzzerRunDriver`; the callback (`RAWSXP` copy, `R_UnwindProtect`/
`R_tryCatch`, return 0); escaped error → the shared diagnostic/sidecar code
from zufuzz Stage 4 → `abort()`; reset `SIGSEGV`, `SIGILL`, `SIGBUS`,
`SIGINT`, `SIGUSR1`, `SIGUSR2` to `SIG_DFL` before the driver, recording what
was replaced.

Fixtures: zufuzz Stage 6's, plus a harness that calls `quit()`.

Complete when: the error fixture produces `crash-<sha1>` with the exact
bytes, the diagnostic, and exit 77; the NULL-dereference fixture and a
`SIGILL`/`SIGBUS` fixture (`__builtin_trap()`, misaligned access) produce
`crash-<sha1>` with and without the wrapper's `R_NO_SEGV_HANDLER`; both hang
fixtures produce `timeout-<sha1>` under `-timeout=2`; `SIGINT` stops the
child cleanly; `-runs=100` exits 0 with the "no interesting inputs" warning
visible when nothing is instrumented; `-fork=1 -ignore_crashes=1 -runs=2000`
over the error fixture keeps going and produces multiple artifacts; `-jobs=2`
and `-minimize_crash=1` re-exec through the wrapper. If `-fork`/`-jobs`
cannot be made to re-exec, drop the claim rather than ship it.

### Companion E2 — In-process sidecars, fingerprint gate, per-input controls

**Depends on:** E1
**Status:** [ ] not started

Work: the bridge honours `ZUFUZZ_EXPECT_FINGERPRINT` (mismatch → return
normally); `before_each`, `rng_seed`, `gc_torture` in the in-process
callback; `coverage_out` from an `atexit` handler as an extra on top of
zufuzz's run-once report; `-minimize_crash` acceleration wired into zufuzz's
`minimize()`.

Complete when the gate makes a two-error fixture abort only on the expected
one; `rng_seed` and `gc_torture` behave as in zufuzz Stage 4 but in-process;
`coverage_out` is produced on the finding and timeout exit paths, not only
on a clean exit; the fingerprint of a finding matches between the companion,
AFL++, and `replay()`.

### Gate A — Bridge viable in R

**Depends on:** E2
**Status:** [x] passed 2026-12-10, no platform dropped
([zufuzz.libfuzzer#19](https://github.com/pedrobtz/zufuzz.libfuzzer/pull/19);
the companion's roadmap has the measurements)

Pass when every E1–E2 fixture behaves identically on Ubuntu (GCC) and macOS
(Apple clang), with and without `LD_PRELOAD` of an ASan runtime on Linux, and
10 000 consecutive escaped errors under `-fork=1 -ignore_crashes=1` leak no
memory beyond libFuzzer's own reporting. If the signal or unwind strategy
fails on a platform, that platform is dropped from the companion rather than
worked around in user documentation — zufuzz itself is unaffected.

Result: every E1–E2 fixture's outcome (status, artifacts, sidecars, the lines
printed) equalled plain Linux's on Ubuntu, on macOS arm64 with Apple clang,
in the CRAN-like containers, and on Ubuntu with gcc's `libasan.so` preloaded;
the signal reset and unwind protection hold on all of them. The parent of a
`-fork=1 -ignore_crashes=1` campaign grew 0 KiB over 10 000 escaped errors on
Ubuntu (VmRSS 87 936 KiB, open fds steady), 0 KiB over 1 000 on macOS arm64
in CI and 4 KiB over 10 000 on macOS x86_64 (physical footprint), against a
1 MiB limit; a dispatch on the merge commit then ran 10 000 on macOS arm64 in
CI, 0 KiB. One difference was found and fixed in the companion
(zufuzz.libfuzzer#20): under any sanitizer runtime libFuzzer's leak detection
ran nearly every R input twice, breaking `before_each`, `rng_seed`,
`gc_torture` and `coverage_out` against run-once; the companion now passes
`-detect_leaks=0` first (design §4, "R-level determinism aids").

### Companion E3 — Preload object and Configuration B

**Depends on:** Gate A
**Status:** [ ] not started

Work: build `zufuzz_preload.so` (libFuzzer plus bridge glue, linked with
`-fsanitize=address` when requested) so libFuzzer's sancov definitions
precede the ASan runtime's; `preload_path()`; `fuzz_file(env =)` sets
`LD_PRELOAD` for the child (`DYLD_INSERT_LIBRARIES` on macOS, expected to hit
SIP); the startup check on `Loaded N modules (M inline 8-bit counters)`.

Complete when zufuzz Stage 10's companion-path criteria pass in the Docker
image. Changed 2026-12-10: that criterion moved to Stage 10's completion,
which is built after E3 merges (the image installs the companion from
`main`); E3 is complete on Configuration B in the companion's own CI.

### Track N — Native coverage feasibility

**Can start after:** E1 · **Blocks 0.1.0:** no
**Status:** [ ] not started

Unchanged from the second revision, run in the Docker image on the fixture
package (a `.Call` wrapper with several branches and a heap overflow behind a
4-byte magic prefix): build with `-fsanitize=address,fuzzer-no-link`; run
under both companion configurations with the preload; assert M exceeds the R
site count; show R counters constant while native features grow; solve the
magic prefix through native `trace-cmp`; confirm the overflow's artifact
replays to the same `SUMMARY:` line; record toolchain requirements (Clang
version, `compiler-rt`, what GCC-built targets do, whether Apple clang can
work). Use `ZUFUZZ_LIBFUZZER_LIB` to test an ABI-matched clang build against
the vendored one. Decide: support native coverage as a documented feature in
0.2, or restrict it to the Docker image. No experimental code becomes a
package dependency.

---

## 0.1.0 definition of done

A developer can:

1. `install.packages("zufuzz")` from CRAN on Linux, macOS, or Windows, with
   no other tool, and instrument a package, generate objects, replay and
   minimize an artifact, and report coverage.
2. Run `engines()` and see what is available, where it was found, and what
   one command would add the rest.
3. Write `test_one_input` in a script, call `instrument_package()` and
   `fuzz()`, and run it with `Rscript harness.R corpus/ -max_len=… -dict=…`
   (companion) or `afl-fuzz -i corpus -o out -- Rscript harness.R` (AFL++),
   or `fuzz_file("harness.R")` for either — with the same harness file.
4. Consume structured values through `fuzzed_data_provider()`, and fuzz
   functions that take R objects via `r_object()`.
5. Draw those same objects interactively with `draw()`, keep interesting ones
   as corpus seeds with `as_seed()`, and render a crash artifact back into the
   object that caused it with `object_from()`.
6. Get `crash-`/`timeout-`/`oom-` artifacts with sidecars for R errors,
   native crashes, R and native hangs, and memory blow-ups — with the same
   names and sidecars on every engine.
7. Watch the companion engine solve prefix and magic-string checks in
   instrumented R code.
8. Run the same harness as an `afl-fuzz` worker inside a sanitized R build,
   with nothing preloaded, and get native findings as artifacts.
9. `replay()` an artifact in a fresh process and `minimize()` a confirmed
   R-error finding without changing its fingerprint, on any platform.
10. Use `fuzz_file()` in CI and distinguish budget, finding, interrupted, and
    infrastructure outcomes.

Each is covered by deterministic automated tests, and items 1, 2, 4, 5, 9, and
10 run inside `R CMD check` with no engine installed.

<!-- Issue links, defined once. -->

[d13order]: design.md#13-packaging-constraints

[i16]: https://github.com/pedrobtz/zufuzz/issues/16
[i17]: https://github.com/pedrobtz/zufuzz/issues/17
[i18]: https://github.com/pedrobtz/zufuzz/issues/18
[i19]: https://github.com/pedrobtz/zufuzz/issues/19
[i20]: https://github.com/pedrobtz/zufuzz/issues/20
[i21]: https://github.com/pedrobtz/zufuzz/issues/21
[i22]: https://github.com/pedrobtz/zufuzz/issues/22
[i23]: https://github.com/pedrobtz/zufuzz/issues/23
[i24]: https://github.com/pedrobtz/zufuzz/issues/24
[i25]: https://github.com/pedrobtz/zufuzz/issues/25
[i26]: https://github.com/pedrobtz/zufuzz/issues/26
[i27]: https://github.com/pedrobtz/zufuzz/issues/27
[i28]: https://github.com/pedrobtz/zufuzz/issues/28
[i29]: https://github.com/pedrobtz/zufuzz/issues/29
[i30]: https://github.com/pedrobtz/zufuzz/issues/30
[i39]: https://github.com/pedrobtz/zufuzz/issues/39
[i40]: https://github.com/pedrobtz/zufuzz/issues/40
[i41]: https://github.com/pedrobtz/zufuzz/issues/41
[i42]: https://github.com/pedrobtz/zufuzz/issues/42
[i43]: https://github.com/pedrobtz/zufuzz/issues/43
[i44]: https://github.com/pedrobtz/zufuzz/issues/44
[i45]: https://github.com/pedrobtz/zufuzz/issues/45
[i46]: https://github.com/pedrobtz/zufuzz/issues/46
[i47]: https://github.com/pedrobtz/zufuzz/issues/47
[i48]: https://github.com/pedrobtz/zufuzz/issues/48
[i49]: https://github.com/pedrobtz/zufuzz/issues/49
[i50]: https://github.com/pedrobtz/zufuzz/issues/50
[i51]: https://github.com/pedrobtz/zufuzz/issues/51
[i52]: https://github.com/pedrobtz/zufuzz/issues/52
[i53]: https://github.com/pedrobtz/zufuzz/issues/53
[i54]: https://github.com/pedrobtz/zufuzz/issues/54
[i55]: https://github.com/pedrobtz/zufuzz/issues/55
[i56]: https://github.com/pedrobtz/zufuzz/issues/56
[i57]: https://github.com/pedrobtz/zufuzz/issues/57
[i58]: https://github.com/pedrobtz/zufuzz/issues/58
[i59]: https://github.com/pedrobtz/zufuzz/issues/59
[i60]: https://github.com/pedrobtz/zufuzz/issues/60
[i61]: https://github.com/pedrobtz/zufuzz/issues/61
[i62]: https://github.com/pedrobtz/zufuzz/issues/62
[i63]: https://github.com/pedrobtz/zufuzz/issues/63
[i64]: https://github.com/pedrobtz/zufuzz/issues/64
[i65]: https://github.com/pedrobtz/zufuzz/issues/65
[i66]: https://github.com/pedrobtz/zufuzz/issues/66
[i67]: https://github.com/pedrobtz/zufuzz/issues/67
[i68]: https://github.com/pedrobtz/zufuzz/issues/68
[i69]: https://github.com/pedrobtz/zufuzz/issues/69
[i70]: https://github.com/pedrobtz/zufuzz/issues/70
[i71]: https://github.com/pedrobtz/zufuzz/issues/71
[i72]: https://github.com/pedrobtz/zufuzz/issues/72
[i73]: https://github.com/pedrobtz/zufuzz/issues/73
[i74]: https://github.com/pedrobtz/zufuzz/issues/74
[i75]: https://github.com/pedrobtz/zufuzz/issues/75
[i76]: https://github.com/pedrobtz/zufuzz/issues/76
[i77]: https://github.com/pedrobtz/zufuzz/issues/77
[i78]: https://github.com/pedrobtz/zufuzz/issues/78
[i79]: https://github.com/pedrobtz/zufuzz/issues/79
[i80]: https://github.com/pedrobtz/zufuzz/issues/80
[i81]: https://github.com/pedrobtz/zufuzz/issues/81
[i82]: https://github.com/pedrobtz/zufuzz/issues/82
[i84]: https://github.com/pedrobtz/zufuzz/issues/84
[i85]: https://github.com/pedrobtz/zufuzz/issues/85
[i86]: https://github.com/pedrobtz/zufuzz/issues/86
[i87]: https://github.com/pedrobtz/zufuzz/issues/87
[i88]: https://github.com/pedrobtz/zufuzz/issues/88
[i89]: https://github.com/pedrobtz/zufuzz/issues/89
[i90]: https://github.com/pedrobtz/zufuzz/issues/90
[i91]: https://github.com/pedrobtz/zufuzz/issues/91
[i92]: https://github.com/pedrobtz/zufuzz/issues/92
[i116]: https://github.com/pedrobtz/zufuzz/issues/116
[i120]: https://github.com/pedrobtz/zufuzz/issues/120
[i94]: https://github.com/pedrobtz/zufuzz/issues/94
[i96]: https://github.com/pedrobtz/zufuzz/issues/96
[i99]: https://github.com/pedrobtz/zufuzz/pull/99
[i100]: https://github.com/pedrobtz/zufuzz/issues/100
[i101]: https://github.com/pedrobtz/zufuzz/issues/101
[i102]: https://github.com/pedrobtz/zufuzz/issues/102
[i111]: https://github.com/pedrobtz/zufuzz/pull/111
[i121]: https://github.com/pedrobtz/zufuzz/pull/121
[i122]: https://github.com/pedrobtz/zufuzz/pull/122
[i126]: https://github.com/pedrobtz/zufuzz/pull/126
[i127]: https://github.com/pedrobtz/zufuzz/issues/127
[i123]: https://github.com/pedrobtz/zufuzz/pull/123
[i125]: https://github.com/pedrobtz/zufuzz/issues/125
[i129]: https://github.com/pedrobtz/zufuzz/issues/129
[i130]: https://github.com/pedrobtz/zufuzz/issues/130
[zt58]: https://github.com/pedrobtz/zutoml/issues/58
[i95]: https://github.com/pedrobtz/zufuzz/issues/95
[i98]: https://github.com/pedrobtz/zufuzz/issues/98
[i133]: https://github.com/pedrobtz/zufuzz/issues/133
[i134]: https://github.com/pedrobtz/zufuzz/issues/134
[i135]: https://github.com/pedrobtz/zufuzz/issues/135
[i137]: https://github.com/pedrobtz/zufuzz/pull/137
[i139]: https://github.com/pedrobtz/zufuzz/pull/139
[i141]: https://github.com/pedrobtz/zufuzz/issues/141
[i142]: https://github.com/pedrobtz/zufuzz/issues/142
[i143]: https://github.com/pedrobtz/zufuzz/issues/143
[i144]: https://github.com/pedrobtz/zufuzz/issues/144
[i145]: https://github.com/pedrobtz/zufuzz/issues/145
[i146]: https://github.com/pedrobtz/zufuzz/issues/146
[i147]: https://github.com/pedrobtz/zufuzz/issues/147
[i148]: https://github.com/pedrobtz/zufuzz/issues/148
[i149]: https://github.com/pedrobtz/zufuzz/issues/149
[i150]: https://github.com/pedrobtz/zufuzz/issues/150
[i152]: https://github.com/pedrobtz/zufuzz/issues/152
[i153]: https://github.com/pedrobtz/zufuzz/issues/153
[i154]: https://github.com/pedrobtz/zufuzz/issues/154
[i155]: https://github.com/pedrobtz/zufuzz/issues/155
[i156]: https://github.com/pedrobtz/zufuzz/issues/156
[i157]: https://github.com/pedrobtz/zufuzz/issues/157
[i158]: https://github.com/pedrobtz/zufuzz/issues/158
[i159]: https://github.com/pedrobtz/zufuzz/issues/159
[i160]: https://github.com/pedrobtz/zufuzz/issues/160
[i161]: https://github.com/pedrobtz/zufuzz/issues/161
[i162]: https://github.com/pedrobtz/zufuzz/issues/162
[i163]: https://github.com/pedrobtz/zufuzz/issues/163
[i164]: https://github.com/pedrobtz/zufuzz/issues/164
[i165]: https://github.com/pedrobtz/zufuzz/issues/165
[i166]: https://github.com/pedrobtz/zufuzz/issues/166
[i167]: https://github.com/pedrobtz/zufuzz/issues/167
[i168]: https://github.com/pedrobtz/zufuzz/issues/168
[i169]: https://github.com/pedrobtz/zufuzz/issues/169
[i170]: https://github.com/pedrobtz/zufuzz/issues/170
[i151]: https://github.com/pedrobtz/zufuzz/pull/151
[i196]: https://github.com/pedrobtz/zufuzz/pull/196
