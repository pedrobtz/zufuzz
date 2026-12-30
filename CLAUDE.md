# CLAUDE.md

<!-- markdownlint-disable-next-line MD013 -->
This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Shared conventions

<!-- r-skills: shared-rules -->

The portfolio's shared rules (`workflow`, `r-package`, `ci`, `correctness`,
`assurance`) come from the
[r-skills](https://github.com/pedrobtz/r-skills) plugin's `rules/`, loaded at
session start because of the marker above. Never copy them here. Where this
file and a shared rule disagree, this file wins for this package. Cloud
sessions do not load the plugin and run without them.

## What this is

zufuzz is a coverage-guided fuzzer for R in the spirit of Atheris (Python)
and Ruzzy (Ruby): instrument R code so probes feed a counter region, write a
`test_one_input(data)` harness, and let a fuzzing engine drive it. Unlike
those two, **the engine is not in this package**. This repository is the
CRAN package: engine-neutral, no C++, no vendored engine, and no compiled
code that can terminate R. Engines attach from outside through two seams: an
`afl-fuzz` binary on `PATH` (`SystemRequirements:`) and the
`zufuzz.libfuzzer` companion (`Suggests:` + `Additional_repositories:`). With
neither, everything except running a campaign still works. Imports are
base/recommended packages plus `digest`, `jsonlite` and `processx`.

zufuzz does not mutate, schedule or store a corpus: those belong to the
engine. They were the first design and were dropped deliberately; a minimal
in-package engine (the only route to native Windows campaigns) is still
rejected for the same reason. Design §17's decision P4 narrows that rule to
campaigns for 0.2.0's property testing; read it before touching the rule in
either direction.

| | this repo, `zufuzz` | `zufuzz.libfuzzer` (separate repo) |
| --- | --- | --- |
| Ships on | **CRAN** | r-universe only |
| Contains | R and four C files (`src/`) | vendored libFuzzer, `bridge.cpp` |
| Platforms | Linux, macOS, **Windows** | Linux, macOS |
| `exit`/`abort`/stdio in compiled code | **never** | yes, by design |

The specification is [`.agents/design.md`](.agents/design.md) (third
revision, 2026-09-11; §17 added 2026-10-31). It outranks this file:
`CLAUDE.md` orients, the design doc decides. §1's decision tables record
*why* each engine and packaging choice was made, with the measurement behind
it; LibAFL, clang-supplied libFuzzer and an in-package engine were evaluated
and rejected for recorded reasons. Read them before proposing an
alternative. There is no RFC in `pedrobtz/packages`; the design began here.

## Current state

Stage 9 (comparison tracing) is done (2026-12-10), and with it Gate B's
engine half, recorded with a named deviation (roadmap). Stage 10 (sanitizer
configurations and the Docker image) is done (2026-12-23), and so is Stage
11 (documentation and the smoke campaign under both engines, 2026-12-24).
Stage 17 (zutoml under the companion, and the guided-against-unguided
comparison on it, `bench/zutoml/`) is done (2026-12-24), and its figures
were re-taken with the #140 fix: 125 of 575 sites from the corpus in both
arms, and zutoml#58 in 2 of 120 guided campaigns, not significant. Stage 12's
guided-against-unguided results are recorded (2026-12-24, `bench/results/`),
and Gate C passed (re-read 2026-12-25 with the #140 fix, #141): guidance
works on branch-heavy R under both engines, and on zutoml it reaches 117
sites from one seed where the unguided arm reaches 115, at about a
sixteenth of its rate (#129 profiles the cost, #130 names a second
harness, both after 0.1.0). Stage 18 (Assurance) is done (2026-12-24):
the AFL gaps are closed against real afl-showmap, afl-fuzz and afl-tmin,
Gate B's differential runs in `gate-b.yaml`, and #95 and #98 moved after
0.1.0; issues #135 and #138 (the attached exports and dispatched S3
methods) were fixed by rebinding by identity (#140). Stage 19 (Full CI) found nothing to fix
on `5d155c9`. Stage 20 (v0.1.0 readiness) is done (2026-12-25), with a
deviation: the companion's install from r-universe waits for companion E6,
after zufuzz 0.1.0 is on r-universe. Stage 21 (Review) ran
`pkg-critical-review` on `eea27c4` (#152 to #195) and fixed its four
blocking and fourteen required findings in one pull request, among them
the AFL child's exit path (#152), stale closures (#153), artifact
bookkeeping (#154, #155) and a mutation job that had reported no mutants
(#168); the suggestions wait for the next version (roadmap).

Verified 2026-12-08. The tool works end to end: it instruments R code, runs
campaigns under AFL++ or run-once anywhere, writes crash artifacts with JSON
sidecars, replays and minimizes findings, generates structured R objects
deterministically, and reads sanitizer reports. Roadmap Stages 0–8 and 11 are
done, Stage 10's worker path and Stage 12's overhead benchmarks are done, and
Gate B's package-safety half passed. About 7,760 tests.

The roadmap was re-planned on 2026-12-09 after the assurance audit
(`.agents/assurance.md`), which found 13 bugs (#39–#51) and 31 test gaps
(#52–#82). The work that needs no companion comes next, in Stages 13–16:
native fixes, R-layer fixes, the native checks (alloc-failure, mutation,
fuzzing zufuzz's own parsers), and zutoml as the first real target under
AFL++, with the oracles of design §14. Fix #39 first: until it lands, every
AFL campaign whose target writes a temporary file reports false crashes.

What is left after that needs the `zufuzz.libfuzzer` companion, whose
repository does not exist yet: Stage 9 (comparison tracing), Stage 10's
preload half, Gate B's engine half, Gate A, Stage 12's guided-vs-unguided
arm, Stage 17 (zutoml under the companion), Gate C, and the companion track
E0–E3. The companion stays in 0.1.0 (decided 2026-12-08): comparison tracing
and guided exploration are what make zufuzz more than a port of python-afl.
Stages 18–21 (Assurance, Full CI, v0.1.0 readiness, Review) close the
release, which goes to r-universe from `main`; CRAN is decided later (#92
closed 2026-12-23). Stage 22 (processx to zuproc, #116) moved after 0.1.0
on 2026-12-23, because zuproc is deferred.

Before starting a stage, read the roadmap's stage sections: each finished
stage records what was settled and what was found the hard way, and several
criteria were amended with reasons rather than met. Do not re-litigate them
without reading them.

## Versions and dependents

The current version's parent issue is
[#16](https://github.com/pedrobtz/zufuzz/issues/16) for `v0.1.0`. Sibling
packages that depend on this one before CRAN does: none.

## Commands

No fuzzing engine is installed locally; that is the configuration CRAN and
most of CI judge, so develop in it. Tests that start a fresh R process need
zufuzz *installed* (`helper-subprocess.R`): under `devtools::test()` they
skip with a reason, so `devtools::check()` is the loop that runs them.

```sh
# engines found, and where
Rscript -e 'zufuzz::engines()'
# run-once, no engine; then as an AFL++ worker
Rscript fuzz/<harness>.R crash-3f2a...
afl-fuzz -i corpus -o .zufuzz/afl -- Rscript fuzz/<harness>.R
# the CI smoke campaign; real sanitizer reports (Docker)
Rscript inst/smoke/run-smoke.R
Rscript docker/verify-sanitizer-path.R
# the sanitizer image (amd64) and Stage 10's evidence in it
docker build -f docker/Dockerfile -t zufuzz-san .
docker run --rm -v "$PWD:/work" -w /work zufuzz-san docker/verify-image.sh /work/verify-out
# probe and provider overhead; Gate B on real packages
Rscript bench/overhead.R
Rscript bench/gate-b-packages.R
# the C provider against LLVM's FuzzedDataProvider.h, under ASan and UBSan
# (ZUFUZZ_FDP_RUNS sets the inputs per method; 10^6 takes about a minute)
make -C tools/fdp driver && tools/fdp/driver
```

The same harness file runs, unchanged, under every engine and under none.

## Architecture

### The model

A harness is an ordinary script: `instrument_package("pkg")`, define
`test_one_input(data)`, call `fuzz(test_one_input)`. Everything users
associate with fuzzing (mutation, corpus, dictionaries, timeouts, memory
limits, parallel jobs, `crash-<sha1>` artifacts) belongs to the engine.
zufuzz implements only R instrumentation, the counter sink, the data provider
and object generator, the launcher, the R-side reproduction tooling, and the
*child* half of one worker-engine protocol.

### Three execution models (design §4)

`fuzz(engine =)` selects one. Only the first two are in this repository.

- **Run-once** (`engine = "none"`, any platform, no engine): read each
  positional file, run the closure under `tryCatch`, record hits, write
  `coverage_out`, **return**. Never kills the process. `replay()` is built on
  it, and it is what makes coverage reporting testable inside `R CMD check`.
  Each input sits in `inflight-<pid>-<n>` while it runs, so `fuzz_file()`
  can stop a hang at its per-input `timeout` and name an input that killed
  R, then resume the batch in a fresh child (design §4, #205, #208).
- **Worker** (`engine = "afl"`, Linux/macOS): `shmat` AFL's 64 KiB bitmap,
  deferred fork server on fds 198/199, then a `repeat` loop **in R**. An
  escaped error writes the sidecar and calls
  `tools::pskill(Sys.getpid(), tools::SIGABRT)`: base R, no compiled
  `abort()`. C routines are leaves that never evaluate R, so no
  `R_UnwindProtect` is needed. Modelled on python-afl.
- **In-process** (`engine = "libfuzzer"`, the companion): `bridge.cpp`
  calls `LLVMFuzzerRunDriver`, which never returns (libFuzzer `exit()`s: 0 on
  budget, 77 on finding, 70 on timeout). The callback runs the closure under
  `R_UnwindProtect`/`R_tryCatch` so no R `longjmp` crosses C++ frames; an
  escaped error `abort()`s. R pre-installs `SIGSEGV`/`SIGILL`/`SIGBUS`
  (skippable with `R_NO_SEGV_HANDLER=1` before R starts) and
  `SIGINT`/`SIGUSR*` handlers, and libFuzzer will not install over an
  existing handler, so the wrapper sets the variable and the bridge resets
  those signals to `SIG_DFL`. `-fork`/`-jobs`/`-minimize_crash` re-exec
  `argv[0]`, so a generated wrapper script re-runs `Rscript harness.R`.

Both campaign modes refuse `interactive()`. With nothing instrumented,
libFuzzer warns "no interesting inputs" and AFL reports no new paths: that is
the unguided baseline and Gate C's control arm; do not mask it.

### Instrumentation (`R/instrument.R`, `R/plan.R`, `R/transform.R`, `src/counters.c`)

Selection is `instrument("pkg::fn")`, `instrument_package(pkg, recursive =)`
(Atheris's `instrument_imports()`), or `instrument_all()`. A conservative AST
rewrite of the selected closures (namespace bindings plus the S3 methods
table; S4/R6/RC are out of scope) plants probes at function entry, block
statements, both `if` outcomes (a synthesized `else` keeps the invisible
`NULL`), and loop-body entry.

Probes are `.Call(<embedded NativeSymbolInfo>, id)` into a routine with three
**sink modes**, fixed when an engine attaches:

| mode | probe body | region registered by |
| --- | --- | --- |
| `none` | `region[id]++` | nobody; read by `coverage_out` |
| `afl` | `map[id ^ prev]++; prev = id >> 1` | the attached supervisor's shm |
| `libfuzzer` | `region[id]++` | the companion, via an exported accessor |

Dense site IDs (Stage 2) give every site its own map slot below 64 K sites,
unlike python-afl's hashing. Edges still collide, as in AFL itself
(`id ^ prev`), and past the map size (65,536 sites) the IDs wrap, with a
`zufuzz_map_wrap` warning when AFL attaches.

Conditions are entered only to rewrite comparison calls (`==`, `!=`,
`identical`, `%in%`, `startsWith`, `endsWith`, string `switch`, fixed
`grepl`/`regexpr`; `R/compare.R`, Stage 9). A site is
`.Call(<C_zufuzz_cmp>, id, info, quote(<call>), environment())`: C
evaluates the original call in the caller's frame, so no frame is added,
and then, only if an engine installed a hook (`zufuzz_set_cmp_hook()`),
R's `cmp_hint()` sends operand bytes as `BYTES`, `MEMMEM` or `INT` hints.
The companion maps them onto libFuzzer's `memcmp`/`memmem`/`cmp8` hooks;
under `none`/`afl` nothing is hooked and no hint is computed (AFL CmpLog is
0.2). Always on, unlike Atheris's opt-in `enabled_hooks`;
`instrument(compare = FALSE)` disables them. Other call arguments are never rewritten, because that changes what
`substitute()` sees. `ZUFUZZ_NO_INSTRUMENT=1` makes `instrument*()` no-ops
(used by `replay()`).

### Reproduction (`R/replay.R`, `R/minimize.R`, `R/launcher.R`, `R/fuzz_function.R`)

Three claims stay distinct: input reproduction (bytes on disk), finding
reproduction (a fresh uninstrumented process reproduces it), and campaign
determinism (same engine, flags, seed and corpus give the same decisions).

`replay()` and `minimize()` are **engine-neutral and work on Windows**: both
run zufuzz's own run-once mode. `minimize()` is an R-side delta-debugging
reducer whose every candidate is confirmed by `replay()` with
`ZUFUZZ_EXPECT_FINGERPRINT` set, the gate that keeps it from switching bugs,
which neither `-minimize_crash` nor `afl-tmin` has. Those two are optional
accelerators (`accelerate = TRUE`) that run first; the gated reducer always
finishes the job.

`fuzz_file()` runs a harness under `processx` and classifies the run as
`budget`, `finding`, `interrupted` or `infrastructure`. Artifact names
(`crash-<sha1>`, sidecars, SHA-1 via `digest`) are identical on every engine;
AFL's `crashes/id:*` are imported into `.zufuzz/artifacts/`, and AFL's own
directory is left untouched so `afl-cmin`/`afl-tmin` keep working.

`fuzz_function(fn, corpus, input, expect)` is the one-liner over a package
function: it generates a harness (function resolved by namespace name, narrow
`expect` classes, raw-or-string adapter) and runs it through `fuzz_file()`.
It exists because `fuzz(zujson::parse, corpus = "corpus")` cannot work
directly (raw input, positional corpus, process exit).

### Sanitizers (`R/sanitizer.R`, `vignette("sanitizers")`)

zufuzz never owns a sanitizer. The 0.1.0 configuration is the worker path:
`afl-fuzz` over a sanitized R build (`rocker/r-devel-san`,
`rocker/r-devel-ubsan-clang`, `wch1/r-debug`). No libFuzzer is in the process
and `counters.c` references no sancov symbol, so nothing conflicts and
nothing is preloaded. The launcher adds the `symbolize=0` and
`abort_on_error=1` that `afl-fuzz` requires to its environment only (#101).
`docker/Dockerfile` is the reference image; `docker/verify-image.R` is the
evidence for design §10 in it.

`R/sanitizer.R` reads a report out of a dead process's log (kind, category,
`SUMMARY:`, top frames, signal) and fingerprints it as kind + category + the
top frame that is neither a sanitizer interceptor nor an R evaluator frame.
`sanitizer_status()` reports `sanitized` only when the runtime is in the
process, mapped or linked into the mapped R executable (clang's, #113);
build flags and `LD_PRELOAD` are evidence, not proof. A crash a campaign
leaves without a sidecar gets one (schema 3, `sanitizer` field) from the
campaign's log or one re-run (`describe_native_findings()`, design §8), and
`replay()` runs under the options it recorded.

The companion's in-process path needs the preload: ASan's runtime
defines the sancov callbacks itself, weakly, and the dynamic linker takes the
first definition in search order, which is why Atheris ships
`asan_with_fuzzer.so`. There, always check libFuzzer's "Loaded N modules (M
counters)" line. `fuzz(gc_torture = TRUE)` is the R-specific complement to
ASan for missing-`PROTECT` bugs, on any engine.

### Layering (design §15)

Dependencies point down and never cross the package boundary upward:
`R/instrument.R` plants probes that call `src/counters.c`; `R/fdp.R` and
`R/objects.R` call `src/fdp.c` **and nothing else**; `R/fuzz.R` uses
`counters.c` and `protocol_afl.c`; `R/launcher.R`, `R/replay.R` and
`R/minimize.R` use `processx` and no native code. The companion depends on
zufuzz and gets the counter region through `R_GetCCallable("zufuzz", ...)`,
not the dynamic linker. It is the only place `LLVMFuzzerRunDriver` or
`src/libfuzzer/` is named, and the only one that loads its DLL with
`library.dynam(local = FALSE)`. It vendors libFuzzer verbatim (a file subset,
`src/libfuzzer/VERSION`) and works around it in `bridge.cpp`, against
libFuzzer's documented interface only, so a replacement is a link-time swap.

### Structured inputs (`R/fdp.R`, `R/objects.R`, `src/fdp.c`)

`fuzzed_data_provider()` splits bytes into typed values; `r_object(...)` plus
`fdp$consume_object(spec)` turns the same bytes into R objects, so a campaign
can search argument *shape*. `draw(spec, n, seed)` generates the same objects
interactively with no engine; `as_seed()` saves a drawn object's bytes into a
corpus; `object_from()` renders a crash artifact back into its object.
Validity levels `strict` and `nasty` are in 0.1.0; `adversarial` (objects that
lie about their class or dim) is deferred, because a crash there is a
hardening note, not automatically a defect. Prior art is hedgehog and fuzzr;
neither is byte-driven, so neither composes with coverage guidance.

### Out of scope for 0.1.0

Native coverage as a supported
feature (track N decides), `sanitizer_build()`, `install_engine()` (0.1.0
prints the package-manager command), a LibAFL backend, comparison tracing on
AFL++, an R custom-mutator API, regex hooks, S4/R6/RC instrumentation, the
`adversarial` validity level, and any campaign engine on Windows (develop,
instrument, replay, minimize and report coverage natively; run campaigns in
WSL). Property testing (`forall()`, `draw_with()`, the
`tests/testthat/_zufuzz/` example database, in-process shrinking,
coverage-steered generation) is design §17 and 0.2.0. Keep new APIs internal
until the roadmap stage that exports them.

## Invariants that are easy to break

- **`zufuzz.so` never references `exit`, `_exit`, `abort`, stdio writes, or
  any `__sanitizer_*` symbol.** `test-symbols.R` enforces it. It is at once
  the CRAN gate (no compiled-code NOTE) and the layering gate (no engine
  dependency in the value layer). A task that seems to need one of those
  calls belongs in the companion.
- **`counters.c` references no `__sanitizer_*` symbol in any sink mode.**
  Registration is the companion's job. That rule keeps zufuzz on CRAN and
  lets a sanitized R build be an AFL++ worker with nothing preloaded.
- **A comparison hint never evaluates anything.** `cmp_hint()` reads only
  literals, `c()` of literals and symbols already forced; never a call, an
  active binding, `...` or `..n`, and it runs only after the call returned
  normally. A hint that would evaluate an operand twice changes the
  target. A failing hint is dropped, never signalled (design §5).
- **Instrumented code reaches users through conditions, so map it back.**
  An error raised by `if`, `while` or `switch` carries the instrumented
  statement as its call; anything that reads a call for a fingerprint or a
  site goes through `unrewrite()` first (`R/compare.R`).
- **`uninstrument()` is refused while libFuzzer holds the region** (#74,
  `zufuzz_region_in_use`). A test that attaches the `libfuzzer` sink thaws
  it before tearing down (`clean_slate()`).
- **`instrument_all()` always excludes zufuzz itself.** The provider, object
  assembly and worker loop run per input; instrumenting them would feed engine
  execution back as target coverage.
- **An object is a pure function of the bytes: no R RNG, no clock.** That is
  what lets an engine's mutator edit structure, minimization shrink objects,
  and `draw()` reproduce them with no engine.
- **The byte-to-value mapping exists once, in `src/fdp.c`.** `draw()` and
  `fdp$consume_object()` are two front doors onto it; a pure-R second
  implementation would drift and break "same bytes, same object". Whether
  assembly stays in R is provisional on Stage 12's benchmarks.
- **Classification reads the artifact directory; the exit code only
  corroborates.** Engines disagree about exit codes and none is ground truth.
- **Sanitizer fingerprints follow three rules each learned the hard way.**
  UBSan's `SUMMARY` has no `in <function>` part; a LeakSanitizer report is a
  configuration fault, not a finding (zufuzz disables LSan on purpose); the
  fingerprint excludes the build path, or every reproduction in another tree
  reads as a different bug. A bare signal is recorded but never
  fingerprinted, so `minimize()` refuses it. Frames from glibc's fortified
  string wrappers (`string_fortified.h`, anything under `/usr/include/`) are
  filtered: an overflow through `memcpy` reports the wrapper first, and that
  frame is the same for every such overflow.
- **Sanitizer fixtures are real compiler output.** The fortified-wrapper bug
  was invisible to every hand-written fixture and only appeared once
  `docker/verify-sanitizer-path.R` produced a real glibc report, and gcc's
  UBSan report, which has no `SUMMARY`, read as nothing until one was
  captured (#57). Never replace `tests/testthat/fixtures/sanitizer/` with
  invented text; refresh the `linux-*.log` four from the artifact of
  `sanitizer.yaml`'s `captured-logs` job (`docker/capture-sanitizer-logs.R`),
  all from one run, with its `linux-captured.PROVENANCE`.
- **`src/fdp.c` and `src/counters.c` keep an R-free core.** Their R entry
  points sit under `#ifndef ZUFUZZ_CORE_ONLY` and the core is declared in
  `src/zufuzz_core.h`, so `tools/fdp/` links the provider and counters
  without R and compares them with LLVM's `FuzzedDataProvider.h` (vendored,
  `tools/fdp/PROVENANCE`) and a model. A difference from LLVM is a bug
  until it is one of the deviations D1 to D7 in design §11 and
  `tools/fdp/check.h`. A failed allocation in the core returns NULL having
  freed what it took; the R glue raises `zufuzz_alloc_error`.
- **A forked AFL child never runs R's exit path.** `quit()` in a child
  deletes the fork server's `tempdir()` and runs exit finalizers (#39). The
  child writes a done byte and dies of `SIGKILL` (`afl_child_exit()`); the
  fork server reports that as exit 0. `tests/testthat/fixtures/mock-afl.R`
  is the supervisor the tests use for this and for the protocol's short
  words; it always runs in a subprocess.
- **Anything that can kill a process is tested only in a subprocess**
  (crash fixtures, hangs, `pskill`, `abort()`), through `fuzz_file()` or
  processx, never inside the testthat process.
- **`R CMD check` never starts a campaign.** Every engine-dependent test is
  `skip_if_not(engine_available(...))`, and every campaign example is under
  `@examplesIf`. `.zufuzz/` is created by `fuzz()` and `fuzz_file()`, never
  by a test or example.
- **Feedback tests are deterministic.** Fixed seeds and budgets (`-seed`/
  `-runs`, or AFL's `-s`/`-E`) on fixtures built to be solved inside that
  budget; stochastic discovery belongs in `bench/`.
- **The launcher is driven with real harness fixtures, not a mock.** Run-once
  is itself a real engine, and ordinary fixtures produce every `stop_reason`;
  a simulated supervisor would test the simulation.
- **The `unlockBinding` NOTE stays visible.** Replacing a binding in a locked
  namespace is what an instrumentation package does; hiding it behind
  `get("unlockBinding", baseenv())` would hide binding surgery from a CRAN
  reviewer. `cran-comments.md` explains it.
- **CRAN policy applies to every addition:** no install-time downloads, no
  shipped binaries, writes only to `tools::R_user_dir()` with consent.

## Testing

- No external conformance suite: the oracles are real engines' behaviour
  (AFL++ in CI's engine job), real sanitizer output (`fixtures/sanitizer/`,
  `docker/`), and replay in a fresh process.
- `helper-subprocess.R` runs code in a fresh `Rscript` against the
  *installed* zufuzz (`ZUFUZZ_TEST_LIB`); without an installed copy those
  tests skip with a reason.
- `fixtures/harness-*.R` are the real harnesses the launcher, replay and
  minimizer tests drive, one per `stop_reason` or failure shape.
- `fixtures/utf8/UTF-8-test.txt` is Markus Kuhn's stress file, vendored
  unmodified under CC BY 4.0 (`inst/COPYRIGHTS`, its `PROVENANCE`); it is
  deliberately invalid UTF-8, so never re-encode it.

## Continuous integration

The shared workflows this package calls:

- `R-CMD-check.yaml`: `r-cmd-check.yml` with `nosuggests` on, and a second
  job, `afl-engine`, the only leg with a real engine: one Ubuntu leg whose
  `pre-install` (`tools/ci/install-afl-engine.sh`) installs AFL++ from apt,
  so the `engine_available("afl")` tests execute, and builds the same
  release's `afl-showmap` with POSIX shared memory, which
  `ZUFUZZ_AFL_SHOWMAP_POSIX` names for the edge-map test. Every other leg
  has no engine, the configuration CRAN checks in.
- `native-checks.yml`: `sanitizers.yml`, `valgrind.yml`, `lto.yml`,
  `gctorture.yml`, `rchk.yml`, `analyzers.yml` and `cran-special.yml` over
  the four C files.
- `gctorture.yml`, dispatch only: `gctorture.yml` at a chosen step, 20 by
  default, for a stage that changes the C layer to run before it merges:
  `gh workflow run gctorture.yml --ref <branch> -f step=20`.
- `coverage.yaml`: `coverage.yml` with `native: true`, pinned to a commit,
  with its badge on `gh-pages` because `main` takes no direct pushes.
- `format.yaml`: `air format . --check`, gated by `changes.yml`.
- `assurance.yaml`: `assurance.yml`, which checks
  [`.agents/assurance.md`](.agents/assurance.md).
- `pkgdown.yaml`: `pkgdown.yml`, which keeps `CLAUDE.md` off the site.
- `cran-release.yaml`: `cran-release.yml`, pinned to a commit.

- `alloc-failure.yaml`: `alloc-failure.yml` over `tools/alloc-exercise.R`,
  weekly and on dispatch; an injected failure must end in
  `zufuzz_alloc_error` or R's own allocation error, and `min-target-hits`
  keeps it reaching zufuzz's C.
- `mutation.yaml`: `mutation.yml` over `src/fdp.c` and `src/counters.c`,
  with `tools/fdp/driver` as the test, on dispatch only. Survivors are
  read, never gated.
- `fuzz.yaml`: `fuzz.yml` over `tools/fdp/harness.cpp` (the provider and
  counters against LLVM and a model, with a reach floor), plus two jobs of
  its own gated by `changes.yml`: `driver` runs `tools/fdp/driver` at 10^6
  inputs per method, and `self` runs zufuzz on itself under AFL++ over
  `tools/fuzz/harness-*.R` (design §14), 60 seconds each on a pull
  request and 300 in the full profile.

The package's own, each gated by `changes.yml`:

- `fuzz-smoke.yaml`: a real bounded campaign (`inst/smoke/run-smoke.R`)
  under AFL++ and under the companion, built at `docker/Dockerfile`'s
  `COMPANION_REF` (macOS in the full profile only), because `R CMD check`
  must never start one.
- `sanitizer.yaml`: the sanitized worker path end to end
  (`docker/verify-sanitizer-path.R`, strict), Linux only: macOS's System
  Integrity Protection strips `DYLD_INSERT_LIBRARIES`. r-actions'
  `sanitizers.yml` runs the test suite under ASan; this proves a real
  sanitized process writes the report `R/sanitizer.R` parses. Its
  `captured-logs` job builds a fixture with gcc and clang under ASan and
  UBSan, reads each report to its known answer, and uploads the logs. Its
  `docker-image` job, in the full profile only, builds `docker/Dockerfile`
  and runs `docker/verify-image.sh` in it: the worker path and both
  companion configurations over `docker/fixture/zufuzzasan`, and the
  `use_sigaltstack=0` question. It uploads the logs, artifacts and sidecars
  as `sanitizer-image`.
- `targets.yaml`: zufuzz on a real package, zutoml under AFL++
  (`tools/targets/zutoml/`, design §14), on dispatch and in the full
  profile only. zutoml from GitHub at a pinned commit, built with ASan and
  UBSan and the runtime preloaded; a seeded campaign with a fixed `-E`,
  run twice for the same fingerprints; Python's `tomllib` over the corpus
  (`reference.py`); and three planted defects, each caught by its oracle.
  Its `companion` job runs the same under the companion over zutoml built
  plain (`run.R --engine=libfuzzer`), and `compare` runs Gate C's
  guided-against-unguided comparison (`bench/zutoml/`, 30 seeds over six
  jobs). zutoml is not a dependency of zufuzz in either direction.
- `gate-b.yaml`: Gate B's differential (`bench/gate-b-packages.R`) over
  digest, withr, glue and vctrs, each of which must show no difference
  instrumented, and withr and digest with a planted defect, each of which
  must show one; on dispatch, weekly and in the full profile only.

zufuzz's weekly slot is Saturday 13:00 UTC: R-CMD-check at 13:29,
coverage at 13:41, native-checks at 13:59, each in the full profile. Run the
full set on demand with `gh workflow run R-CMD-check.yaml --ref main` and
`gh workflow run native-checks.yml --ref main`.
