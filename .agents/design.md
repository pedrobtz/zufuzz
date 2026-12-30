# zufuzz: coverage-guided fuzzing for R, in the style of Atheris and Ruzzy

**Status:** design, third revision, 2026-09-11; amended 2026-10-31 with §17,
the 0.2.0 property-testing scope (nothing in §17 is 0.1.0 work). The
roadmap's progress tracker records what is implemented.
**Companion:** [roadmap.md](roadmap.md) (stages, gates, and completion criteria).

The third revision changes the *packaging*, not the model: the engine leaves
the CRAN package. §1 has the table of what changed and why; §13 and §15 carry
the new layout. Instrumentation (§5), the provider and generator (§11), the
reproduction guarantees (§9), and the harness rules (§3) are unchanged from
the second revision.

## 0. Goal and the model we are copying

`zufuzz` should give an R developer what [Atheris](https://github.com/google/atheris)
gives a Python developer and [Ruzzy](https://github.com/trailofbits/ruzzy) gives a
Ruby developer: write a small `test_one_input(data)` function, run it under
libFuzzer, and get coverage guidance for interpreted code, sanitizer-detected bugs
in native code, dictionaries, corpus management, crash artifacts, timeouts, memory
limits, minimization, and parallel jobs. On top of that, add the pieces that are
specific to R: structured replay, finding metadata, a conservative crash
fingerprint, and detection of R-specific bug classes (GC/PROTECT errors) that no
sanitizer sees.

Both reference projects share one architecture — an in-process bridge that
links libFuzzer and drives it through `LLVMFuzzerRunDriver` — and the second
revision adopted it wholesale. The third revision keeps that model and splits
the *packaging*, because CRAN's rules for compiled code, and an R audience on
Windows and stock toolchains, make a single package impossible:

```text
harness script                          Rscript harness.R corpus/ …
  |  test_one_input(bytes)              <- user code, in-process
  v
zufuzz  (CRAN)                          engine-neutral front end
  |  - instruments R code so probes bump a counter region (counters.c)
  |  - FuzzedDataProvider and R object generation (fdp.c)
  |  - fuzz(): run-once mode, or the persistent loop of an attached supervisor
  |  - fuzz_file() / engines(): find an engine, launch, classify, sidecars
  |  - replay(), minimize(): engine-neutral, R-side
  |  - NO exit(), abort(), stderr writes, or vendored engine in zufuzz.so
  |
  |   seam 1: counter region  (address + size + sink mode)
  |   seam 2: launcher        (argv, artifact directory, exit classification)
  |
  +--> zufuzz.libfuzzer (r-universe)    in-process: vendored libFuzzer, bridge.cpp,
  |                                     LLVMFuzzerRunDriver, signals, unwind, abort(),
  |                                     preload object. Linux + macOS. Recommended.
  +--> AFL++ (SystemRequirements)       worker: zufuzz speaks the fork-server /
  |                                     shared-memory protocol itself (~100 lines of
  |                                     C, nothing vendored); afl-tmin, afl-cmin reused.
  +--> (none)                           Windows, or nothing installed: run-once mode,
                                        replay, minimize, provider, generator, coverage.
```

The important consequence is unchanged: **zufuzz implements no mutator, no
corpus store, no scheduler, and no timeout supervisor.** It implements the R
instrumentation, the counter sink, the R-side data provider, the R-side
reproduction tooling, the launcher, and — new in this revision — the *child*
half of one worker-engine protocol. The libFuzzer bridge is exactly what the
second revision described, moved into a companion package where
`R CMD check`'s compiled-code NOTE does not matter.

Prior art for the split is Atheris itself: `atheris.native` (instrumentation,
provider; no libFuzzer linked) is a separate extension from
`atheris.core_with_libfuzzer`, and `LoadCoreModule()` chooses at run time. For
the worker half, python-afl implements AFL's fork server and coverage bitmap
for Python in 235 lines of Cython, with a 22-line shell launcher.

How those pieces are layered — which parts are C, which are R, which package
each lives in, and which work without any engine — is §15.

### Feature parity target

Cells reflect each project's public README at time of writing; verify before
quoting externally.

| Capability | Atheris | Ruzzy | zufuzz 0.1 | zufuzz later |
| --- | --- | --- | --- | --- |
| libFuzzer engine, flags, corpus dirs, `-dict`, artifacts | yes | yes | yes, through the `zufuzz.libfuzzer` companion package | |
| Second engine, worker-process, no clang and no vendored C++ | — | — | AFL++ via `engine = "afl"` | |
| Runs with no engine installed (replay, minimize, generate, coverage) | no | no | yes | |
| Interpreted-code coverage feedback | bytecode rewriting | Ruby `TracePoint` | R AST rewriting → 8-bit counters | |
| Comparison tracing for interpreted code (solves magic bytes) | yes (bytecode `COMPARE_OP` tracing; not prominent in its README) | — | yes (`==`, `identical`, `%in%`, `startsWith`, `switch`, fixed `grepl`) | regex hooks |
| `FuzzedDataProvider` | yes | yes | yes | |
| Native extensions under ASan/UBSan | yes (Clang, preload) | yes (Clang, preload) | documented configurations; the worker path needs no preload; preload helper in the companion | `sanitizer_build()` |
| Native coverage (`-fsanitize=fuzzer-no-link`) | yes | yes | feasibility track N | supported |
| Custom mutator / crossover | yes | — | bridge exports the hooks | R-level API |
| `-jobs`, `-fork`, `-merge`, `-minimize_crash` | not documented | not documented | libFuzzer via re-exec wrapper in the companion (**unproven — companion Stage E1 gate**); AFL++ `-M`/`-S`, `afl-cmin`, `afl-tmin` | |
| Instrument everything already loaded | `instrument_all()` | — | `instrument_all()`, zufuzz self-excluded | |
| Instrument a module and its dependencies | `instrument_imports()` (import hook) | — | `instrument_package(recursive = TRUE)` over `Imports`/`Depends` | |
| Coverage report from a campaign | `-atheris_runs` + `coverage.py` | — | `fuzz(coverage_out =)`, zufuzz's own site report (§6) | |
| Uncaught exception → crash artifact | yes | yes | yes, plus JSON sidecar | |
| Structured replay and finding metadata | — | — | yes | |
| One-liner over a package function (`fuzz_function()`) | — | — | yes | |
| Byte-driven generation of native language objects | — | — | yes (`r_object()`) | `adversarial` level |
| Interactive generation without the engine | — | — | yes (`draw()`) | |
| Fingerprint-gated minimization (same bug only) | — | — | yes | |
| RNG reset per input | — | — | yes | |
| GC torture for PROTECT bugs | n/a | n/a | yes | |
| Property-based testing over the same bytes: `forall()`, example database, in-process shrinking, coverage-steered generation | — (Hypothesis has it for Python) | — | — | 0.2.0, §17 |
| Windows | no | Docker only | installs and checks clean; instrument, provider, generator, replay, minimize, coverage all work; no campaign engine (WSL documented) | |

### Where we deliberately differ from Atheris

Four differences are choices, not omissions, and each has a reason rooted in R:

- **No `instrument_imports()` equivalent by import hook.** R has no import-time
  hook comparable to Python's; namespaces are loaded, not imported. The intent
  — "instrument this and what it pulls in" — becomes
  `instrument_package(pkg, recursive = TRUE)`, walking `Imports`/`Depends`
  after `library()`. Document the timing requirement: selection happens after
  loading, before `fuzz()`.
- **`instrument_all()` must exclude zufuzz itself.** Atheris can instrument
  every loaded Python function safely because its engine is C. Parts of zufuzz
  that run per input — the provider, object assembly, the callback wrapper —
  are R, so instrumenting everything would feed the engine's own execution
  back as target coverage. `instrument_all()` therefore always excludes
  `zufuzz`, and excludes base and recommended packages by default (opt in with
  `include_base = TRUE`, and expect noise and cost).
- **Comparison hooks are always on, not opt-in.** Atheris gates `"RegEx"` and
  `"str"` behind `enabled_hooks` as experimental. zufuzz applies its fixed
  comparison list inside instrumented closures by default, because solving
  string equality is the main reason R feedback is worth having; the escape
  hatch is `instrument(compare = FALSE)` when a semantic difference is
  suspected. Regex hooks stay deferred, as in Atheris.
- **Sanitized-R story is better than Atheris's.** Atheris needs CPython patch
  files (documented for 3.8.6 only) for full native coverage. R already has
  community sanitized builds (`rocker/r-devel-san`, `wch1/r-debug`), so
  Configuration A (§10) avoids patching an interpreter entirely.

One area where zufuzz claims **more** than Atheris, and must therefore prove
it: Atheris documents neither `-fork` nor `-jobs`, plausibly because
re-executing an interpreter script through `argv[0]` is awkward. libFuzzer
builds its re-exec command from the original `argv` (`Command Cmd(Args)`), so
the wrapper-script approach should work — but it is unverified, and companion
Stage E1 does not complete until `-fork`, `-jobs`, and `-minimize_crash` all
re-exec correctly. If they cannot, drop the claim rather than shipping it.
The AFL++ engine does not have this problem: `afl-fuzz -M/-S` parallelism is
separate processes by construction.

## 1. What changed between revisions, and why

### First → second revision (the engine)

| First revision | Second revision | Reason |
| --- | --- | --- |
| Custom R mutation engine, C coverage collector, libFuzzer "evaluated later". | libFuzzer vendored into `src/` and driven through `LLVMFuzzerRunDriver`. | Parity with the reference projects; removes ~half the roadmap; libFuzzer's mutator, TORC/value profile, and length control are far beyond what a first R engine would reach. Precedent for vendoring libFuzzer source: Rust `libfuzzer-sys`, Java Jazzer. |
| Supervised persistent callr worker with one-input-at-a-time IPC. | In-process execution, as in Atheris/Ruzzy. Crash resilience via libFuzzer `-fork`/`-jobs` and a thin `Rscript` launcher for in-session use and CI. | Per-input IPC was the dominant cost risk of the old design. libFuzzer's `-timeout` (SIGALRM) and `-rss_limit_mb` already cover non-cooperative hangs and memory blow-ups without a supervisor. |
| Harness = file whose last expression is a manifest list; closures forbidden. | Harness = ordinary R script that calls `zufuzz::fuzz(test_one_input)`; run with `Rscript harness.R corpus/ -flags`. | Same shape as `python target.py corpus/` and `ruby target.rb corpus/`. Closures are fine because nothing is serialized across processes. |
| Explicit function selection only, no package-wide instrumentation. | `instrument_package("pkg")` instruments every namespace closure the conservative transformer supports, plus S3 method table entries; explicit selection remains available. | `covr` rewrites whole packages this way across CRAN; scale is not the transparency risk, unsupported constructs are, and the transformer already skips those. |
| No comparison feedback; long string comparisons acknowledged as unsolvable. | Comparison probes forward to `__sanitizer_cov_trace_cmp*` and `__sanitizer_weak_hook_memcmp/strcmp/memmem`. | This is the single most important Atheris feature for interpreted targets. |
| Structured data consumer deferred. | `fuzzed_data_provider()` in 0.1, mirroring the LLVM/Atheris provider. | Most real harnesses need more than one string. |
| Fresh-worker confirmation of every coverage discovery. | Dropped. libFuzzer tolerates unstable coverage by design. | It existed to protect a custom scheduler that no longer exists. |
| Custom SHA-256 corpus, locks, atomic publication. | libFuzzer's corpus and artifact conventions (SHA-1 names, `crash-`/`timeout-`/`oom-` prefixes, `-artifact_prefix`). zufuzz adds JSON sidecars. | Compatibility with OSS-Fuzz/ClusterFuzz-style tooling and with what users of Atheris already know. |
| Minimization implemented from scratch with a conservative fingerprint. | `-minimize_crash=1` driven by libFuzzer, made conservative by an expected-fingerprint gate in the bridge. | Keeps the good idea (never switch bugs while shrinking) at a fraction of the cost. |

### Second → third revision (the packaging)

Every row below was decided on measurements or on reading the prior art's
source, not on general impressions; the specific evidence is in the Reason
column so it is not re-litigated.

| Second revision | Third revision | Reason |
| --- | --- | --- |
| One package; libFuzzer vendored into `src/`; "CRAN is not a 0.1.0 target". | CRAN package `zufuzz` contains no engine. `zufuzz.libfuzzer` (r-universe) carries the vendored engine, `bridge.cpp`, signals, unwind, `abort()`, preload. | `R CMD check` NOTEs compiled code that calls `exit`/`abort`/`_exit` or writes to stderr, and CRAN requires justification — hardest for the package's *own* `abort()`. Splitting puts every such call in a package that is never submitted. Same split as Atheris `native` vs `core_with_libfuzzer`. Vendoring itself was never the problem: the engine is ~100 KB gzipped (less than `processx`) and compiles clean on stock Apple clang with zero diagnostics. |
| libFuzzer only. | Engine abstraction with exactly two seams — counter sink and launcher — behind `engine = c("auto", "libfuzzer", "afl", "none")`. The AFL++ *child* protocol is implemented inside `zufuzz` in plain C. | The seams are cheap (python-afl: 235 lines), and the worker model runs on a stock-GCC Linux box, and inside a sanitized R build, with nothing vendored and no preload. A second engine must reach zufuzz through a coverage interface that is stable and externally observable — AFL's is a flat `uint8_t[65536]` behind `__AFL_SHM_ID`, unchanged for a decade. Considered and rejected: **LibAFL** (requires *nightly* Rust and `llvm-tools`; ~680 crates in `Cargo.lock`; CRAN's Rust policy expects ≥ 2-year-old cargo); **clang-supplied libFuzzer** (Apple clang ships ASan and profile runtimes and no fuzzer archive at all — measured; Atheris and Ruzzy both document the resulting "install LLVM from Homebrew" tax); **a minimal in-package engine** (the first revision; still rejected, see §2). |
| `fuzz()` never returns. | `fuzz()` returns only in run-once mode. Under an attached supervisor it runs the persistent loop *in R*; under the companion it never returns, as before. | A loop in R needs no `R_UnwindProtect` in the CRAN package: escaped errors are caught by `tryCatch` in the loop, the sidecar is written, and the process signals the crash with `tools::pskill(Sys.getpid(), tools::SIGABRT)` — base R, no compiled `abort()`. |
| `minimize()` drives libFuzzer `-minimize_crash=1` behind the fingerprint gate. | Engine-neutral R-side reducer with the same gate; `-minimize_crash` and `afl-tmin` are accelerators when present. | Must work on Windows and with no engine. Neither libFuzzer's minimizer nor `afl-tmin` has the fingerprint gate: both treat any death as "still crashes" and will silently switch bugs while shrinking. |
| `fuzz_file()` classifies by libFuzzer's exit code. | Classifies by scanning the artifact directory; the exit code corroborates. | Only libFuzzer encodes the outcome in its exit status; `afl-fuzz` exits 0 whether or not it found crashes, and run-once mode returns normally by design. Artifacts on disk are the one piece of evidence every engine produces. |
| `coverage_out` is dumped from an `atexit` handler in the bridge. | `coverage_out` is a property of run-once mode: run a set of inputs once, report what they reached. Engine-free. | Supervisors stop workers with `SIGKILL`, so `atexit` never fires. Run-once is deterministic, testable inside `R CMD check`, and works on Windows. The companion keeps its `atexit` dump as an extra. |
| SHA-1 from the vendored `FuzzerSHA1.cpp`. | `digest::digest(algo = "sha1", serialize = FALSE)`. | The vendored engine left the CRAN package; artifact names stay libFuzzer-compatible. |
| Windows: engine disabled, replay only. | Windows: the whole CRAN package minus campaigns; `engines()` says so explicitly. | libFuzzer's Windows sources are MSVC-only (`__pragma(comment(linker, "/alternatename:…"))`, `__declspec(allocate(…))`) and cannot build under Rtools' mingw; AFL++ is WSL; LibAFL needs nightly Rust plus MSVC-style sancov flags. Nothing exists for the Rtools toolchain. Record that, rather than "ideally a Windows backend". |
| Sanitized configurations need a preload object. | Worker path: a sanitized R build simply *is* the worker — no libFuzzer in the process, no sancov symbol conflict, no preload. Companion path unchanged (§10). | The preload exists only because libFuzzer and the ASan runtime both define the sancov callbacks. The worker child references none of them. |

What did **not** change: the conservative AST transformation rules, the
`substitute()` hazard analysis, the harness oracle rules, the three reproduction
guarantees, the conservative fingerprint, the raw-bytes-first rule for text, the
benchmark discipline, the gate mindset, and the whole design of the libFuzzer
bridge — which now lives in the companion package, verbatim.

### Third revision → 2026-10-31 amendment (property testing, 0.2.0)

Scope added, nothing in 0.1.0 changed. §17 has the design; this table has
the three places where it touches a recorded position.

| Third revision | Amendment | Reason |
| --- | --- | --- |
| §11: "use `hedgehog` for expressive properties over well-formed values; use zufuzz when you want coverage to find the shape." | zufuzz 0.2.0 gains `forall()`, a property-testing front end over the same bytes; `hedgehog` stays the recommendation for stateful (`command()`) testing and for generator algebras with integrated shrinking of composed values. | `hedgehog` 0.2 (2025-11-03) is alive and does QuickCheck well; what no R package does is Hypothesis's model — every generator a deterministic function of a byte stream, so shrinking is generic, a fuzz corpus seeds property tests, failing examples persist and replay first, and coverage steers generation. zufuzz already implements the byte stream (§11), the gated reducer (§9) and per-input R coverage with no engine (§6); the front end is a few hundred lines of R over them. A sibling package would be calls into this one. |
| §0: "zufuzz implements no mutator, no corpus store, no scheduler." | Unchanged for campaigns. Inside `forall()` only, a bounded generation strategy: five byte operators over examples kept in memory for new coverage, at most `examples` runs, nothing on disk (§17, decision P4). | The rule rejected an in-package *campaign* engine competing with libFuzzer and AFL++ over hours. A unit test runs where no engine can — CRAN's check machines, Windows, an interactive session — and a hundred steered examples there is a different product. Gate P removes P4 if it finds nothing fresh draws do not. This is the row most worth a second look. |
| §9: `minimize()` confirms every candidate by `replay()` in a fresh process. | One reducer, two oracles: the fresh-process oracle for crash artifacts (unchanged), an in-process `tryCatch` oracle for property failures, which are R errors and never kill the process. | A process per candidate is right for a crash and too slow for a test that must finish inside `R CMD check`. The fingerprint gate is kept in both. |
| §8: regression fixtures (`tests/testthat/fixtures/fuzz/issue-17.bin`) are committed and replayed by hand-written tests. | An example database, `tests/testthat/_zufuzz/`, written by `forall()` on failure outside `R CMD check` and replayed first on every run. | testthat's `_snaps/` is the precedent for a committed, test-written directory; read-only under check keeps §13's "tests write only under `tempdir()`". |

## 2. Product boundary

### 0.1.0 includes

**`zufuzz` (CRAN):**

- `fuzz(test_one_input, engine =)`: the harness entry point. Run-once mode
  with no engine; the persistent loop under an attached AFL++ supervisor;
  in-process libFuzzer when the companion is loaded.
- `instrument()` / `instrument_package(recursive =)` / `instrument_all()`:
  R coverage feedback via AST rewriting into a counter region whose sink is
  chosen by the engine, plus comparison tracing (libFuzzer engine; see §5).
- `coverage_out`: a JSON report of the sites a set of inputs reached,
  produced by run-once mode. Not `covr`-compatible (§6, decided 2026-12-09).
- `fuzzed_data_provider()`: deterministic structured consumption of raw bytes.
- `r_object()` / `$consume_object()` / `draw()` / `as_seed()` / `object_from()`:
  byte-driven R object generation at `strict` and `nasty` levels, usable in a
  campaign and in an interactive session.
- Uncaught R error → diagnostic, JSON sidecar, `crash-<sha1>` artifact, on
  every engine.
- `engines()`: which engines are available, where each was found, and what to
  install for the rest.
- `fuzz_file(engine =)`: launcher that runs a harness under the chosen engine,
  classifies the outcome from the artifact directory, and returns a
  `zufuzz_result`.
- `fuzz_function()`: the one-liner over a package function.
- `replay()`: fresh-process, uninstrumented execution of an artifact through
  the same harness — zufuzz's own run-once mode, so it needs no engine.
- `minimize()`: engine-neutral, fingerprint-gated reduction; uses
  `-minimize_crash` or `afl-tmin` to go faster when they exist.
- The AFL++ child protocol (fork server, shared-memory bitmap, persistent
  mode) in plain C, dormant unless a supervisor is attached.
- Optional per-input RNG reset and GC torture.
- Documented sanitizer configurations (§10): the worker path with a sanitized
  R build needs nothing else; the companion path is documented with it.
- Installs, loads, and passes `R CMD check --as-cran` with no compiled-code
  NOTE on Linux, macOS, and Windows, with no engine present.

**`zufuzz.libfuzzer` (r-universe):**

- Vendored libFuzzer from a pinned LLVM release; `bridge.cpp`;
  `LLVMFuzzerRunDriver`; signal reset; unwind protection; `abort()` on an
  escaped error with the fingerprint gate; the re-exec wrapper for
  `-fork`/`-jobs`/`-minimize_crash`; `preload_path()`. Linux and macOS.
- Everything §4's in-process section and §10's preload section describe.

### 0.1.0 excludes

Native coverage feedback as a supported feature (track N decides), the
`adversarial` validity level (needs its triage policy proven first),
`sanitizer_build()`, `install_engine()` (0.2 — 0.1 prints the package-manager
command), a LibAFL backend, comparison tracing on the AFL++
engine (needs CmpLog map writing; 0.2), an R-level custom mutator API, regex
hooks, S4/R6/RC method instrumentation, any campaign engine on Windows, and
property testing — `forall()`, the example database, in-process shrinking
and coverage-steered generation — which is 0.2.0 (§17).

A minimal in-package engine — the only route to native Windows campaigns —
stays rejected. It is the first revision's design; it would be a mutator,
corpus, and scheduler owned forever and outperformed by every engine above.
The two seams mean it could be added later as one more backend without
touching anything else, so the decision is reversible without being paid for.

`zufuzz` complements unit and property tests. It supplies input search and
feedback; the harness defines the correctness property.

## 3. Harness and public API

### A harness is a script

```r
# fuzz/parse_json.R
library(zufuzz)
library(zujson)

instrument_package("zujson")           # no-op when ZUFUZZ_NO_INSTRUMENT=1 (replay)

test_one_input <- function(data) {
  fdp <- fuzzed_data_provider(data)
  text <- fdp$consume_string(fdp$remaining_bytes())
  parsed <- tryCatch(zujson::parse(text), zujson_error = function(e) NULL)
  if (!is.null(parsed)) {
    # invalid input may be rejected; a round-trip failure may not
    stopifnot(identical(zujson::parse(zujson::serialize(parsed)), parsed))
  }
}

fuzz(test_one_input)                    # args default to commandArgs(trailingOnly = TRUE)
```

```sh
Rscript fuzz/parse_json.R fuzz/corpus/parse_json -max_len=4096 -dict=fuzz/json.dict -timeout=10
Rscript fuzz/parse_json.R crash-3f2a...        # a file argument = zufuzz's run-once mode; needs no engine
Rscript fuzz/parse_json.R -jobs=4 -fork=4 fuzz/corpus/parse_json          # companion engine
afl-fuzz -i fuzz/corpus/parse_json -o .zufuzz/afl -x fuzz/json.dict -- Rscript fuzz/parse_json.R   # AFL++ engine, same file
```

Rules the harness must follow, unchanged from the first revision:

- `test_one_input` receives one raw vector and its return value is ignored.
- Catch *expected* rejection narrowly around the call allowed to reject. Never
  wrap the whole body in a generic handler. There is no `expected = "error"`.
- Any condition of class `error` that escapes is a finding. Warnings follow R's
  normal policy unless the harness promotes them.
- Per-input state is the harness's job; there is no `reset` hook. Do it inline
  (it is one function call) or via `fuzz(before_each = fn)`.
- External effects (files, network) must be deliberate and use fixtures.

### Public functions

```r
fuzz(
  test_one_input,
  args = commandArgs(trailingOnly = TRUE),
  ...,                                  # engine flags as named args: max_len = 4096, dict = "x.dict"
  engine = c("auto", "libfuzzer", "afl", "none"),
  before_each = NULL,                   # zero-arg closure, run before each input, uncounted
  rng_seed = NULL,                      # integer: restore this R RNG state before each input
  gc_torture = FALSE,                   # TRUE or an integer step for gctorture2()
  artifact_dir = NULL,                  # default ".zufuzz/artifacts/"
  coverage_out = NULL,                  # run-once mode: write the hit-site report here
  quiet = FALSE
)

instrument(..., compare = TRUE)         # "pkg::fn", "pkg:::fn", or a bare name in the calling env
instrument_package(pkg, exclude = character(), recursive = FALSE,
                   compare = TRUE)
instrument_all(exclude = character(), include_base = FALSE,
               compare = TRUE)          # zufuzz always excluded
instrumentation_report()                # what was selected, replaced, skipped, and how many sites
uninstrument()                          # put every original back

fuzzed_data_provider(data)             # $consume_object(spec) included
r_object(types, max_len, max_depth, validity, ...)   # declarative spec
draw(spec, n = 1, seed = NULL, bytes = NULL)         # interactive; no engine needed
as_seed(x, corpus)                     # save a drawn object's bytes as a corpus seed
object_from(artifact, spec)            # render an artifact back into the R object

engines()                              # data frame: engine, available, found_at, install hint
engine_available(engine)               # logical; what tests and fuzz_file() consult

fuzz_file(path, corpus = NULL, args = character(), ..., engine = "auto",
          time_limit = Inf, runs = Inf, artifact_dir = NULL, env = character(),
          quiet = FALSE)
fuzz_function(fn, corpus = NULL, ..., input = c("raw", "string"),
              expect = character(), instrument = NULL, harness_out = NULL)
replay(harness, input, instrument = FALSE, expect = NULL, timeout = 60)
minimize(harness, finding, out = NULL, runs = 1000, accelerate = TRUE,
         timeout = 60)

sanitizer_options()                    # the ASAN_OPTIONS, UBSAN_OPTIONS of §10
sanitizer_status()                     # is a sanitizer runtime in this process
```

The signatures above are the ones 0.1.0 exports (checked against the
formals in Stage 20, 2026-12-24). `sanitizer_options()` and
`sanitizer_status()` were exported in Stage 20 (#120).

`zufuzz.libfuzzer` adds only `preload_path()` (§10); its engine is selected
through `fuzz(engine = "libfuzzer")` or `engine = "auto"` when its namespace
is available.

**Engine resolution** for `engine = "auto"`, in order: an attached AFL++
supervisor (`__AFL_SHM_ID` in the environment) → the `zufuzz.libfuzzer`
namespace, if installed → `none` (run-once). `fuzz_file()` resolves the same
way for what to *launch*, but from `options(zufuzz.engine)`,
`ZUFUZZ_AFL_PATH`, the companion namespace, then `Sys.which("afl-fuzz")`;
`engines()` prints that search. *Not so in 0.1.0 (Stage 20, #142):*
`fuzz_file(engine = "auto")` resolves as `fuzz()` does, so it launches
run-once unless the caller is itself under a supervisor, and
`fuzz_file(engine = "libfuzzer")` returns `infrastructure`; ask for
`"afl"` by name, and run the companion through a harness that asks for it.
`?fuzz_file` says so.

**Flags** go to the engine verbatim. Under `libfuzzer`, `args` is passed after
zufuzz's defaults and named `...` become `-name=value`, appended after `args`
so explicit R arguments win; positional entries are corpus directories or
input files, as in libFuzzer; defaults are `-artifact_prefix=.zufuzz/artifacts/`,
`-print_final_stats=1`, `-timeout=25`. Under `afl`, `fuzz_file()` builds the
`afl-fuzz -i <corpus> -o <out> -t <timeout> -x <dict> -- Rscript harness.R`
line and sets `AFL_SKIP_BIN_CHECK=1` (the target is not an afl-cc binary; this
is what python-afl's launcher does); named `...` map to the corresponding
`afl-fuzz` options where one exists and error otherwise.

**Units.** Every `timeout` and `time_limit` in zufuzz is in seconds:
`replay(timeout =)`, `minimize(timeout =)`, `fuzz_file(time_limit =)` and the
`timeout` engine flag, which `fuzz_file()` converts to `afl-fuzz`'s `-t` in
milliseconds. Each is one positive number, refused otherwise with
`zufuzz_bad_argument`. (Decided 2026-12-09, #81: AFL's `-t` was passed
through, so `timeout = 5` meant five milliseconds under AFL and five seconds
everywhere else.) `runs` is a positive whole number or `Inf` on every engine:
`-E` under AFL, and under run-once the harness reads libFuzzer's `-runs=N`
from its arguments and runs at most N inputs.

**When `fuzz()` returns.** Only in run-once mode (`engine = "none"`, or
positional file arguments and no supervisor): it runs each listed input once,
writes `coverage_out` if asked, and returns invisibly. Under an attached
supervisor it loops until the supervisor stops it (`SIGKILL`, never returns).
Under the companion it never returns: libFuzzer's driver ends every mode with
`exit()` — 0 on an exhausted budget, `-error_exitcode` (77) on a finding,
`-timeout_exitcode` (70) on a timeout — the same contract as `atheris.Fuzz()`.
`fuzz_file()` exists for callers who want a value in every case.

### `fuzz_function()`: the one-liner for package functions

`zufuzz::fuzz(zujson::parse, corpus = "corpus")` cannot work as written:
`test_one_input` receives raw bytes, `corpus` is a positional libFuzzer
argument, and an in-process `fuzz()` would end the caller's session. The
intent is legitimate, so `fuzz_function()` provides it as a generated harness
run through `fuzz_file()`:

```r
res <- fuzz_function(zujson::parse, corpus = "fuzz/corpus/parse",
                     input = "string", expect = "zujson_error", runs = 1e5)
```

- `fn` is resolved by name when its environment is a package namespace
  (`"zujson::parse"`, including `:::` internals); the child process re-resolves
  it. Other closures are serialized with `saveRDS()`; anything they need from
  the caller's global environment is not carried over and fails in the child as
  an `infrastructure` outcome, not a finding. Document this limit prominently.
- `input = "raw"` passes the bytes; `"string"` passes
  `fuzzed_data_provider(data)$consume_string(n)` (UTF-8 policy from §11).
  *Not so in 0.1.0 (#149):* the generated harness drops NUL bytes and
  deletes invalid UTF-8 (`rawToChar()` and `iconv(sub = "")`).
- `expect` names the *specific* condition classes the function may raise for
  bad input; they are caught narrowly around the call. `"error"`,
  `"simpleError"`, and `"condition"` are rejected, preserving the rule that
  there is no generic escape hatch.
- `instrument` defaults to `fn`'s package; `NULL` for a non-package closure.
- `harness_out` writes the generated script to a path so the user can promote
  the one-liner into a real harness; otherwise it lives in `tempdir()` and its
  path is reported in the result.
- Everything else (`...`, `runs`, `time_limit`, artifacts) is `fuzz_file()`.

Validation before anything starts: `test_one_input` is a closure of one
argument; no nested `fuzz()` (an env marker is set for the process); flags
with unsupported values are rejected by the engine itself. `fuzz()` refuses to
run a campaign when `interactive()` is true, because an engine would terminate
or hijack the session; run-once mode is allowed interactively (it is how
`replay()` works), and `fuzz_file()` is the way to run a campaign from a
session.

## 4. Execution models

There are three, selected by `engine`. Two live in `zufuzz`; the third is the
companion package.

### Run-once (`zufuzz`, every platform)

`fuzz()` with no supervisor and no companion: for each positional argument
(a file, or every file in a directory) read the bytes, reset the counter
region, run `before_each` and the closure under `tryCatch`, record the hit
sites. An escaped error produces the diagnostic, the sidecar, and a
`crash-<sha1>` copy of the input in `artifact_dir`, then continues to the next
file — this mode is for replay and coverage, and never kills the process. At
the end, write `coverage_out` if requested and return. This is what `replay()`
and `coverage_out` are built on, it runs inside `R CMD check`, and it is the
whole of Windows.

**Hangs and deaths (decided 2026-12-30, #205, #208).** Run-once never kills
its own process, but its target can: a C stack overflow, a fatal sanitizer
report, a segfault, `quit()`. And a target can hang where R never checks
for an interrupt (`iconv()` in R PR#19207). So before each input the child
writes its bytes to `inflight-<pid>-<n>` in `artifact_dir` (written beside
and renamed into place; `n` is the input's position in the list after
`-runs=N`), and removes the file when the input returns, by error or by
unwinding as well. A process that dies of an input leaves the file holding
exactly the bytes that killed it, whoever started it; the directory is
created for it and removed again when the run leaves it empty.

`fuzz_file()` is what turns the file into a finding, because only a process
outside the child can stop a hang and outlive a death. It polls the
artifact directory every 50 ms while the child runs:

| What it sees | What it writes | Then |
| --- | --- | --- |
| the same `inflight-` file for longer than `timeout` | kills the child's tree; `timeout-<sha1>` and its sidecar (kind `timeout`, engine `none`, `extra.timeout` the limit in seconds, fingerprint `fingerprint_timeout()`) | a fresh child resumes after that input |
| an `inflight-` file left by a child that ended by itself | `crash-<sha1>`, described by `describe_native_findings()` from one re-run (engine `none`, `sanitizer.log` `re-run`) | a fresh child resumes after that input |
| `time_limit` reached, or an interrupt | nothing; the file is discarded | the run ends as `budget` or `interrupted` |
| a child that ends with nothing in flight | nothing | the run ends |

The resumed child is told how many inputs to skip by
`ZUFUZZ_RESUME_AFTER=<n>`, an environment variable like
`ZUFUZZ_ARTIFACT_DIR`, so the command line stays the caller's. Every
restart moves past at least one input, so a batch of N inputs starts at
most N + 1 children, and `-runs=N` still counts the whole batch.

- **The timeout** is `fuzz_file(timeout =)`, the engine flag that is
  already seconds on every engine (§3), checked by `check_seconds()` with
  `Inf` for none. Its default under run-once is 25 seconds, the same as the
  companion's `-timeout=25`, so a hang ends a batch the way it ends a
  campaign. It is still passed on as `-timeout=N`, which a harness that
  hands its process to the companion gives to libFuzzer; such a child
  writes no `inflight-` file, so the watchdog never acts on it.
- **A timeout's fingerprint is the kind alone.** The child is killed
  without being asked where it was, so nothing about the hang is known but
  that it happened; every timeout is one finding class, apart from every R
  error and native report. `replay()` gives a `"timeout"` outcome that
  fingerprint, so a recorded timeout is confirmed, and when called without
  `timeout` it uses the sidecar's `extra.timeout`. `minimize()` still
  refuses timeouts. Open: interrupting the child first and reading its
  stack would give an R-level hang a site, as libFuzzer's alarm cannot.
- **A death is described by a re-run, not by the campaign's stderr.** The
  child's stderr holds every input's output up to the death, and a report
  that an earlier input printed and survived (#209) would be taken for the
  death's. One re-run of the single input says what it does; it is the
  same rule as AFL++'s imports (§8). The re-run is given the per-input
  timeout plus 60 seconds for R to start. Splitting the stderr by input,
  which #209 needs, is left to #209.
- **A direct run** (`Rscript harness.R corpus/`) has no watchdog: a hang
  hangs, and a death leaves the `inflight-` file for the user to find.
- **Windows.** processx kills a child there as everywhere, and a death
  leaves the file the same way; there is no signal to record, so the
  sidecar of a death has no `sanitizer` report and `replay()` reads the
  death as `infrastructure`.

### Worker (`zufuzz` + an external AFL++ supervisor, Linux and macOS)

The child half of AFL's protocol, implemented in `src/protocol_afl.c` and
`R/fuzz.R`, modelled line for line on python-afl's `afl.pyx`:

1. **Attach.** If `__AFL_SHM_ID` is set: `shmat()` the 64 KiB coverage bitmap
   and switch the counter sink to AFL mode (§6). Then run the deferred fork
   server handshake on file descriptors 198/199: write the 4-byte hello,
   then loop — read the 4-byte "go", `fork()`, report the child pid, wait,
   report the status. This happens *after* `library()` calls and
   `instrument_package()`, so package loading is paid once (AFL's deferred
   forkserver); the persistent-mode variant runs N inputs per fork.
2. **Loop, in R.** `repeat { bytes <- .Call(afl_next_input); tryCatch(run(bytes), error = escaped); .Call(afl_report_ok) }`.
   The C routines are leaves: none evaluates R code, so nothing needs
   `R_UnwindProtect`. Input arrives on stdin (or the `@@` file); the harness
   reads it with `readBin()`.
3. **Escaped error.** `escaped()` writes the diagnostic to the log, the sidecar
   and artifact copy to `artifact_dir`, honours `ZUFUZZ_EXPECT_FINGERPRINT`
   (mismatch → report ok and continue), then
   `tools::pskill(Sys.getpid(), tools::SIGABRT)`. The supervisor sees a
   signal death and records the crash. No compiled code calls `abort()`.
4. **Child exit (Stage 13, #39).** A child that ran its input without an
   escaped error does not `quit()`: R's exit path deletes the session's
   `tempdir()`, which the child shares with the fork server, and runs every
   exit finalizer. It writes one byte to a pipe private to that child, then
   `tools::pskill(Sys.getpid(), tools::SIGKILL)`. The fork server reports a
   SIGKILL that follows the byte as exit 0, and any other death as it
   happened, so AFL's own timeout kill is still a hang. No compiled code
   exits or signals. The 4-byte words are read and written in full, however
   a pipe splits them; a supervisor that closes mid-word stops the server
   with a message. The map size is `AFL_MAP_SIZE` (default 65536) rounded
   down to a power of two and refused when larger than the segment; inputs
   past 1e7 bytes are refused on stdin and file alike.
5. **Native crashes, hangs, memory.** The supervisor's: it kills on
   `-t <timeout>` and `-m <memory>`, and any signal death is a crash.
   `R_NO_SEGV_HANDLER=1` is still set by the launcher so R's own handler does
   not turn a segfault into a clean exit.

Artifacts land in AFL's `crashes/`, `hangs/`, and `queue/` with its own
names; `fuzz_file()` imports each crash into `.zufuzz/artifacts/` under the
`crash-<sha1>` name, next to the sidecar the child already wrote (§8).

AFL++ on macOS works but is documented upstream as slower and needing the
crash reporter disabled; it is supported there as a second choice, the
companion being the first.

### In-process (the `zufuzz.libfuzzer` companion, Linux and macOS)

Everything below this heading is the second revision's bridge, unchanged, now
living in the companion package's `src/bridge.cpp`. It obtains the counter
region from `zufuzz` (§6) and registers it with libFuzzer itself.

`src/bridge.cpp` is the analogue of Atheris's `core.cc`. Responsibilities:

1. Build `argv` and call `LLVMFuzzerRunDriver(&argc, &argv, callback)`, which
   does not return.
2. In `callback(data, size)`: allocate a `RAWSXP`, copy bytes, optionally
   restore RNG state, run `before_each`, run the R closure under
   `R_UnwindProtect`/`R_tryCatch` so no R `longjmp` ever crosses libFuzzer's
   C++ frames, then return 0.
3. On an escaped R error, do what Atheris does for an uncaught exception:
   print `==zufuzz== Uncaught R error`, the condition, and a traceback to stderr;
   write the JSON sidecar (§8); flush; call `abort()` so libFuzzer's SIGABRT
   handler saves `crash-<sha1>` and exits with `-error_exitcode`.
4. Expose `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver` that
   delegate to `LLVMFuzzerMutate` unless an R mutator is registered (0.2).

How `fuzz()` reaches the companion (decided 2026-12-09, for companion Stage
E1): `fuzz(engine = "libfuzzer")` loads the companion's namespace by name,
without attaching it, and calls its internal `libfuzzer_engine(run_input,
args, harness, wrapper)`. zufuzz builds the argument vector (its defaults,
`args`, then the named flags, as §3 says), names the re-exec wrapper
(`.zufuzz/bin/<sha1>.sh`, the SHA-1 of the harness's path, since the
wrapper's content depends on nothing else), switches the sink to
`libfuzzer`, and
supplies `run_input(bytes)`: the shared target invocation, fingerprint gate,
diagnostic and sidecar of the run-once and worker models, returning `TRUE`
when an escaped error was reported and written, so the bridge aborts. The
companion writes the wrapper and owns `argv[0]`, the signal reset, the region
registration and the driver. One reason: the sidecar and fingerprint code
then exists once, in zufuzz, and the companion needs none of zufuzz's
internals. zufuzz names the companion only in that lookup, and declares it
in `Suggests` once it is installable (roadmap Stage 11); until then a
missing companion is a `zufuzz_engine_unavailable` error. `engine = "auto"`
and `fuzz_file(engine = "libfuzzer")` still resolve without it until then.
Still so on 2026-12-24 (Stage 11): the companion is on no repository yet, so
an `Additional_repositories:` entry would point at nothing; the declaration
moves to when it is on r-universe.

### Signals: the R-specific trap

Verified against R's `src/main/main.c` and libFuzzer's `FuzzerUtilPosix.cpp`:

- R installs one `SA_SIGINFO | SA_ONSTACK` handler for `SIGSEGV`, `SIGILL`,
  `SIGBUS` (alternate stack, C stack overflow reporting) unless the
  environment variable `R_NO_SEGV_HANDLER` is non-empty *when R starts*, and
  unconditionally installs plain `signal()` handlers for `SIGINT`, `SIGUSR1`,
  `SIGUSR2`, `SIGPIPE`.
- libFuzzer's `SetSigaction` does not install its handler over an existing
  one, with one exception in current releases: an upstream `SA_SIGINFO`
  `SIGSEGV` handler is remembered and called *in place of* libFuzzer's own
  (`SegvHandler` returns `upstream_segv_handler(...)`), not after it:
  corrected 2026-12-09, when companion Stage E1 disabled the reset and saw
  no artifact. Older releases skipped `SIGSEGV` too.

Without intervention: `SIGSEGV`, `SIGILL` and `SIGBUS` all go to R's
handler, which prints "caught segfault" and terminates *without writing the
artifact*; Ctrl-C sets R's interrupt flag instead of stopping libFuzzer;
`SIGUSR1` saves a workspace and quits.

Decision: the re-exec wrapper and `fuzz_file()` set `R_NO_SEGV_HANDLER=1` so R
never installs the alternate-stack handlers, and the bridge resets `SIGSEGV`,
`SIGILL`, `SIGBUS`, `SIGINT`, `SIGUSR1`, `SIGUSR2` to `SIG_DFL` immediately
before `LLVMFuzzerRunDriver` (covering harnesses started without the wrapper).
Both are recorded in the sidecar. Documented losses: R's "C stack usage too
close to the limit" *error* still fires (a stack-depth check, not a signal), but
a genuine C stack overflow becomes a plain segfault artifact; `kill -USR1` no
longer saves a workspace. Under ASan, ASan's handlers are installed before R's
and libFuzzer defers to them; crashes reach libFuzzer through the sanitizer
death callback. Gate A verifies all of this empirically on both platforms.

### Timeouts, memory, interrupts

- `-timeout=N`: libFuzzer's alarm fires in the signal handler, prints, writes
  `timeout-<sha1>`, and `_Exit`s. It does not need R to reach an interrupt
  check, so an R `repeat {}` and a non-cooperative native loop are both caught.
- `-rss_limit_mb`: libFuzzer's RSS thread; touches no R state.
- `-handle_int`: Ctrl-C stops the campaign cleanly; corpus additions are already
  on disk because libFuzzer writes each new unit immediately.
- `-fork=N` / `-jobs=N` / `-minimize_crash=1` re-exec `argv[0]`. Because the
  harness is `Rscript file.R`, the bridge writes a tiny executable wrapper
  (`.zufuzz/bin/<harness-sha1>.sh` → `exec "$R_HOME/bin/Rscript" --vanilla
  "<harness>" "$@"`) and passes it as `argv[0]`. Tests must exercise all three
  modes.

### R-level determinism aids

- `rng_seed`: capture `.Random.seed` once after `set.seed(rng_seed)` and copy it
  back before each input (cheaper than re-seeding). Record RNG kind in metadata.
  Default `NULL` keeps Atheris's behavior (no reset).
- `gc_torture`: `gctorture(TRUE)` or `gctorture2(step)` around the target call.
  This is the R-specific complement to ASan: it exposes missing `PROTECT`s in
  native code that no sanitizer detects. Expect 10–100× slowdown; document
  `gctorture2(step = 50)` as the practical setting.
- One run per input under a sanitizer runtime: the companion passes libFuzzer
  `-detect_leaks=0` right after argv[0] (2026-12-10, companion Gate A,
  zufuzz.libfuzzer#20). Otherwise libFuzzer runs an input a second time
  whenever it allocated more than it freed, which an R target nearly always
  does, until it gives up after 1000 inputs, so `before_each`, `rng_seed`,
  `gc_torture` and `coverage_out` no longer match run-once. Under
  `ASAN_OPTIONS=detect_leaks=0` (§10) that re-run detects nothing, and a
  `leak-` artifact is not a zufuzz finding. A harness's own
  `-detect_leaks=1`, later in argv, still wins.

### Unguided baseline

With nothing instrumented, the pinned libFuzzer prints "WARNING: no
interesting inputs were found so far. Is the code instrumented for coverage?",
seeds itself with a synthetic input, and keeps mutating (older releases exited
here). That warning is the correct signal and must not be masked; the run is
the pure random-mutation baseline and the control arm for Gate C. No separate
engine or API is needed. Under AFL++ the equivalent is `AFL_SKIP_BIN_CHECK=1`
with an all-zero bitmap: `afl-fuzz` keeps running and reports no new paths,
which `fuzz_file()` surfaces the same way.

## 5. R instrumentation

### Selection

- `instrument("pkg::fn")`, `instrument("pkg:::internal")`, `instrument("local_fn")`.
- `instrument_package("pkg", recursive = FALSE)`: every closure bound in the
  namespace, plus entries in `.__S3MethodsTable__.`, minus `exclude`. With
  `recursive = TRUE`, also its `Imports`/`Depends` closure, which is the
  analogue of Atheris's `instrument_imports()`. Study `covr`'s replacement code
  for S3 tables and for the locked-binding dance; do not depend on `covr`.
- `instrument_all(exclude = character(), include_base = FALSE)`: every loaded
  namespace, the analogue of Atheris's `instrument_all()`. `zufuzz` is
  **always** excluded — its provider and object assembly run per input, and
  instrumenting them would feed engine execution back as target coverage. Base
  and recommended packages are excluded unless asked for.
- Replacement happens in the fuzzing process only; `replay()` runs with
  `ZUFUZZ_NO_INSTRUMENT=1`, under which `instrument*()` are no-ops.
- Instrumentation must complete before `fuzz()`; `fuzz()` freezes the counter
  region. A later `instrument()` call is an error.
- A namespace closure is bound in two more places binding replacement
  must reach (decided 2026-12-24, #135, #138): the copy `library()` made in
  `package:<name>`, and the entry for each S3 method the namespace
  registered on another package's generic, in that generic's
  `.__S3MethodsTable__.` (found through `getNamespaceInfo(ns,
  "S3methods")`, as `assignInNamespace()` finds it). Each is rebound by
  identity, as `trace()` and `assignInNamespace()` do: only while it is
  `identical()` to the closure being replaced (the original, or the
  previous call's instrumented copy), and in the same undo record as the
  namespace binding (#45). `uninstrument()` restores every such copy that
  still holds the instrumented closure, which includes one `library()`
  took after instrumenting and one in a package attached again since; a
  detached package is skipped. Base is never rebound this way. A copy that
  is neither the original nor the instrumented closure (the user
  reassigned it) is left alone and reported. Changing the closures in
  place (`SET_BODY`, as covr does) was rejected: it is not in R's API (WRE
  §6.23.5), and it would change objects shared with other environments.
- Not updated by binding replacement, and reported as such by
  `instrumentation_report()`: closures captured in other closures, imported
  copies in other namespaces, copies of an original elsewhere on the search
  path, S4 generics/methods, R6/RC objects, active bindings. Primitives and
  builtins cannot be selected.

### Transformation rules (unchanged, still conservative)

Transform a copy of each closure's R body (available through `body()` even
when byte-compiled), preserving formals, environment, and attributes, then
rebind. Assigning a new body drops old bytecode; R's JIT recompiles the
transformed closure on its own. Record `compiler::enableJIT` level in metadata.

Probe placement:

- function entry, and each statement of an explicitly executed `{` block;
- both outcomes of `if`, including a synthesized absent-`else` that preserves
  the invisible `NULL` result;
- loop-body entry for `for`, `while`, `repeat`;
- descend into branches, blocks, loop bodies, and the RHS of `<-`/`=` to a symbol;
- **new:** descend into the *condition* of `if`/`while` only to rewrite
  comparison calls (below); do not otherwise touch conditions;
- leave iterator expressions, arbitrary call arguments, replacement
  assignments, default arguments, and quoted/`bquote`/`substitute` regions alone.

A probe is `.Call(<NativeSymbolInfo literal>, <site id>)` with the symbol
object embedded in the AST as a constant, so nothing user-shadowable is looked
up. `switch()` arms and `&&`/`||` operands remain deferred.

Instrumentation must preserve evaluation count and order, value and
visibility, laziness, error propagation, `return`/`break`/`next`, and
`on.exit`. Rewriting a call *argument* would change what `substitute()` sees,
which is why arguments other than comparison calls in conditions stay intact.
Functions that inspect their own body, `sys.call()`, or shadow control
primitives are outside the transparency contract; report what static analysis
can identify.

### Comparison tracing

Within instrumented closures, calls whose head is literally one of `==`, `!=`,
`identical`, `%in%`, `startsWith`, `endsWith`, `switch` (string form), and
`grepl`/`regexpr` with `fixed = TRUE` are rewritten to a zufuzz wrapper *that
evaluates the original call unchanged* and then forwards operand bytes:

| Operands | Forwarded to |
| --- | --- |
| two length-1 strings, or two raw vectors | `__sanitizer_weak_hook_memcmp(pc, a, b, n, result)` |
| length-1 string vs. small character table (`%in%`, `switch`) | one `strcmp` hook per table element (bounded, e.g. ≤ 64) |
| fixed-pattern search | `__sanitizer_weak_hook_memmem(pc, haystack, hn, needle, nn, result)` |
| two length-1 integers, or doubles that are whole numbers | `__sanitizer_cov_trace_cmp8(a, b)` |

`pc` is a synthetic address `region_base + comparison_site_id` so that
`-use_value_profile=1` distinguishes comparison sites. Dispatch is preserved
because the wrapper calls the original operator; the extra frame is stripped
from reported stacks. Vectorized comparisons are evaluated and not forwarded.
The magic-string fixture (`if (x == "zufuzz-secret")`) solved within a bounded
number of executions is a Gate B pass condition.

Decided in Stage 9 (2026-12-10):

- **A site evaluates its call from C, so there is no wrapper frame.** It is
  rewritten to `.Call(<C_zufuzz_cmp>, id, info, quote(<call>),
  environment())`, and C runs `Rf_eval(call, rho)`: dispatch, `sys.call()`,
  `sys.function()`, `substitute()`, `nargs()` and a condition's call see
  the original. Reason: an R-level wrapper adds a frame every one of those
  sees, which is a change to semantics a stack strip cannot undo. The one
  visible trace is the condition `if`, `while` or `switch` raises itself
  ("argument is of length zero"), whose call is the instrumented statement,
  as it has been for probes since Stage 3; `unrewrite()` maps it back
  before a fingerprint is taken.
- **Hints come only from operands already evaluated.** After the call
  returns normally, and only while an engine has installed a hook, R's
  `cmp_hint()` reads each operand that is a literal, a `c()` of literals
  (base's `c`), a negated number, or a symbol whose value is already
  forced; never one bound to an active binding, `...` or `..n`, and never
  a call, which would evaluate it a second time. A comparison whose head
  does not resolve to base's function (a local `==`) gives no hint.
  Reason: a hint must not evaluate, signal or change anything; a hint that
  fails is dropped. Call operands (`if (tolower(x) == "key")`) therefore
  give no hint in 0.1.0; a whitelist of pure base functions whose
  arguments are themselves hintable is a 0.2.0 candidate.
- **Tables are bounded at 64 elements** (`comparison_table_max`): a larger
  `%in%` table or `switch` sends nothing. Each element of a smaller one is
  a memcmp hint (the table row above says `strcmp`; libFuzzer files both
  in the same table). Vectorised or classed operands (a factor, a length-2
  vector) send nothing.
- **What is a site.** `switch` is one when at least one arm is named (the
  string form); only its `EXPR` is rewritten, never the arms, so `return`,
  `break` and `next` in an arm are unchanged. Inside a condition the
  rewrite descends only through `!`, `&&`, `||`, `&`, `|`, `(` and the
  comparison operators, and stops at a site: an operand of `f(x == 1)` is
  `f`'s argument, which `substitute()` may read.
- **`compare = FALSE`** on `instrument()`, `instrument_package()` and
  `instrument_all()` places only coverage probes.

### Startup report

`instrumentation_report()` and the first lines of `fuzz()` output list selected
functions, replaced bindings, counter and comparison site counts, skipped
constructs, unsupported binding paths, and the manifest digest. `fuzz()` with
zero instrumented sites and no `-runs`-bounded replay warns loudly that the
run is unguided.

## 6. Coverage representation

- One `uint8_t` region per process, sized from the frozen plan, owned by
  `zufuzz`'s `counters.c`. It holds at most 2^31 sites (decided
  2026-12-10): ids reach C as R integers, so a larger region can never be
  addressed, and it is refused with `zufuzz_alloc_error` before `calloc()`,
  which under ASan aborts on such a size instead of returning NULL. A probe is one `.Call` into a routine whose body
  depends on the **sink mode**, set once when an engine attaches and never
  changed afterwards (seam 1):
  - `libfuzzer` — the companion obtains `(start, end)` through an exported C
    entry point and registers them with
    `__sanitizer_cov_8bit_counters_init` plus a synthetic
    `__sanitizer_cov_pcs_init` table (libFuzzer wants both; Atheris does the
    same). Probes increment `region[site]`; libFuzzer reads and zeroes it per
    input.
  - `afl` — probes write AFL edge coverage into the attached 64 KiB bitmap:
    `map[site ^ prev]++; prev = site >> 1`. zufuzz's dense site ids feed this
    with no collisions below 64 K sites, which is better than python-afl's
    `hash(file, line) % MAP_SIZE`.
  - `none` — probes increment `region[site]` and nothing reads it but
    `coverage_out`.
  No `.Call` allocates, and `counters.c` references no `__sanitizer_*` symbol
  in any mode: registration is the companion's job.
- Comparison hints cross the same seam (decided 2026-12-10, Stage 9). The
  companion installs a hook through
  `R_GetCCallable("zufuzz", "zufuzz_set_cmp_hook")`:
  `void (*)(int kind, uint32_t site, const void *a, size_t an, const void
  *b, size_t bn)`, with kinds `ZUFUZZ_CMP_BYTES` (two byte strings compared
  for equality), `ZUFUZZ_CMP_MEMMEM` (a haystack and a needle) and
  `ZUFUZZ_CMP_INT` (two `int64_t`), declared in `src/zufuzz_core.h`. The
  companion turns them into `__sanitizer_weak_hook_memcmp`,
  `__sanitizer_weak_hook_memmem` and `__sanitizer_cov_trace_cmp8` with
  `pc = region_base + site`; a byte pair is padded with zeros to the
  longer length, at most 64 bytes (libFuzzer's word size), and an equal
  pair is not sent. With no hook installed, under `none` and `afl`,
  comparison sites evaluate their call and compute no hint. Reason: the
  hint kinds are what R can know; the mapping onto libFuzzer's hooks is the
  companion's, so a second engine needs no change here.
- While the libFuzzer sink holds the region, `uninstrument()` is refused
  with `zufuzz_region_in_use` (#74, 2026-12-10): libFuzzer keeps reading the
  registered region, and the closures' probes are what keep it meaningful. That is what keeps the
  CRAN package free of engine symbols and what makes the worker path work
  inside a sanitized R build with no preload.
- Site identity = (function identity, AST position) in deterministic
  enumeration order (sorted binding names, pre-order walk). Source references
  are display metadata. The manifest digest covers instrumentation version,
  selection, and original body digests, and is recorded in sidecars so
  `-fork`/`-jobs` children can be checked for agreement.
- Hit counts, not presence: libFuzzer buckets counter values, so loop trip
  counts become features for free.
- Nothing is cached across processes: libFuzzer re-executes the corpus at
  startup; a corpus from an older manifest is simply re-run.
- `coverage_out` is a run-once feature: `fuzz(engine = "none",
  coverage_out = )` over a corpus directory reports the hit set of those
  inputs against the site map, answering "what does this corpus reach". It is
  deterministic, engine-free, runs on Windows and inside `R CMD check`, and
  is how a campaign's coverage is reported after the fact: run the harness
  over the final corpus with `coverage_out`. Atheris does the same through
  `-atheris_runs` plus `coverage.py`. The report is zufuzz's own JSON (sites
  by function, kind, AST path and hit count), **not `covr`-compatible**:
  decided 2026-12-09 (#61, #49), because a site carries no file or line for a
  covr consumer to read, and making it carry them is source-reference work
  for a report, not a fix. `fuzz_file(coverage =)`, which was never read, was
  removed with the claim. The companion additionally writes
  it during a campaign, since its `fuzz()` never returns: zufuzz hands it
  `coverage(hits)`, the run-once writer for the hit counts it passes, and the
  bridge keeps the campaign's saturating sums (libFuzzer zeroes the counters
  before every input) and calls it before the driver starts, after each
  input that changes them, and before its own `abort()` on a finding.
  Decided 2026-12-09 (companion E2), instead of an `atexit` handler:
  libFuzzer ends a timeout, a native crash, an OOM and an interrupt with
  `_Exit()`, which runs none, and a timeout fires where R cannot run; written
  this way the report is right on every exit, for every input that
  completed, at a cost of at most 255 writes per site. The report is written
  beside its path and renamed into place, so an `_Exit()` never leaves half
  of one. The input that timed out or crashed natively is not in it. Under
  libFuzzer a counter wraps at 256 within one input, so a site hit more than
  255 times by a single input can count less than run-once would.
  `coverage_out` with `-fork`, `-jobs` or `-merge` is a
  `zufuzz_bad_argument`: each child process would write the same path, and
  the report would be the last writer's. It is a report,
  not feedback, and not a statement about correctness.

## 7. Mutation, scheduling, dictionaries

All the engine's. Under the companion, users pass `-dict=file`, `-max_len`,
`-len_control`, `-use_value_profile=1`, `-only_ascii=1`, `-seed`; under
AFL++, `-x file`, `-s seed`, `-t`, `-m`, `-p` power schedule. Dictionary
syntax is shared between the two, so one `.dict` file serves both.
`fuzz(dictionary = list(raw, ...))` is sugar that writes a temporary
dictionary file and passes it in whichever form the engine takes. The
custom-mutator hooks are exported by the companion's bridge and delegate to
`LLVMFuzzerMutate` until an R API exists (0.2); AFL++'s
`AFL_CUSTOM_MUTATOR_LIBRARY` is the equivalent seam there and is unused in 0.1.

## 8. Corpus, artifacts, metadata

Layout (libFuzzer conventions plus sidecars):

```text
fuzz/
  parse_json.R
  corpus/parse_json/<sha1>            # libFuzzer-managed, bytes only
  json.dict
.zufuzz/
  artifacts/
    crash-<sha1>                      # libFuzzer writes it; the worker loop / run-once copy the input
    crash-<sha1>.json                 # R errors: written by the loop (worker, run-once) or the bridge (companion)
    crash-<sha1>.log                  # stderr captured by fuzz_file()/replay()
    timeout-<sha1>, oom-<sha1>        # sidecar written by the launcher from the log
    inflight-<pid>-<n>                # run-once: the input running now; left only by a death (§4)
  runs/<run-id>.json                  # fuzz_file() campaign record
  afl/<run-id>/                       # AFL++'s own -o directory (queue/, crashes/, hangs/), kept verbatim
  bin/<harness-sha1>.sh               # re-exec wrapper (companion only)
tests/testthat/fixtures/fuzz/issue-17.bin
```

Artifact names are the same on every engine. Under AFL++, `fuzz_file()`
imports each `crashes/id:*` and `hangs/id:*` file into `artifacts/` under its
`crash-<sha1>`/`timeout-<sha1>` name — the sidecar for an R error is already
there, written by the child before it signalled. AFL's directory is left
untouched so its own tools (`afl-cmin`, `afl-tmin`, `afl-whatsup`) keep
working.

Sidecar contents: schema version, artifact SHA-1 and length, outcome kind,
condition classes, message, normalized originating call, traceback (bounded,
truncation marked), fingerprint, harness path and digest, instrumentation
manifest digest and JIT level, `rng_seed`, R version, platform, loaded package
versions and library paths, locale, and the libFuzzer flags. Schema 2
(2026-12-09, #60) adds the signalling call (`condition.site`, §9) and writes
an absent value as `null`, never as an `NA` or an empty array, so every
field reads back with `jsonlite` as the finding wrote it. Not the whole
process environment (credentials). Native findings have no R-side sidecar at
crash time; `fuzz_file()` derives one from the sanitizer report in the log,
and `replay()` reads it.

Schema 3 (2026-12-23, Stage 10) adds `sanitizer`, null for an R error: a
native finding's report as `native_finding()` reads it (kind, tool, category,
`SUMMARY:` line, location, function, message, top frames, signal, exit
status), where the log came from (`campaign` or `re-run`), and the sanitizer
options and preload in effect, by name (`ASAN_OPTIONS`, `UBSAN_OPTIONS`,
`LSAN_OPTIONS`, `MSAN_OPTIONS`, `TSAN_OPTIONS`, `LD_PRELOAD`,
`DYLD_INSERT_LIBRARIES`), never the environment at large. Its fingerprint is
`fingerprint_sanitizer()`'s, and the log itself is saved as
`crash-<sha1>.log`. Decided 2026-12-23: the log is the campaign's own where
the campaign is the process that died and libFuzzer named the artifact in it
(the in-process engine; the lines from the previous artifact's marker to this
one's), and otherwise one re-run of the artifact under the campaign's
environment, outside any supervisor. `afl-fuzz` keeps none of its target's
output, and the `symbolize=0` it requires leaves frames no fingerprint can
use. A re-run replaces what the campaign saw only when it says more: a
report where there was a bare signal.

Schema 4 (2026-12-25, #150) adds `decoding`, `{provider, generator}`:
the data provider's and the object generator's versions (§11, §15) the
artifact's bytes were read under. A change to either can make the same
bytes a different input, so a finding that replays as `normal` may only
have moved. `replay()` adds a note to its `environment_mismatches`, first
among them, when either recorded version differs from the running one, and
never refuses, by the rule the environment already follows: reported, never
fatal. A sidecar before schema 4 records none and gets no note.

*Not so in 0.1.0 (Stage 20):* `.zufuzz/runs/<run-id>.json` is not written
and AFL++'s directory is `<artifact_dir>/afl/` (#145); only `crash-`
artifacts get a sidecar from the log, not `timeout-` or `oom-` (#143); and
`extra` is written as `[]` and an absent call or site as `""`, not `null`
(#148).

SHA-1 comes from `digest::digest(bytes, algo = "sha1", serialize = FALSE)` in
`zufuzz`, so sidecar names match libFuzzer's artifact names without vendoring
its hash; the companion's bridge uses the same function through R.

## 9. Reproduction, findings, minimization

Three distinct guarantees, unchanged:

| Level | Claim |
| --- | --- |
| Input reproduction | The artifact contains exactly the bytes given to the target; base R reads it with `readBin()`. |
| Finding reproduction | A fresh, uninstrumented process running the recorded harness reproduces the failure. Recorded as confirmed / not confirmed / instrumentation-dependent. |
| Campaign determinism | Same engine, flags, `-seed`, corpus, and deterministic target → same decisions for a fixed `-runs`. Time budgets and `-jobs` weaken this. |

`replay(harness, input)` runs `Rscript harness input` with
`ZUFUZZ_NO_INSTRUMENT=1` in a fresh process, captures stderr, and returns a
structured outcome (normal / R error / timeout / signal / sanitizer report)
plus fingerprint and environment-mismatch notes read from the sidecar. libFuzzer's "run these files
once" mode makes this trivial. `instrument = TRUE` re-runs instrumented to
separate history dependence from instrumentation dependence.

Fingerprint for R errors: outcome kind + specific condition classes +
normalized originating call + the signalling call, with zufuzz and engine
frames stripped. The signalling call is the call the innermost frame of the
code under test made into the code that raised (`stop(...)`,
`rlang::abort(...)`, a base function), deparsed as written, with any
constant that cannot be source (a vector, a long string, an object spliced
in by `do.call()`) replaced by its shape; an error from a builtin is sited at
its call. The message is recorded for the reader and **excluded from the
digest**: decided 2026-12-09 (#50), because a message that quotes the input,
or is translated, made one defect a new finding per input and per locale,
and `minimize()` then lost it. The signalling call is what keeps two
`stop()`s in one function apart.
For sanitizer reports: sanitizer category + the `SUMMARY:` line's function. A
bare signal or exit code is too weak to fingerprint.

`minimize(harness, finding, out, runs, accelerate)` is engine-neutral. Its core
is an R-side reducer — delta debugging over the bytes, each candidate checked
by `replay()` with `ZUFUZZ_EXPECT_FINGERPRINT=<fp>` set, so a candidate counts
as "still failing" only when the escaped error's fingerprint matches — which
is the property neither libFuzzer's `-minimize_crash` nor `afl-tmin` has:
both treat any death as success and will happily switch bugs. With
`accelerate = TRUE` and an engine present, `minimize()` first runs
`-minimize_crash=1 -runs=<runs> -exact_artifact_path=<out>` (companion; the
bridge honours the same variable and aborts only on a matching fingerprint) or
`afl-tmin` (AFL++), then finishes with the gated reducer so the result is
correct regardless of what the accelerator did. The companion's goes first,
whenever the companion is installed, in a scratch working directory with
`ZUFUZZ_EXPECT_FINGERPRINT` and `R_NO_SEGV_HANDLER=1` set; a harness that
does not run under it leaves no `-exact_artifact_path` file, and `afl-tmin`
then gets its turn. `-runs` bounds the inputs of each step's one process;
`runs = Inf` becomes `-max_total_time=<timeout>`, since libFuzzer needs one
of the two and would otherwise give each step ten minutes (decided
2026-12-09, companion E2). Refuse to minimize unconfirmed
findings, timeouts, and findings whose fingerprint fields were truncated. The
original artifact is never modified. The pure-R path runs on Windows.

`-fork=N -ignore_crashes=1` is the documented way to continue after a finding
and collect many artifacts; no zufuzz-level dedup in 0.1.

## 10. Native code, sanitizers, native coverage

### Three separate capabilities

| Capability | Who provides it | What it establishes |
| --- | --- | --- |
| Catching a native crash and saving the input | libFuzzer (signal handlers, sanitizer death callback) | The exact bytes that killed the process are on disk. Needs no sanitizer. |
| Detecting memory-safety and undefined-behavior bugs that do not crash | ASan / UBSan runtime, compiled into the target package | A defect becomes a report and a process death instead of silent corruption. |
| Native coverage feedback | Clang SanitizerCoverage (`-fsanitize=fuzzer-no-link`) in the target, delivered to libFuzzer | Mutations are retained for new native edges even when the R wrapper takes the same route. |

The first is in 0.1 unconditionally. The second is in 0.1 as documented
configurations plus a helper. The third is Track N; 0.1 documents sanitizer
*detection* only.

This is the same split Atheris and Ruzzy make: neither owns a sanitizer; both
document how to build the extension with sanitizers and how to get the
sanitizer runtime into the process. zufuzz orchestrates sanitizer-enabled
processes rather than owning the sanitizer runtime.

### The worker path needs none of the machinery below

Under `engine = "afl"`, the R process that runs the target is an ordinary
child of `afl-fuzz`. If that R is a sanitized build (Configuration A), the
sanitizer runtime is simply present, its report ends in `SIGABRT` via
`abort_on_error=1`, and the supervisor records a crash. There is no libFuzzer
in the process and `zufuzz`'s `counters.c` references no `__sanitizer_cov_*`
symbol, so the symbol-resolution trap does not arise and nothing is
preloaded. This is the recommended way to run sanitized campaigns in 0.1: the
Docker image runs `afl-fuzz` over a sanitized R. Everything from here to the
end of the preload section applies to the in-process companion only.

### Two ways to get a sanitized R process (Linux first)

**Configuration A — a sanitized R build.** R's own documentation (*Writing R
Extensions*, "Using Address Sanitizer", "Using Undefined Behaviour Sanitizer")
and the community images cover this:

- `rocker/r-devel-san` (GCC, ASan+UBSan), `rocker/r-devel-ubsan-clang`
  (clang, ASan+UBSan, the runtime linked into `bin/exec/R`),
- `wch1/r-debug` (`RDsan`, `RDcsan` binaries).

Decided 2026-12-23 (Stage 10, #113): `sanitizer_status()` counts a runtime
linked into the R executable as present. `/proc/self/maps` names no runtime
library in a clang-built R, but the executable is mapped, and it carries the
runtime's entry points by name (`__asan_init`, `__ubsan_handle_*`), which
`exe_evidence()` reads from its bytes. Not its ELF symbol table, which would
be a parser of its own, and not `dlsym()` from C, which would put a
sanitizer probe in `zufuzz.so`.

R itself, and every package compiled inside that image, is instrumented. This
is the R community's standard setup for catching exactly the bugs a fuzzer
finds, and it avoids the preload problem below. It is the recommended way to
run sanitized campaigns, and the base of the zufuzz Docker image.

**Configuration B — stock R plus a sanitized target package.** Build only the
target package with sanitizers:

```sh
# ~/.R/Makevars, or withr::with_makevars() around pkgbuild::compile_dll()/R CMD INSTALL
CC  = clang
CXX = clang++
CFLAGS   = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
CXXFLAGS = $(CFLAGS)
LDFLAGS  = -fsanitize=address,undefined
```

The R executable is not instrumented, so the ASan runtime must be loaded
first via `LD_PRELOAD`, exactly as Atheris (`LD_PRELOAD=$(python -c 'import
atheris; print(atheris.path())')/asan_with_fuzzer.so`) and Ruzzy
(`LD_PRELOAD=$(ruby -e 'require "ruzzy"; print Ruzzy::ASAN_PATH')`) do.
`zufuzz.libfuzzer::preload_path()` returns the object to preload and
`fuzz_file(env = )` sets it for the child. On macOS the equivalent is
`DYLD_INSERT_LIBRARIES`, subject to SIP; Linux is the supported platform for
B in 0.1.

Decided 2026-12-10 (companion E3), with the evidence in the companion's
roadmap:

- **The preload is libFuzzer and a small R-free glue, linked to no
  sanitizer**, and Configuration B preloads it *ahead of* the ASan runtime of
  the target's compiler:
  `LD_PRELOAD="<preload_path()>:<runtime>"` with `verify_asan_link_order=0`
  added to `ASAN_OPTIONS`. Reason: one object then serves GCC's `libasan` and
  clang's runtime alike, where Atheris's merge of clang's static archive
  would tie the install to one clang and serve no GCC target. Preloading the
  runtime first keeps the trap (its weak sancov definitions win: one module,
  the R one), and the preload first without the option makes ASan die at
  startup ("does not come first in initial library list"). Switching the
  check off is safe because the preload defines no function ASan intercepts
  (no `malloc`, `free`, `memcmp`, `strcmp` and the like; the companion's
  `test-preload.R` checks with `nm`), so the interceptors still come before
  the C library.
- **`fuzz_file(env = c(LD_PRELOAD = ...))` is the way to set it.** On macOS
  zufuzz passes the value on as `DYLD_INSERT_LIBRARIES` too, unless the
  caller gave that; SIP removes it on the way (`Rscript` starts R through
  `/bin/sh`), so the outcome is the platform's. When `env` both asks for
  sanitizer options and preloads something (`LD_PRELOAD`, `AFL_PRELOAD`,
  `DYLD_INSERT_LIBRARIES`), the "no sanitizer runtime" warning is judged in
  a fresh R started with that environment, by its `/proc/self/maps`, not in
  the calling R, which has no runtime in Configuration B (#101).
- **A target built with `-fsanitize=address` alone registers no counters**,
  so under the companion's startup check (§10, "Verification") it warns
  that no native counters appeared. That is expected: native coverage needs
  `-fsanitize=address,fuzzer-no-link` (clang), which is Track N's question;
  detection does not.

**Runtime options that R needs:**

```sh
ASAN_OPTIONS=detect_leaks=0:alloc_dealloc_mismatch=0:allocator_may_return_null=1:abort_on_error=1
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
```

`detect_leaks=0` because R intentionally leaves allocations for the OS at exit
and LSan reports are noise; `allocator_may_return_null=1` so R's own
out-of-memory path is reached instead of an ASan abort; `abort_on_error=1` so
a report ends in `SIGABRT`, which libFuzzer handles. Ruzzy's documented set is
`allocator_may_return_null=1:detect_leaks=0:use_sigaltstack=0`; whether R
needs `use_sigaltstack=0` once `R_NO_SEGV_HANDLER` is set is a Stage 10 test.

Answered 2026-12-23 (Stage 10, `docker/verify-image.R` in the image): it does
not, and it costs findings. Under `R_NO_SEGV_HANDLER=1` R installs no signal
stack, so ASan's is the only one. A heap overflow is reported the same either
way; a stack overflow is ASan's `stack-overflow` report with the default and
a bare SIGSEGV with `use_sigaltstack=0`, under the worker path and run once.
Under the companion in the clang-built R a stack overflow leaves no artifact
either way (zufuzz.libfuzzer#35).

`afl-fuzz` itself needs two more (#101, 2026-12-23): it refuses to start
when `ASAN_OPTIONS` lacks `symbolize=0` (AFL++'s `check_asan_opts()`), and
UBSan's `halt_on_error=1` without `abort_on_error=1` exits 1, which AFL does
not record as a crash. The launcher appends both to the environment it gives
`afl-fuzz` only; `sanitizer_options()` stays symbolized for `replay()` and the
re-run that describes a finding.
Record the options in finding metadata. libFuzzer's own `-detect_leaks` is
off under the companion (§4, "R-level determinism aids"); turning it on with
`-detect_leaks=1` re-runs inputs and finds nothing while LSan's
`detect_leaks=0` stands.

### The symbol-resolution trap (why Atheris ships `asan_with_fuzzer.so`)

A target compiled with `-fsanitize=fuzzer-no-link` has undefined references to
`__sanitizer_cov_8bit_counters_init`, `__sanitizer_cov_pcs_init`, and
`__sanitizer_cov_trace_cmp*`. The ASan runtime *also* defines these
(`sanitizer_coverage_libcdep_new.cpp`, `SANITIZER_INTERFACE_WEAK_DEF`) so that
ASan-only binaries link; its versions feed sanitizer_common's own coverage
dumper, not libFuzzer. At run time the dynamic linker takes the **first**
definition in search order — executable, then `LD_PRELOAD` objects, then
dependencies — and does not prefer strong over weak.

Consequences for R, where packages are `dlopen`ed `RTLD_LOCAL` by default:

1. If the companion's `zufuzz.libfuzzer.so` (which contains libFuzzer) is
   loaded `RTLD_LOCAL`, a target package loaded afterwards cannot resolve the
   callbacks from it at all. **The companion** therefore loads its DLL with
   `library.dynam(..., local = FALSE)`. `zufuzz` does not need to: the
   companion reaches the counter region through `R_GetCCallable()`, not
   through the dynamic linker (§15).
2. Even then, in Configuration A the ASan runtime is a dependency of the R
   executable and in Configuration B it is preloaded — in both cases it sits
   *before* the companion's shared object in search order, so the target's
   callbacks bind to ASan's definitions and libFuzzer silently sees no native
   coverage.
3. ASan's `memcmp`/`strcmp` interceptors call `__sanitizer_weak_hook_memcmp`
   etc. only if those weak references resolved when ASan loaded; a libFuzzer
   loaded later is invisible to them.

Atheris solves all three by preloading one object that contains libFuzzer and
links the ASan runtime, so libFuzzer's definitions come first. The companion
needs the same: a `zufuzz_preload.so` built alongside its own shared object
(libFuzzer + bridge glue, linked with `-fsanitize=address` when a sanitizer
configuration is requested), returned by `preload_path()`. In Configuration A
the preload still comes before the executable's dependencies, so it works
there too.

Corrected 2026-12-10 (companion E3): "linked with `-fsanitize=address`" became
"preloaded ahead of the runtime" (above), and Configuration A is two cases. A
GCC-built sanitized R has `libasan.so` as a dependency, which the preload
precedes (with `verify_asan_link_order=0`): it works there. A clang-built one
(`rocker/r-devel-ubsan-clang`, r-hub's `clang-asan`) has the static runtime
*inside the R executable*, which comes before every `LD_PRELOAD` object, so
a target's callbacks bind to the executable's weak no-ops whatever is
preloaded: detection works there, native coverage cannot. The companion's
startup check says which case it is. Stage 10's image is the evidence for
both. None of this exists in `zufuzz` itself, which is why the worker
path is immune.

Verification is mandatory and cheap: libFuzzer prints
`INFO: Loaded N modules (M inline 8-bit counters)` at startup. With only R
instrumentation, N = 1 and M = the R site count. Native coverage is present
only if M exceeds that. `fuzz()` records both numbers and warns when a
sanitized configuration was requested but no native counters appeared.

Modules loaded *after* `LLVMFuzzerRunDriver` starts (a `library()` call inside
`test_one_input`) are unsupported in 0.1: load everything before `fuzz()`.

### What sanitizers do not catch in R packages

- **Missing `PROTECT` / premature GC.** Not memory-unsafe from ASan's point of
  view. `fuzz(gc_torture = TRUE)` (or `gctorture2(step)`) makes these
  crash reliably; pair it with ASan for the best signal. Static checking with
  `rchk` is the complement.
- **R API misuse** (wrong `SEXP` type, missing `R_NO_REMAP` issues) is caught
  by R's own checks as R errors, which every execution mode already reports
  as an ordinary R-error finding.
- **Deep recursion in R code** surfaces as R's "C stack usage" error, not as a
  sanitizer report.
- **Leaks**: disabled by policy above.

### Artifacts, replay, and fingerprints for native findings

libFuzzer writes `crash-<sha1>`, `timeout-<sha1>`, `oom-<sha1>` regardless of
how the process died. No R code runs after a sanitizer abort, so there is no
bridge-written sidecar; `fuzz_file()` and `replay()` build one from the log:

- `kind`: `asan`, `ubsan`, `signal`, `timeout`, `oom`;
- `sanitizer_summary`: the `SUMMARY: AddressSanitizer: heap-buffer-overflow …
  in <function>` line;
- `top_frames`: first frames of the sanitizer stack that are not in R itself;
- exit code, signal, options in effect.

Fingerprint = kind + summary category + top in-package frame. A frame is
judged in-package by **where it is**, never by its symbol: a frame in R's
sources (`src/main`, `src/unix`), `libR`, the R executable, the sanitizer
runtime, a system header or the C library is dropped, and any other frame is
kept, whatever it is called. Decided 2026-12-09 (#43): filtering R's `do_*`
and `R_*` and libc's `str*` and `mem*` by prefix dropped package functions
with those names, and two defects reached from one entry point shared a
fingerprint. Only a frame with no location falls back to its symbol, and then
only to exact libc names. Signal numbers are the platform's (SIGBUS is 7 on
Linux, 10 on macOS; #58). A bare signal
with no report is recorded but not fingerprinted, and `minimize()` refuses it.
`minimize()` for sanitizer findings uses `-minimize_crash=1`; libFuzzer treats
any death as "still crashes", so the launcher re-checks the summary line of
the final candidate and reports whether the bug class matched.

Not in 0.1.0 (2026-12-23, Stage 10, #119): the reducer confirms each
candidate by an R error's fingerprint, so `minimize()` refuses a sanitizer
finding with that reason rather than reporting it as not reproducing. The
sidecar field is `sanitizer` (§8), and its `summary` is the `SUMMARY:` line.

Replay: `Rscript harness.R crash-<sha1>` under the same configuration and
preload. `replay()` sets the environment from the sidecar when present and
reports mismatches (different R build, missing preload, different package
versions) without refusing to run. Only the recorded sanitizer variables are
set (§8); a recorded preload whose object is missing here is left out, and
said so, rather than handed to the dynamic linker, which would start R
without it and say so on stderr only.

Regression tests for fixed native bugs read the raw fixture with base R and
call the package directly; they do not depend on zufuzz.

### Platforms and the Docker image

Legend: ✓ measured during the third-revision review · ~ static evidence, to be
verified at the stage named · ✗ ruled out, with the reason recorded in §1.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Builds `zufuzz` (`fdp.c`, `counters.c`, `protocol_afl.c`) | system GCC | Apple clang | Rtools GCC; protocol routines compile as no-ops |
| Builds `zufuzz.libfuzzer` | GCC ~ (GCC builtins throughout; upstream guards `#ifdef __clang__ // avoid gcc warning`) — **companion Stage E0's first CI job** | Apple clang ✓ (19 TUs, zero diagnostics, `LLVMFuzzerRunDriver` exported) | ✗ MSVC-only sources |
| Instruments the target | R AST rewrite → `counters.c`; no compiler involved | same | same |
| Campaign: companion (in-process) | ✓ recommended | ✓ recommended | ✗ |
| Campaign: AFL++ (worker) | ✓ | ~ upstream caveats | ✗ (WSL) |
| ASan/UBSan targets | worker: sanitized R as the worker, no preload; companion: Configuration A or B | companion: needs validation (`DYLD_INSERT_LIBRARIES`, SIP); worker: untested | ✗ |
| Native coverage | Track N, companion + Clang | unlikely without LLVM clang | ✗ |
| No engine: replay, minimize, generate, `coverage_out` | ✓ | ✓ | ✓ |

Ship a `Dockerfile` (based on `rocker/r-devel-ubsan-clang`) with zufuzz, the
preload object, and the fixture, as Ruzzy does. It is the reference
environment for every claim in this section.

Built 2026-12-23 (Stage 10): `docker/Dockerfile`, the base pinned by digest,
AFL++ built from its release tag, the companion from its `main` at a recorded
commit, and two Rs with a library each: RD (clang ASan+UBSan, Configuration
A and the worker path) and the base's stock R (Configuration B). The fixture
`docker/fixture/zufuzzasan` goes in three ways: built by RD, plain, and by
clang with `-fsanitize=address,fuzzer-no-link` for B. `docker/verify-image.R`
holds the evidence, and `sanitizer.yaml`'s `docker-image` job runs it in the
full profile. Two things it found are the companion's: its vendored
libFuzzer trips UBSan under RD's flags (zufuzz.libfuzzer#34, so the image
builds the companion for RD with ASan only), and the stack overflow above
(zufuzz.libfuzzer#35). On stock R the fixture is built as Debian builds
packages, with `_FORTIFY_SOURCE`, so the same overflow is glibc's abort: a
bare SIGABRT, recorded and not fingerprinted. Where native code is not in the
coverage map (the worker path, Configuration A), both engines shorten a seed
by what R's branches show: the image runs AFL++ with `AFL_DISABLE_TRIM=1` and
libFuzzer with `-reduce_inputs=0`, so the fixture's prefix survives.

### `sanitizer_build()` — deferred to 0.2

```r
zufuzz::sanitizer_build(package = ".", sanitizers = c("address", "undefined"),
                        coverage = TRUE, recover = FALSE, debug = TRUE, lib = NULL)
```

A convenience wrapper that sets `Makevars` via `withr::with_makevars`, calls
`pkgbuild`/`R CMD INSTALL` into a separate library, and prints the environment
lines needed to run. Convenience only; the flags above are the contract.

The staging is: **0.1** — the worker path over a sanitized R build is the
recommended configuration and needs nothing from this section; the companion
catches native crashes in-process, Configurations A and B are documented,
`preload_path()` and sidecars-from-logs ship, and the Docker image is the
reference environment (roadmap Stage 10 and companion E3). **Track N** — the
native coverage experiment and its decision. **0.2** — `sanitizer_build()`,
native coverage if Track N passed, macOS validation.

## 11. Structured inputs: bytes to R values

### FuzzedDataProvider

`fuzzed_data_provider(data)` returns an object with methods, backed by a C
cursor state. Semantics mirror LLVM's `FuzzedDataProvider.h` where R permits
(bytes and strings consumed from the front, integers from the back), so
corpora and intuitions transfer from Atheris users.

| Method | Contract |
| --- | --- |
| `remaining_bytes()` | count |
| `consume_bytes(n)` | raw, min(n, remaining), from the front |
| `consume_remaining_bytes()` | raw |
| `consume_string(n, encoding = c("utf8", "ascii", "bytes"))` | `utf8`: longest valid UTF-8 prefix of n bytes with NULs removed, marked UTF-8; `ascii`: bytes masked to 7 bits; `bytes`: `rawToChar` with NULs removed. All deterministic, all documented, invalid input never errors. |
| `consume_int(bits = 32)` / `consume_int_in_range(min, max)` | R integer in `[-2^31+1, 2^31-1]` (never `NA_integer_`), consumed from the back like LLVM's `ConsumeIntegral` |
| `consume_number_in_range(min, max)` | double |
| `consume_double(allow_special = TRUE)` | double; with probability from one byte returns `NaN`, `±Inf`, `-0`, `NA_real_` |
| `consume_probability()` | double in [0, 1] |
| `consume_bool()` | logical, never `NA` |
| `pick_value(x)` | one element of a vector or list |
| `consume_int_list(n, bits = 32)` | integer vector |

Exhausted input returns zero-length/zero values, never errors. The exact byte
consumption algorithm is versioned and part of the documented API because it
determines corpus compatibility across releases: `provider_version` (`R/fdp.R`)
is 1, the same number as `ZUFUZZ_PROVIDER_VERSION` in `src/zufuzz_core.h`
(`test-fdp.R` checks the two agree), and every sidecar records it as
`decoding.provider` (§8; decided 2026-12-25, #150). Any change that makes some
bytes give a different value bumps it: Rust's `arbitrary` changed its decoding
between minor releases with no version to say so. Atheris additionally offers
unsigned, list-in-range, and float-list variants. The list-returning ones
matter *more* in R than in Python — a vector is the natural R value, not a
special case — so `consume_int_list()`, `consume_double_list()`, and
`consume_probability_list()` ship in 0.1 rather than being deferred. The
Python-specific surrogate variants (`ConsumeUnicodeNoSurrogates`) have no R
analogue; `consume_string(encoding =)` covers that ground.

Raw bytes remain the persisted and mutated representation. `rawToChar()`
caveats from the first revision stand: embedded NULs error, trailing NULs
vanish, and marking a string UTF-8 does not validate it. The provider's
`consume_string` exists so harnesses do not each reinvent a policy.

### Where the provider departs from LLVM (2026-12-09)

`tools/fdp/driver.cpp` runs zufuzz's C provider and LLVM 18.1.8's
`FuzzedDataProvider.h` (vendored in `tools/fdp/`) on the same bytes, 10^6
random inputs per method, and fails on any difference not in this list. The
list is the specification of where "mirrors LLVM" stops, and
`tools/fdp/check.h` holds the same seven with the code that tests each.

<!-- markdownlint-disable MD013 -->
| | Method | zufuzz | Why |
| --- | --- | --- | --- |
| D1 | `consume_int(bits)` | LLVM's `ConsumeIntegralInRange<uint32_t>(0, 2^bits - 1)` read as an int32, with `INT32_MIN` mapped to `INT32_MIN + 1` | `INT32_MIN` is `NA_integer_` |
| D2 | `consume_probability()` | the top 53 bits of the 8-byte draw over 2^53, within 2^-52 of LLVM's | LLVM divides by 2^64 - 1 and can return 1 |
| D3 | `consume_number_in_range()` | inherits D2, clamps to the range; splits the range when `!isfinite(max - min)`, where LLVM tests `max > min + DBL_MAX` | the two tests disagree at, for example, (-DBL_MAX, 1); only the range is compared there |
| D4 | both range methods | reversed bounds are swapped | LLVM aborts |
| D5 | `consume_int_in_range()` | bounds lie in [-2^31 + 1, 2^31 - 1] | an R integer; #40 |
| D6 | `consume_double()` | its own specification, read through LLVM's `ConsumeIntegral` calls | R's specials (`NA_real_`) have no LLVM counterpart |
| D7 | `consume_string("utf8")` | invalid sequences dropped, compared with an RFC 3629 decoder | LLVM has no UTF-8 filter |
<!-- markdownlint-enable MD013 -->

So that the driver links the provider without R, `src/fdp.c` and
`src/counters.c` are each an R-free core and, under `#ifndef
ZUFUZZ_CORE_ONLY`, the R entry points over it; `src/zufuzz_core.h`
declares the core. The byte-to-value mapping still exists once.

### Generating R objects

Most R functions take R objects, not bytes. A generator turns the same bytes
into vectors, lists, and attributes, so a coverage-guided campaign can search
the *shape* of an argument rather than only its contents. This is LLVM's
structure-aware fuzzing pattern, and the whole design rests on one rule:

> **The object is a pure, deterministic function of the bytes.** No R RNG, no
> clock, no environment. Bytes in, object out, versioned.

That rule buys four things at once, and losing it loses all four: libFuzzer's
mutations become structural edits; `-minimize_crash` shrinks the *object* by
shrinking its bytes; every object has an exact on-disk representation that
replays; and the same generator runs in an interactive session with no engine
present.

```r
spec <- r_object(
  types      = c("logical", "integer", "double", "character", "list"),
  max_len    = 32,
  max_depth  = 3,
  validity   = c("nasty", "strict", "adversarial")
)

# in a harness
test_one_input <- function(data) {
  fdp <- fuzzed_data_provider(data)
  x <- fdp$consume_object(spec)
  summary(x)
}
```

`r_object()` is a declarative spec, not a generator closure, so it can be
printed, compared, and recorded in finding metadata. `max_len` is a whole
number up to `.Machine$integer.max` and `max_depth` one up to 100, refused
otherwise with `zufuzz_bad_argument` (decided 2026-12-09, #41, #76): lists
nest by recursion, and a depth the bytes could reach overflowed the C stack.
`draw()` expands a seed to at most 65,536 bytes, computed in doubles. The consumption algorithm
is versioned alongside the provider's, because it determines whether an old
corpus still means anything: `generator_version` (`R/objects.R`) is 1, and the
sidecar records it as `decoding.generator` (§8). A known-answer fixture pins
it (#150): `tests/testthat/fixtures/objects/known-answers.rds` holds bytes and
the exact objects they give under nine specs, compared by `serialize()` so
`-0` and encoding marks count, beside four objects worked by hand in
`test-objects.R`. Every other generator test compares `draw()` with itself,
which a change to the decoding passes. Changing the decoding on purpose means
bumping a version and regenerating the fixture (`tools/objects/known-answers.R`).

### Interactive use

`draw()` is the interactive face of the same machinery:

```r
xs <- zufuzz::draw(spec, n = 20, seed = 42)   # list of 20 objects, reproducible
str(xs[[7]])
attr(xs[[7]], "zufuzz_bytes")                 # the bytes behind it

zufuzz::draw(spec, bytes = as.raw(c(0x01, 0xff, 0x2a)))   # exact reproduction
```

`draw()` needs no libFuzzer, no worker, and no instrumentation, so it works in
a plain session — the generator is engine-independent by construction. `seed`
expands to bytes through an internal PRNG that never touches `.Random.seed`;
`bytes` reproduces an object exactly.

Two flows make this more than a toy:

- `as_seed(x, corpus)` writes the bytes behind a drawn object into a corpus
  directory. Explore interactively, keep the interesting shapes, start the
  campaign from them.
- `object_from(artifact, spec)` renders a crash artifact back into the R object
  that caused it, so triage inspects a value rather than a hexdump.

### Validity levels, and an honesty rule

R lets you build objects that are representable but that no documented
contract accepts. The level is explicit because it changes what a crash means:

| Level | Contains | A crash here is |
| --- | --- | --- |
| `strict` | What base constructors produce: well-formed vectors and lists, no `NA`. | A defect. |
| `nasty` (default) | `strict` plus `NA` of every type, `NaN`, `±Inf`, `-0`, empty and zero-length vectors, very long and duplicated names, non-ASCII and invalid-UTF-8 strings, `latin1`/`UTF-8`/`bytes` encoding marks, `NULL` inside lists, and both ALTREP and materialized forms of the same value (`1:10` versus `c(1L, …)` take different C paths). | A defect. |
| `adversarial` (opt-in) | `nasty` plus objects that lie: a `class` attribute with no matching structure, `dim` inconsistent with length, factor codes outside `levels`, arbitrary attributes on anything. | **Only** a defect if the package documents that it accepts such input. Otherwise it is a hardening observation. |

Objects that are malformed at the C level and unreachable through the R API
are out of scope: that is fuzzing R itself, not the package. The level is
recorded in every sidecar so triage is never guesswork, and `adversarial`
findings are reported under a distinct label rather than mixed into the bug
count. *Not so in 0.1.0 (Stage 20, #146):* `nasty` generates no ALTREP
form, and no sidecar records the spec or its level; `?r_object` says so.

### Relationship to existing R packages

[`hedgehog`](https://cran.r-project.org/package=hedgehog) 0.2 (2025-11-03;
property-based testing with integrated shrinking, `forall()` for testthat,
and sequential state-machine testing through `command()`, `gen.actions()`
and `expect_sequential()`), [`quickcheck`](https://cran.r-project.org/package=quickcheck)
0.1.3 (a front end over `hedgehog`) and
[`fuzzr`](https://cran.r-project.org/package=fuzzr) (a fixed battery of
awkward arguments) cover random-input testing on CRAN, and `hedgehog` does
QuickCheck well. The difference is the driver: QuickCheck-style generators
consume an RNG and shrink through their own algebra, which cannot be steered
by coverage and cannot be fed from a fuzzing corpus; zufuzz's generator
consumes bytes, so an engine's feedback loop and the gated minimizer apply
directly, and — in 0.2.0, §17 — so does a property-testing front end that
keeps its failing examples, replays them first, and steers generation by
coverage with no engine installed. In 0.1.0, use `hedgehog` for properties
and zufuzz when you want coverage to find the shape or native code is
involved. From 0.2.0, use `hedgehog` for stateful testing and for generator
algebras that shrink composed values; use zufuzz when a property should
share its inputs with a fuzz campaign, persist its counterexamples, or report
what it reached.

## 12. Launcher, results, CI

`fuzz_file()` resolves an engine (§3), builds its command line —
`Rscript --vanilla <harness> <corpus> <args>` for the companion,
`afl-fuzz … -- Rscript --vanilla <harness>` for AFL++ — runs it under
`processx` with `R_NO_SEGV_HANDLER=1`, streams stderr to a log, applies
`time_limit`/`runs` (`-max_total_time`/`-runs` for the companion; `-V`/`-E`
for `afl-fuzz`; `-runs=N` for run-once, which reads it), and classifies the
outcome. Every child is started with processx's `cleanup_tree`, so a target's
own children, even in a process group of their own, die with it when the run
ends, times out or is interrupted (#73).

**Decided 2026-12-10: zufuzz moves from processx to zuproc before 0.1.0.**
[zuproc](https://github.com/pedrobtz/zuproc) gives the same `run()` with
`cleanup_tree` (its design §6.10, D13 names zufuzz as its first consumer)
with no dependency outside base R and the zu* family, so `processx` and its
`ps` dependency leave the Imports. Reason: `ps` 1.9.3 leaks a handle per
process scanned by the tree cleanup (#115, zufuzz.libfuzzer#17), suppressed
in `tools/valgrind.supp` until the switch. Until zuproc's zufuzz acceptance
(its Stage 9) is met, processx stays; the switch is roadmap Stage 22, and
the CRAN submission waits for zuproc 0.1.0 on CRAN. **Amended 2026-12-23:
after 0.1.0, not before.** zuproc is deferred in the portfolio's
r-universe plan, so zufuzz 0.1.0 ships on processx with the `ps`
suppression kept, and Stage 22 moved to the roadmap's "After 0.1.0".

**The artifact directory is the evidence;
the exit code only corroborates**, because engines disagree about exit codes
and none of them is the ground truth:

| Evidence, checked in this order | `stop_reason` |
| --- | --- |
| a new `crash-` artifact (companion) or `crashes/id:*` (AFL++) | `finding` |
| a new `timeout-`/`oom-` artifact or `hangs/id:*`, run-once's included (§4) | `finding` (kind `timeout` / `oom`) |
| the child was interrupted by the caller | `interrupted` |
| no artifact, and the engine's normal-completion signature is present (libFuzzer's final stats and exit 0; `afl-fuzz`'s exit after `-E`/time limit) | `budget` |
| anything else (harness failed to load, missing package, bad flag, engine not found after all) | `infrastructure` |

A test double — `tests/fixtures/fake-engine.R`, a script that behaves like a
supervisor and writes artifacts on cue — exercises every row inside
`R CMD check` with no real engine installed.

`zufuzz_result` fields: `engine`, `stop_reason`, `finding` (artifact,
sidecar, fingerprint, kind), `executions`, `exec_per_sec`,
`new_units_added`, `peak_rss_mb`, `corpus_dir`, `log`, `elapsed`, and the
engine's final stats verbatim (libFuzzer's `-print_final_stats` block, or
`afl-fuzz`'s `fuzzer_stats` file), with the common fields above parsed out
of whichever it was. *Not so in 0.1.0 (Stage 20, #145):* the result has
`engine`, `stop_reason`, `findings`, `finding`, `elapsed`, `status`,
`timed_out`, `artifact_dir`, `stdout` and `stderr`, as `?fuzz_file`
documents; the parsed statistics and the final stats are after 0.1.0.
`print()` never labels feature counts "paths". Findings are a distinct stop
reason so CI cannot mistake one for success.

The companion's `libfuzzer_engine()`, which `fuzz()` hands a campaign to,
is part of the companion interface, versioned by `companion_api_version`
(§15). The companion checks it before its first `.Call`; zufuzz does not
check the companion's.

CI layers:

1. Ordinary `testthat` replays committed regression fixtures with base R, and
   compares object assembly with a committed known-answer fixture (§11).
2. A separate smoke workflow runs `fuzz_file()` with fixed `-runs` and `-seed`
   and fails on `finding` or `infrastructure`.
3. Scheduled campaigns persist the corpus and upload artifacts and logs.

Long campaigns never run as examples or in `R CMD check`.

## 13. Packaging constraints

**`zufuzz` — CRAN is a 0.1.0 target, and these are the rules that make it one:**

- No engine, no vendored engine code, no C++. `src/` is `fdp.c`,
  `counters.c`, `protocol_afl.c`, `init.c`, built the same way on every
  platform; the AFL routines compile to no-ops where `<sys/shm.h>` is absent.
- `zufuzz.so` contains no call to `exit`, `abort`, `_exit`, or any stdio
  write. The Stage 0 symbol scan enforces it as a test, so the compiled-code
  NOTE cannot appear, and `R CMD check --as-cran` is clean on Linux, macOS,
  and Windows with no engine installed.
- Engines are external and optional, through CRAN's three sanctioned routes:
  `Suggests: zufuzz.libfuzzer` with
  `Additional_repositories: https://pedrobtz.r-universe.dev` (the pattern
  `INLA` and `cmdstanr` use); `SystemRequirements: AFL++ (optional)` found
  via `Sys.which()`; and, in 0.2, `install_engine()` writing only to
  `tools::R_user_dir("zufuzz", "cache")` after user consent, as `tinytex`
  and `torch` do. Nothing is downloaded or built at install time. No binary
  ships in the source package.
- Every engine-dependent test is `skip_if_not(engine_available(...))`; every
  campaign example is under `@examplesIf`; no vignette starts a campaign;
  the launcher's classification is tested against the fake-engine double.
  CRAN's check machines have no engine and the package must not care.
- Tests write only under `tempdir()`; the `.zufuzz/` directory is created
  only by `fuzz_file()` and `fuzz()`, never by a test or example.
- Minimum R 4.1. Imports, each added by the stage that first needed it:
  `digest` (the manifest digest, then SHA-1 artifact names), `jsonlite`
  (sidecars), `processx` (`replay()` and the launcher; replaced by
  `zuproc` after 0.1.0, §12), `codetools`
  (detecting globals a serialized closure would lose), `tools`
  (`pskill()`, so a worker signals its own crash from R rather than from
  compiled code), `utils`. No `callr`.
- Windows is a supported *installation* platform with a documented
  limitation (no campaign engine; `engines()` says so and points at WSL),
  not an `OS_type: unix` exclusion.

**`zufuzz.libfuzzer` — r-universe, never CRAN; its own repository:**

- libFuzzer is vendored under `src/libfuzzer/` from a pinned LLVM release
  (Apache-2.0 WITH LLVM-exception; record it in `LICENSE.note`/`inst/COPYRIGHTS`
  and `Authors@R` `cph`), verbatim, as a *file subset*: the Windows and
  Fuchsia sources, `FuzzerMain.cpp`, and `FuzzerInterceptors.cpp` are
  omitted; `FuzzerBuiltinsMsvc.h` is kept because `FuzzerUtil.h` includes it
  unconditionally. It builds with a C++17 compiler and needs no LLVM at
  install time (Apple clang measured; GCC is the first CI job). Precedent:
  `libfuzzer-sys`, Jazzer.
- `ZUFUZZ_LIBFUZZER_LIB` (or `ZUFUZZ_CLANG`, resolved through
  `--print-file-name`) links an external archive instead of the vendored
  tree — the escape hatch Atheris has as `$LIBFUZZER_LIB`/`$CLANG_BIN`. It is
  how Track N tests an ABI-matched clang build, and how LibAFL's drop-in
  `libFuzzer.a` can be evaluated without any zufuzz change.
- `R CMD check` will NOTE that compiled code calls `abort`, `exit`, and writes
  to stderr. That is this package's purpose and it is not submitted anywhere
  that objects.
- Linux and macOS only; `Makevars.win` refuses to build with a clear message.
- Depends on `zufuzz` for the counter region and everything R-side; adds no
  R API of its own beyond `preload_path()`.
- Build against libFuzzer's documented *interface* only —
  `LLVMFuzzerRunDriver`, the sancov registration calls, the
  `__sanitizer_weak_hook_*` symbols — never its internals. libFuzzer is in
  maintenance mode upstream (its authors moved to Centipede); interface
  discipline is the hedge, and it is what makes `libafl_libfuzzer`'s
  `libFuzzer.a` a link-time swap.

**Release order of the two packages (decided 2026-12-10):**

- 2026-12-10: zufuzz enters pedrobtz.r-universe.dev from its default
  branch (no `branch` field, as zuarchive/zuffi/zulm/zuxlsx), and moves to
  `*release` at its 0.1.0 tag. Waiting for CRAN would deadlock: Stage 20
  checks the companion's universe install before submission. The
  packages.json edit happens in Stage 20 at the latest.
- 2026-12-10: companion E6 runs inside zufuzz Stage 20, after Stage 9's
  comparison forwarding lands in the companion, so 0.1.0 is tagged once on
  a final feature set.
- Remaining order: Gate B engine-half → Stage 9 → 10 → finish 11 → 12 →
  17 → Gate C → 18 → 19 → 20 (with companion E6) → 21 → companion E7.

## 14. Validation and gates

Correctness tests use deterministic fixtures; stochastic discovery lives in
`bench/`. Required evidence:

| Area | Evidence |
| --- | --- |
| CRAN shape | `zufuzz.so` symbol scan finds no `exit`/`abort`/stdio/`__sanitizer_*`; `R CMD check --as-cran` has no compiled-code NOTE on Linux, macOS, Windows with no engine installed; every `stop_reason` reproduced by the fake-engine double inside check. |
| Bridge (companion) | R error → `crash-` artifact + sidecar + error exit; native segfault fixture → `crash-` artifact (with R's handlers reset); R `repeat {}` and native busy loop → `timeout-` artifact; Ctrl-C → clean stop; `-fork`, `-jobs`, `-minimize_crash` re-exec works; no R `longjmp` escapes the callback (run a harness that errors 10 000 times under `-fork=1 -ignore_crashes=1`). |
| Worker protocol (AFL++) | Same fixtures under `afl-fuzz`: R error → child-written sidecar + `crashes/id:*` imported as `crash-<sha1>`; segfault and `pskill(SIGABRT)` both reach the supervisor; hangs → `hangs/` → `timeout-`; fork server survives three `library()` calls before `fuzz()`; 10 000 persistent-mode inputs without RSS growth. |
| Instrumentation semantics | Original vs transformed agree on value, visibility, side effects, laziness, conditions, control transfers; fixtures include missing args, empty bodies, recursion, `on.exit`, byte-compiled input, S3 methods via the table. |
| Feedback | Counters reach the engine (companion: "Loaded 1 modules (N counters)"; AFL++: a non-zero bitmap and new paths); nested-prefix fixture solved by each engine with a fixed seed and budget; magic-string fixture solved via cmp hooks under the companion; the same fixtures are *not* solved by either unguided baseline in that budget. |
| Provider | Every method on empty input, one byte, and boundary ranges; the consumption algorithm matches its written spec byte for byte, and LLVM's `FuzzedDataProvider.h` outside the deviations of §11. |
| Reproduction | Deterministic error fixture confirms via `replay()`; history-dependent fixture reported as unconfirmed; fingerprint stable across processes. |
| Minimization | Reducible fixture shrinks and reconfirms; a candidate that changes the error is rejected; original untouched. |
| Launcher | Each `stop_reason` from a fixture; interrupt cleans up the child. |

Gates (details in the roadmap): **A** — bridge viable in R (signals, unwind,
artifacts, timeouts); gates the companion only; **B** — trustworthy R
feedback (semantics, counters, comparison tracing) under both engines;
**C** — measured usefulness (guided vs unguided, ≥ 30 predeclared seeds,
equal-attempt and equal-wall-time, on branch-heavy R code and a
representative package); **N** — native coverage feasibility.

Benchmarks: empty target, branch-heavy R target, thin `.Call` wrapper, one real
package. Separate probe overhead, provider overhead, and per-execution bridge
overhead. Report OS, R/compiler versions, hardware, flags, and seeds. Report
time-to-finding over all runs, not only successful ones.

### Fuzzing zufuzz itself (decided 2026-12-09)

The standard's `fuzz` row asks for coverage-guided fuzzing with an oracle
for each harness, and a reach floor (#54, #55). zufuzz has two kinds of
untrusted-input code, and each is fuzzed where its oracle lives:

- **The C provider and counters** under libFuzzer, through r-actions
  `fuzz.yml` (`tools/fdp/harness.cpp`, with its reach floor): the oracle
  is LLVM's own `FuzzedDataProvider.h` and a model of the counters, the
  same checks as the differential driver.
- **The R surface** (the provider's R face, `draw()` and `as_seed()`,
  `parse_sanitizer_log()`) under AFL++, by zufuzz itself: a job in
  `fuzz.yaml` installs zufuzz and runs `fuzz_file(engine = "afl")` over
  `tools/fuzz/harness-*.R`, each instrumenting copies of zufuzz's own
  functions so the engine is not measuring what it fuzzes. The oracles
  are round trips and known answers built from the fuzzed fields.

Rejected: an R-embedding libFuzzer harness for the R surface. It would
measure C coverage of R's interpreter, not the R code's branches, and
zufuzz is the tool that measures those. The self-fuzz job has no reach
floor of its own; r-actions' applies to the C harness. That it can find
something is shown by re-introducing #40's NA: the C harness reaches the
`INT32_MIN` bound through its argument header and fails on it.

### First real target: zutoml

Gate C's "representative package" is [zutoml](https://github.com/pedrobtz/zutoml),
a TOML parser and emitter with a C core and an R surface
(`toml_parse()`, `toml_emit()`, `toml_validate()`). Chosen on 2026-12-08 over
zujson (whose JSON grammar is too small to show guidance) and zuyaml (too large
a first target), because TOML has a published grammar, a conformance suite
(toml-test, already vendored in zutoml's tests) and an independent reference
implementation in every Python install.

A harness that only waits for a crash tests nothing a parser gets wrong, so
each zutoml harness carries an oracle that knows the answer:

| Oracle | Check | Where |
| --- | --- | --- |
| Validate agrees with parse | `toml_validate(x)` is TRUE exactly when `toml_parse(x)` returns without a `zutoml` parse error | in the harness, every input |
| Round trip | `toml_parse(toml_emit(v))` is identical to `v = toml_parse(x)` | in the harness, every accepted input |
| Reference implementation | Python's `tomllib` accepts exactly the documents zutoml accepts, and gives the same values in toml-test's tagged JSON | over the campaign's corpus after the run, since a Python process per input would dominate the budget |

The harnesses and their workflow live in `tools/targets/zutoml/` and are not
part of the package: zutoml is not a dependency of zufuzz, in either
direction. The reference run uses the TOML version both implementations
read; a document whose result differs only by a feature of another TOML
version is a listed deviation, never a finding. Findings are filed in
zutoml with their minimized artifact.

The campaign runs first under AFL++ (the worker path, with a sanitized R for
the C core), then under the companion with comparison tracing. The same
harnesses, corpus and budget under both, plus the unguided baseline, are
Gate C's real-package evidence.

Settled in Stage 16 (2026-12-09), each where the table above left it open:

- **"Identical" in the round trip is up to the emitter's two documented
  choices**: a whole double is written as an integer, and a table's own
  values come before its sub-tables. So the harness compares with integers
  read as doubles and keys sorted, everything else by `identical()`, and
  also requires `toml_emit()` of the re-parsed value to give the same text,
  and that text to validate as TOML 1.0.0. Plain `identical()` fails on 12
  of toml-test's valid documents with no defect present.
- **The validate oracle runs under both TOML versions zutoml reads**, and
  adds that a document valid as 1.0.0 is valid as 1.1.0, which only
  relaxes 1.0.0. `zutoml_unrepresentable` (valid TOML that R cannot hold)
  is the one refusal of `toml_parse()` that `toml_validate()` accepts.
- **The reference reads TOML 1.0.0 on both sides**: tomllib reads only
  1.0.0, and zutoml reads it with `version = "1.0.0"`. So no deviation
  for a TOML-version feature arises; the listed deviations are valid TOML
  R cannot hold, zutoml's resource limits, and tomllib's recursion limit,
  each with its reason in `reference.py`.
- **"Sanitized" is sanitizer.yaml's configuration**: zutoml built with ASan
  and UBSan, and the ASan runtime preloaded into the R that runs the
  harness (`AFL_PRELOAD` under AFL++), not a sanitized build of R. The
  sanitized R images were not practical in one job: `rocker/r-devel-san`
  is built with UBSan only, and `wch1/r-debug` is a 2.4 GB image on Ubuntu
  22.04, with no Python new enough for tomllib.
- **The seeds run once before the campaign**: AFL++ skips a seed that
  crashes and records nothing for it, so a defect the seeds reach would
  otherwise go unreported.

Settled in Stage 17 (2026-12-24), for the companion half and the
comparison (`bench/zutoml/`):

- **The unguided baseline instruments the harness's entry alone**, as
  `bench/harnesses/nested.R` does: libFuzzer sees one constant counter
  and nothing of zutoml, and the oracles still run on every input, with
  the same dictionary, flags and seeds as the guided arm. Comparison
  tracing is on in the guided arm only, since it lives in the
  instrumented closures.
- **Both arms are measured by the same instrument**: a run-once pass over
  the corpus each campaign leaves, with zutoml instrumented and
  `coverage_out` set. libFuzzer's last `cov:` in a guided campaign must
  equal that pass's reach, which checks the measurement against the
  engine. The unguided corpus is not only its seeds: libFuzzer's input
  reduction writes shorter inputs with the same one feature, and those
  reach zutoml's error paths.
- **Equal executions and equal wall time are separate campaigns.** Unlike
  a planted finding (Stage 12), coverage at E executions cannot be read
  off a run bounded by time.
- **Two seed corpora.** Stage 16's 745 toml-test documents already reach
  every site the harness can reach, so on them the arms can only tie; the
  one document `a = 1` leaves room to discover, and is the condition that
  can tell the arms apart.
- **The companion runs zutoml unsanitized.** The in-process path would
  need the ASan preload configuration (design §10), every oracle here is
  an R-level check, and Stage 16's campaign is the sanitized one.

## 15. Architecture and implementation map

### Four layers, one direction of dependency

```text
 zufuzz (CRAN)
            R layer  (R/)                        depends on
 ---------------------------------------------------------------------------
  fuzz.R           fuzz(): run-once, worker loop -> counters.c, protocol_afl.c
  engines.R        engines(), engine_available() -> nothing native
  instrument.R     instrument*()                 -> plants .Call into counters.c
  fdp.R objects.R  draw(), r_object(), FDP       -> fdp.c                  ONLY
  launcher.R       fuzz_file(), fuzz_function()
  replay.R         replay(), minimize()          -> processx (no native at all)
 ---------------------------------------------------------------------------
          native layer  (src/)          — no exit/abort/stdio, no C++
 ---------------------------------------------------------------------------
  counters.c       counter region, probe routine with three sink modes,
                   exported (start, end) accessor for engines    <- no engine symbols
  protocol_afl.c   shmat, fork server on fd 198/199, next_input, report
  fdp.c            byte cursor + primitive decoding              <- no engine dependency
 ===========================================================================
 zufuzz.libfuzzer (r-universe)            depends on zufuzz, downward only
 ---------------------------------------------------------------------------
  bridge.cpp   LLVMFuzzerRunDriver, callback, unwind, signal reset, abort,
               registers zufuzz's region with __sanitizer_cov_8bit_counters_init,
               cmp/memcmp/memmem forwarding, preload glue
  libfuzzer/   vendored, pinned                      <- depended on by bridge only
```

Arrows never point upward, never cross the package boundary upward, and
never point sideways into `libfuzzer/` except from `bridge.cpp`. `counters.c`
exports the region and knows the sink modes; it does not know any engine's
symbols. That single rule is what keeps `zufuzz` on CRAN, what makes the
value layer usable on its own, and what lets a sanitized R build be an AFL++
worker with nothing preloaded.

### Three entry paths, one launcher

```text
 companion (in-process)        worker (AFL++)                   run-once (no engine)
 ----------------------        --------------------------       ----------------------
 Rscript harness.R corpus/     afl-fuzz -i -o -- Rscript h.R    Rscript harness.R crash-x
   instrument_package()          instrument_package()             instrument_package()
   fuzz()                        fuzz()  -> attach: shmat,        fuzz()  -> for each file:
     |                             fork server on 198/199           run closure, record hits
     v                             |                                |
   LLVMFuzzerRunDriver             v                                v
     | never returns             repeat: next_input ->            coverage_out, return
     v                             tryCatch(closure)
   callback -> R closure           |  error -> sidecar ->
     |                             |  pskill(SIGABRT)
     v                             v
   abort() -> crash-<sha1>       afl-fuzz records crashes/id:*
                                                 \
                    fuzz_file() / fuzz_function() —— processx —— any of the three
                    replay() / minimize()  —————— run-once, always
                                                   |
                                                   v
                              artifact directory scan -> zufuzz_result
```

Only the companion column ends the process. The worker column is stopped by
its supervisor. The run-once column returns, and it is the only column
`replay()` and `minimize()` ever use, which is why they need no engine and
work on Windows. The value layer (below) belongs to none of them and runs
anywhere.

### Is `draw()` pure R? No — and deliberately so

`draw()` is R for spec interpretation and object assembly, C for the byte
cursor and primitive decoding. It loads no libFuzzer, spawns no process, and
needs no instrumentation.

The rule behind the split:

> **The byte-to-value mapping is implemented exactly once, in `src/fdp.c`.**
> `draw()` and `fdp$consume_object()` are two front doors onto the same code.

A pure-R `draw()` would mean two implementations of that mapping — one for
interactive use, one for the campaign hot loop — which would drift and
silently break "same bytes, same object", the invariant the whole structured-
input design rests on (§11). One implementation also keeps the per-input cost
in C, where a campaign executes it millions of times.

Object *assembly* (attributes, encoding marks, ALTREP versus materialized
forms, factor construction) stays in R because it is fiddly and rarely the
bottleneck. That split is provisional: Stage 12 measures it, and assembly moves
to C only if the benchmark says so.

### What each export actually needs

| Export | Native code | Needs an engine | Usable in a live session | Windows |
| --- | --- | --- | --- | --- |
| `r_object()` | none (a spec object) | no | yes | yes |
| `fuzzed_data_provider()` | `fdp.c` | no | yes | yes |
| `draw()`, `as_seed()`, `object_from()` | `fdp.c` | no | yes | yes |
| `instrument()`, `instrument_package()`, `instrumentation_report()` | plants probes calling `counters.c` | no | yes (inert without a campaign) | yes |
| `engines()`, `engine_available()` | none | no | yes | yes (reports none) |
| `fuzz()` run-once / `coverage_out` | `counters.c` | no | yes | yes |
| `fuzz()` under AFL++ | `counters.c`, `protocol_afl.c` | supervisor attached | **no** — refuses `interactive()` | no |
| `fuzz()` under the companion | `bridge.cpp` (companion) | **yes** | **no — exits the process** | no |
| `fuzz_file()`, `fuzz_function()` | none in the caller | in the child, any engine | yes | no (`infrastructure`: no engine) |
| `replay()`, `minimize()` | none in the caller | no — run-once in the child | yes | yes |
| `sanitizer_options()`, `sanitizer_status()` | none | no | yes | yes (status: unknown) |
| `preload_path()` (companion) | none | no | yes | no |
| `forall()`, `draw_with()`, `assume()` (0.2.0, §17) | `fdp.c`; `counters.c` when the target is instrumented | no | yes | yes |
| `as_harness()`, `law_roundtrip()`, `law_deterministic()`, `law_truncation()` (0.2.0, §17) | none in the caller | no | yes | yes |

Three consequences worth stating plainly: the generator, provider,
instrumentation, replay, minimization, and coverage reporting work on Windows
and in any interactive session even though no engine does; nothing a user
calls interactively can take the session down, because both campaign modes of
`fuzz()` refuse `interactive()`; and the CRAN package can be fully tested by
`R CMD check` on a machine with no engine, because every engine-free row above
is a real code path, not a stub.

### Versions frozen at 0.1.0 (Stage 20, 2026-12-24)

| Constant | Value | Recorded in |
| --- | --- | --- |
| `sidecar_schema_version` (`R/sidecar.R`) | 4 | the sidecar's and the coverage report's `schema` |
| `instrumentation_version` (`R/plan.R`) | 2 | the sidecar's `instrumentation.version`, the manifest digest, `instrumentation_report()$version` |
| `fingerprint_version` (`R/fingerprint.R`) | 2 | folded into the R-error fingerprint |
| `sanitizer_report_version` (`R/sanitizer.R`) | 2 | folded into the sanitizer fingerprint |
| `generator_version` (`R/objects.R`) | 1 | `r_object_spec$version`, the sidecar's `decoding.generator` |
| `provider_version` (`R/fdp.R`), `ZUFUZZ_PROVIDER_VERSION` (`src/zufuzz_core.h`) | 1 | the sidecar's `decoding.provider` |
| `companion_api_version` (`R/fuzz.R`) | 1 (an integer) | nowhere: the companion reads it |

Decided 2026-12-25 (#150). The data provider is versioned like the
generator, and both are in every sidecar (schema 4, §8), because a decoding
change otherwise made an old crash replay as `normal` with only a package
version to say why.

The companion interface is versioned for the companion: the
`zufuzz_counter_region` and `zufuzz_set_cmp_hook` CCallables, with the
types and codes `src/zufuzz_core.h` declares for them, and the contract of
the companion's `libfuzzer_engine()`, its formals and what `fuzz()` passes.
`R_GetCCallable()` matches by name only and the companion hand-copies the
types and codes, so a change on either side would otherwise surface as a
wrong call, not a refusal. `companion_api_version` is an internal integer
in zufuzz's namespace, and the companion reads it before its first `.Call`
with `get0("companion_api_version", envir = asNamespace("zufuzz"),
inherits = FALSE, ifnotfound = 1L)`, so a zufuzz without it reads as 1.
That is Matrix's pattern: its ABI version, which TMB checks at load against
the one it was built with. A getter was weighed: an export would add public
API for one reader, and a CCallable getter fails in `R_GetCCallable()`
when it is missing, where "missing means 1" needs a lookup that can come
back empty. It stays out of the sidecar, since it says nothing about what an
artifact's bytes mean. The companion's check comes with its own release
work; zufuzz does not check the companion.

The AFL fork-server protocol (fds 198/199, the `ZF_FS_*` codes) stays
unversioned. AFL++ owns the protocol's version, in its own handshake since
4.20c, and the `ZF_FS_*` codes never leave one build of zufuzz: R and
`protocol_afl.c` are compiled and shipped together. The freeze above is
enough.

A change to any row above, or to the fork-server protocol, is a NEWS entry
and a version bump of its own.

### File responsibilities

**`zufuzz` (CRAN):**

| Location | Responsibility |
| --- | --- |
| `src/counters.c` | Counter region allocation, probe hit routine with the three sink modes, `(start, end)` accessor exported for engines. No engine symbols. |
| `src/protocol_afl.c` | `shmat` of the AFL bitmap, fork server on fds 198/199, `next_input`, `report`. Leaf routines only; no-ops on Windows. |
| `src/fdp.c` | Provider cursor and consumption algorithm, including object generation. |
| `src/init.c` | Routine registration (`R_useDynamicSymbols(FALSE)`, `R_forceSymbols(TRUE)` — so a planted probe cannot be redirected by anything a user can shadow); `R_RegisterCCallable()` of the counter-region accessor and the comparison hook for the companion, whose version is `companion_api_version`. |
| `R/fuzz.R` | `fuzz()`: engine resolution, run-once mode, the worker loop, escaped-error handling and `pskill`, RNG and GC torture, `coverage_out`. |
| `R/engines.R` | `engines()`, `engine_available()`, the search order, install hints. |
| `R/instrument.R` | Planning, transformation, comparison rewriting, binding replacement, report. |
| `R/fdp.R`, `R/objects.R` | R face of the provider; `r_object()` spec, assembly, validity levels, `draw()`, `as_seed()`, `object_from()`. |
| `R/launcher.R` | `fuzz_file()`: per-engine command lines, artifact-directory classification, AFL import, `zufuzz_result`. |
| `R/fuzz_function.R` | Harness generation for `fuzz_function()`: name resolution, `expect` validation, input adapter. |
| `R/replay.R`, `R/minimize.R` | Run-once replay, fingerprints, the gated reducer and its accelerators. |
| `R/sidecar.R` | Sidecar schema, read/write, environment capture, SHA-1 names via `digest`. |
| `tests/fixtures/fake-engine.R` | The supervisor test double that lets the launcher be tested on CRAN. |
| `fuzz/`, `bench/` | Development harnesses and experiments, build-ignored. |

**`zufuzz.libfuzzer` (r-universe, separate repository):**

| Location | Responsibility |
| --- | --- |
| `src/libfuzzer/` | Vendored libFuzzer file subset, pinned version in `src/libfuzzer/VERSION`. |
| `src/bridge.cpp` | `LLVMFuzzerRunDriver` call, callback, unwind protection, signal reset, error → sidecar → `abort()`, fingerprint gate, region registration, cmp/memcmp/memmem forwarding, custom-mutator delegation. |
| `R/fuzz_libfuzzer.R` | The in-process `fuzz()` method zufuzz dispatches to; wrapper script for re-exec. |
| `inst/preload/` or build step | Preload object for Configuration B and Track N. |

## 16. Open items to verify empirically (not assumptions)

1. The signal reset strategy on Linux and macOS, with and without ASan, against
   the pinned libFuzzer's `SetSigaction` (chains `SIGSEGV`, skips other
   pre-handled signals). `R_NO_SEGV_HANDLER` predates R 4.4 per NEWS; confirm
   it exists at the package minimum R version.
2. Vendored libFuzzer compiles cleanly with R's default flags on Ubuntu (GCC),
   macOS (Apple clang), and R-devel; identify any `-pedantic` noise to silence
   locally rather than by patching sources.
3. `R_UnwindProtect` cost per input; whether `R_tryCatch` alone suffices.
4. Probe cost: `.Call` with an embedded `NativeSymbolInfo` vs alternatives;
   whether JIT compilation of transformed closures changes anything.
5. `-fork`/`-jobs` through the wrapper script, including `--vanilla` vs a
   project `.Rprofile` that the user relies on.
6. Whether libFuzzer's `-rss_limit_mb` thread interacts badly with R's
   allocator or `gctorture`.
7. Dynamic-symbol resolution for sancov callbacks under both sanitized
   configurations (track N).
8. **Vendored libFuzzer builds with GCC.** Static evidence is strong (every
   construct used is a GCC builtin; upstream guards against a GCC warning);
   an actual green build on Ubuntu with the system GCC is not yet in hand. It
   gates the choice of pinned release: companion Stage E0's first CI job.
9. AFL's fork server treats a child that dies of `SIGABRT` raised from R via
   `tools::pskill()` as a crash, in both plain and persistent modes — and
   `AFL_SKIP_BIN_CHECK=1` plus a bitmap zufuzz writes itself satisfies
   `afl-fuzz`'s startup checks in current AFL++ (python-afl proves the
   original AFL; AFL++ added checks since).
10. `R CMD check --as-cran` on all three platforms produces no compiled-code
    NOTE for `zufuzz.so` — i.e. the Stage 0 symbol scan and CRAN's scanner
    agree on what counts as an entry point that might terminate R.
11. `afl-fuzz` on macOS with an R worker: speed, the crash-reporter
    interaction, and whether the deferred fork server survives R's startup.
12. Where CmpLog's `__afl_cmp_map` can be written from a non-afl-cc child, for
    comparison tracing on the AFL++ engine in 0.2.
13. Whether `-minimize_crash`/`afl-tmin` acceleration actually saves time over
    the gated R-side reducer for typical R error findings, or whether the
    accelerators should be dropped for simplicity.
14. (§17) Whether `testthat::is_checking()` is the right switch to make the
    example database read-only, and what `devtools::test()` and
    `R CMD check` each report through it on all three platforms.
15. (§17) Capturing testthat 3e `expectation_failure` conditions inside
    `forall()` without disturbing the reporter's accounting; `hedgehog`'s
    `forall()` does it and is the first thing to read.
16. (§17) Shrink quality with LLVM's layout, where integers are consumed
    from the back and strings from the front: Hypothesis's "shortlex-smaller
    bytes are simpler values" does not hold, so Gate P measures the result
    against known minimal examples rather than assuming it. Whether an
    opt-in front-consumed layout for properties is worth the corpus
    incompatibility is decided by that measurement.
17. (§17) The per-example cost of the `.Random.seed` determinism check, and
    whether `draw_with()` can detect `Sys.time()`-style non-determinism at
    all beyond re-drawing the failing bytes once.

## 17. Property testing on the same bytes (0.2.0)

Added 2026-10-31. None of it is 0.1.0 work (§2). After Stage 13 ships, a
new roadmap turns §17's stage table into stages and issues, as the
portfolio's `building-a-package.md` prescribes for a next version.

### Why here, and what is new

QuickCheck-style property testing is covered on CRAN: `hedgehog` 0.2 has
generators, integrated shrinking, `forall()` for testthat and sequential
state-machine testing; `quickcheck` wraps it (§11). The gap is not
QuickCheck. It is what Hypothesis did to QuickCheck for Python: every
generator is a deterministic function of a byte stream, so that

- shrinking is one generic byte reducer for every generator, including
  composed ones;
- a fuzzing corpus seeds the property tests and a failing property is a
  fuzz seed, because both are bytes;
- failing examples persist in a database and replay first on the next run,
  so a property test stops being flaky and starts being a regression suite;
- coverage can steer generation, because the engine's view of an input is
  bytes it can mutate.

zufuzz has the expensive half already, built for fuzzing: the provider and
`r_object()` are the byte stream and are deterministic by the honesty rule
of §11; `minimize()` is the fingerprint-gated reducer (§9); `counter_hits()`
is per-input coverage of R code with no engine attached (§6); run-once mode
is the in-process execution model that returns (§4). The property-testing
front end is a few hundred lines of R over those four. In a sibling package
it would be a package whose only content is calls into this one.

The claim, stated so it can be falsified: **a property test and a fuzz
harness are the same function of the same bytes.** The differences are who
supplies the bytes (an engine for hours, or `forall()` for a hundred
examples inside `R CMD check`) and what a failure becomes (an artifact, or a
testthat failure holding the shrunk example).

### The shape

```r
test_that("parse() and serialize() round-trip", {
  forall(r_object(types = c("list", "character", "double"), max_depth = 3),
         function(x) expect_identical(parse(serialize(x)), x))
})

# a domain generator: any function of a provider
iso_date <- draw_with(function(fdp) {
  as.Date(fdp$consume_int_in_range(-20000L, 40000L), origin = "1970-01-01")
})
forall(list(iso_date, iso_date), function(from, to) {
  assume(from <= to)
  expect_true(all(seq(from, to, by = "day") >= from))
})
```

```r
forall(generator, property, examples = 100L, seed = NULL, shrink = TRUE,
       database = NULL, corpus = NULL, coverage = c("auto", "off", "on"),
       instrument = NULL, label = NULL)
draw_with(fn)                # fn(fdp) -> value; composes by calling other draws
assume(condition)            # discard this example; too many discards fail
as_harness(generator, property, path)   # the property as a fuzz harness script
law_roundtrip(encode, decode, generator, ...)
law_deterministic(f, generator, ...)
law_truncation(decode, corpus, classes, ...)
```

- `generator` is an `r_object()` spec, a `draw_with()` function, or a list
  of either, one per argument of `property`. A spec is itself a function of
  the provider; `draw_with()` is how domain values are built, by composing
  provider calls and other draws. There is no generator algebra of its own
  (decision P2): composition is R function composition over the provider,
  as Hypothesis's `data()` and `draw()` work, and the byte-to-value mapping
  stays in `fdp.c` (§15).
- `property` receives the drawn values. A testthat expectation failure or
  an escaped error is a failing example; the harness rules of §3 apply
  (expected rejections are caught narrowly; no generic handler).
- Every example is bytes. `seed = NULL` derives the byte stream from
  `label` — by default the enclosing `test_that()` description and file —
  so a suite is deterministic by default and differs per test; `seed =
  "random"` explores and prints its seed on failure; `ZUFUZZ_SEED` overrides
  both for CI exploration (decision P3).
- On failure, `forall()` shrinks in-process (below), renders the minimal
  example (the object through `str()`, its bytes, the database entry), saves
  it, and fails: under testthat through the reporter as an expectation
  failure, elsewhere as a `zufuzz_property_error`. On success it returns a
  `zufuzz_property` invisibly: examples run, discards, shrink steps, sites
  reached when the target is instrumented, and the seed.

### Where examples come from, in order

1. **The database** (below): every stored example for this label runs
   first, so a known counterexample fails in the first millisecond.
2. **`corpus`**, when given: an engine corpus directory or an artifact
   directory, run through the generator. This is the bridge from a campaign:
   `fuzz_file()` found it, `forall()` keeps checking it.
3. **Fresh draws** from the derived stream, through `fdp.c`, exactly as
   `draw()` produces them.
4. **Steered draws**, when `coverage` is on (below).

### Shrinking, in-process

The §9 reducer is parametrised by an oracle. The fresh-process oracle
(`replay()` with `ZUFUZZ_EXPECT_FINGERPRINT`) stays what `minimize()` uses
for artifacts, since a crash must be reproduced in a process that can die.
The in-process oracle re-draws a candidate's bytes through the generator,
runs `property` under `tryCatch`, and accepts the candidate only when the
failure's fingerprint matches the original's: §9's fingerprint, with the
**message excluded by default** (as §9's has been since 2026-12-09) because property messages embed the values being shrunk
(`expected 3, got 4`); `shrink = "message"` includes it. Passes: the existing
delta debugging over bytes, then zero-a-block and delete-a-block passes that
target the provider's layout (integers at the back, strings at the front).
Before shrinking, the failing bytes are drawn a second time and the object
compared: a difference means the generator broke the honesty rule, and the
result says so (`zufuzz_generator_error`) instead of shrinking noise.

Honest limit, recorded as open item 16: Hypothesis's shrinker is good
because its byte layout makes shortlex-smaller bytes simpler values. The
provider mirrors LLVM's layout for corpus compatibility and does not have
that property everywhere. Shrink quality is therefore a measured gate
(Gate P), not an assumption, and a front-consumed layout for properties is
an opt-in to consider only if the measurement demands it.

### The example database

testthat's `_snaps/` is the precedent: a directory under `tests/testthat/`
that tests write, that is committed, and that CI reads. `forall()` writes
`tests/testthat/_zufuzz/<test-file>/<label>-<sha1-prefix>.bin` on failure,
bytes only, in the artifact format, so `object_from()`, `replay()` and
`as_seed()` read it unchanged. It writes only when it is not running under
`R CMD check` (`testthat::is_checking()`, open item 14) and the directory is
writable; under check the database is read-only and §13's rule that tests
write only under `tempdir()` holds. `database = FALSE` disables it;
`options(zufuzz.database)` and `ZUFUZZ_DATABASE` relocate it. Entries are
never deleted automatically; `database_prune(path)` removes those whose bytes
no longer fail, and says so.

### Coverage-steered generation, with no engine

When the target is instrumented — `instrument = "pkg"` on the call, or an
earlier `instrument_package()` in the test file's setup — `forall()` reads
`counter_hits()` after each example and keeps, in memory, the examples that
reached a new site or a new hit-count bucket. With `coverage = "on"` (or
`"auto"`, which is on exactly when something is instrumented) it spends half
the remaining budget on steered draws: a kept example's bytes with one of
five operators applied — flip a byte, set a byte or word to an interesting
value, delete a block, duplicate a block, splice with another kept example.
No dictionary, no power schedule, no disk; at most `examples` runs in total.
The result reports sites reached, so a property test also says how much of
the package it exercised.

This is the one place §17 touches a recorded rule. §0 and `CLAUDE.md` say
zufuzz implements no mutator, no corpus store and no scheduler, and the
reason was an in-package *campaign* engine: hours of search, corpora on
disk, scheduling, competing with libFuzzer and AFL++ and losing. A unit test
is a different product. It runs where no engine can — CRAN's check
machines, Windows, an interactive session — for a hundred examples, and the
question is only whether a hundred steered examples beat a hundred random
ones. Decision P4 narrows the rule to campaigns and Gate P answers the
question with fixtures; if the answer is no, the five operators go and the
coverage report stays.

### Generators in 0.2.0

- `draw_with(fn)`, with two checks that enforce §11's honesty rule from the
  outside: `.Random.seed` must be unchanged by a draw (checked on every
  example; open item 17 measures the cost), and re-drawing a failing
  example's bytes must give an identical object.
- `r_object()` gains `types` `"factor"`, `"raw"`, `"complex"` and
  `"data.frame"` (equal-length columns of the other types; zero-row and
  zero-column shapes at `nasty`), and an `edges = TRUE` sub-distribution:
  for doubles subnormals, `.Machine$double.eps` neighbours, 2⁵³ ± 1,
  `DBL_MAX`, powers of two and exact halves; for integers 0, ±1 and
  `.Machine$integer.max` neighbours; for strings combining marks, bidi
  controls, surrogate code points encoded as UTF-8 (invalid), and maximal
  NUL-free lengths. The validity table of §11 grows a column; nothing moves
  between levels.
- Three generic laws, because every format package in the portfolio writes
  them by hand: `law_roundtrip()` (decode of encode is identical),
  `law_deterministic()` (two encodes of one object are byte-identical),
  `law_truncation()` (every proper prefix of every corpus file decodes or
  raises one of the named classes, never any other error). They are
  `forall()` calls with a fixed property. Format-specific suites stay out
  (decision P7).

### Promotion both ways

`as_harness(generator, property, path)` writes a harness script whose
`test_one_input` draws through the same generator and runs the property, so
`fuzz_file()` or `afl-fuzz` can spend hours on what the test spent a
hundred examples on; its findings are property examples (`forall(corpus =)`)
and its artifacts render with `object_from()`. `as_seed()` moves database
entries into a corpus. `fuzz_function()` already generates a harness from a
function; `as_harness()` is the same idea from a property.

### What does not change

The engines, the two seams, `fuzz()` and its modes, §13's CRAN rules (no
new `Imports`; `testthat` stays in `Suggests`, and `forall()` works without
it), §15's layering (`R/property.R` depends on `fdp.c` and, when
instrumented, `counters.c`; the reducer stays in `R/minimize.R` with an
oracle argument; the in-process path uses no `processx`), and the harness
rules of §3, which properties inherit.

### Decisions (amendment)

- **P1.** Property testing lives in zufuzz, not in a sibling and not in
  `hedgehog`: the byte stream, the reducer and the coverage reader are here.
- **P2.** Generators are functions of the provider; `r_object()` specs are
  one kind. No `gen.map`/`gen.bind` algebra of its own. The byte-to-value
  mapping stays in `fdp.c` (§15's rule), so a campaign and a property draw
  identical objects from identical bytes.
- **P3.** Deterministic by default: the stream derives from the test label;
  `seed = "random"` and `ZUFUZZ_SEED` opt into exploration. A test under
  `R CMD check` never depends on luck.
- **P4.** Coverage-steered generation runs in-process and bounded (five
  operators, memory only, at most `examples` runs), narrowing the
  no-mutator rule to campaigns. Gate P can remove it. **Most worth a second
  look.**
- **P5.** The example database is a committed `tests/testthat/_zufuzz/`
  directory, read-only under `R CMD check`, in the artifact byte format.
- **P6.** One reducer, two oracles. The fingerprint gate is kept in both;
  for properties the message is excluded by default.
- **P7.** Three generic laws ship; format-specific law suites do not.
- **P8.** `hedgehog` remains the recommendation for stateful (`command()`)
  testing and for generator algebras with integrated shrinking of composed
  values. State-machine testing over bytes is a later item, not 0.2.0.
- **P9.** Nothing in §17 starts before Stage 13 (0.1.0) is released.

### Stages (proposed) and Gate P

| Stage | Delivers | Complete when |
| --- | --- | --- |
| P0 | reducer refactor: oracle argument; the in-process oracle | `minimize()`'s tests pass unchanged; a property fixture shrinks in-process |
| P1 | `forall()`: specs and `draw_with()`, `assume()`, derived seeds, testthat failure, result and `print()` | deterministic fixtures for every argument and both failure kinds |
| P2 | in-process shrinking, minimal-example rendering, the two determinism checks | shrink-quality suite: ten properties with known minimal examples reached within 1 000 steps each |
| P3 | the example database, replay-first, `database_prune()` | nothing written under `is_checking()`; replay-first proven by fixture |
| P4 | coverage-steered generation; sites reached in the result | Gate P |
| P5 | `r_object()` types and `edges`; validity table extended | §11 tests for every new value |
| P6 | `as_harness()`, `forall(corpus =)`, the three laws | a property fuzzed under AFL++ in CI, its finding replayed as an example |
| P7 | vignette "Properties and fuzzing on one input"; benchmarks against `hedgehog` (time per example, shrink steps, minimal-example size) | §14 evidence recorded; `NEWS.md` |

**Gate P.** On at least ten predeclared property fixtures with a planted bug
reachable only through a specific input shape (nested-prefix and
magic-string style, as Gates B and C use), `forall(coverage = "on",
examples = 1000)` finds the bug in at least eight, where fresh draws at the
same budget find it in at most three; three seeds each; time per example
reported alongside. A pass keeps P4. A fail removes the five operators and
keeps the coverage report, and the §1 amendment table records the result.
