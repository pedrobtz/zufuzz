# Sanitizers

Most R packages that matter to a fuzzer have C or C++ underneath. A
fuzzer on its own only notices a native bug when the process actually
dies, and the memory-safety bugs worth finding usually do not die at the
point of the defect. They corrupt something and carry on, and the crash
— if it comes at all — happens somewhere else, on a later input, in
unrelated code.

A sanitizer closes that gap. It turns “wrote four bytes past the end of
a buffer” into a report and an immediate death, at the line responsible.

**zufuzz never owns a sanitizer.** It orchestrates processes that have
one, reads the reports they leave behind, and tells you when a run you
believed was sanitized was not. That is the same split Atheris and Ruzzy
make.

## Three separate capabilities

Keeping these apart explains why some of this works everywhere and some
of it does not.

| Capability | Who provides it | Needs |
|----|----|----|
| Catching a native crash and saving the input | the engine’s signal handling | nothing |
| Detecting memory-safety and UB bugs that do not crash | the ASan/UBSan runtime compiled into the target | a sanitized build |
| Native coverage feedback | Clang SanitizerCoverage, delivered to an in-process engine | the companion package |

The first is always available. The second is what this vignette is
about. The third is not in 0.1.0.

## The recommended configuration

Run `afl-fuzz` over an R that is itself a sanitized build. The R process
that runs your target is an ordinary child of the supervisor, the
sanitizer runtime is simply present, and nothing has to be preloaded or
injected.

Community images that already have this:

- `rocker/r-devel-san` — GCC, ASan + UBSan
- `rocker/r-devel-ubsan-clang` — Clang, ASan + UBSan, with the runtime
  linked into R’s executable
- `wch1/r-debug` — supplies `RDsan` and `RDcsan` binaries

zufuzz’s own `docker/Dockerfile` builds on `rocker/r-devel-ubsan-clang`
and adds AFL++, the zufuzz.libfuzzer companion and a native fixture with
one deliberate defect of each kind; `docker/verify-image.R` is the
end-to-end check of everything on this page, run in CI.

Install your target package *inside* the image, so it is compiled with
the same instrumentation, then run the campaign as usual:

``` sh
ASAN_OPTIONS=detect_leaks=0:alloc_dealloc_mismatch=0:allocator_may_return_null=1:abort_on_error=1:symbolize=0 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1:abort_on_error=1 \
afl-fuzz -i corpus -o out -- Rscript harness.R
```

From R,
[`sanitizer_options()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_options.md)
gives the same options, and `fuzz_file(env =)` passes them to the child:

``` r

san <- sanitizer_options()
san[["UBSAN_OPTIONS"]]
#> [1] "print_stacktrace=1:halt_on_error=1"
fuzz_file("harness.R", corpus = "corpus", engine = "afl", env = san)
```

The two additions in the shell line are AFL++’s. `afl-fuzz` refuses to
start when `ASAN_OPTIONS` lacks `symbolize=0`, and records nothing when
UBSan exits with status 1 instead of aborting.
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
adds both to the environment it gives `afl-fuzz`, and to nothing else:
[`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md) and
the re-run that describes a finding stay symbolized, because a
fingerprint needs function names.

AFL++ steers by R’s branches only. A prefix that only the native code
checks is invisible to it, and AFL++’s trimming will cut it out of a
seed; keep such seeds whole with `AFL_DISABLE_TRIM=1`.

### Why each option

None of these are stylistic; a campaign misbehaves without them.

- **`detect_leaks=0`** — R deliberately leaves allocations for the OS to
  reclaim at exit. With leak detection on, every run ends in a leak
  report, and real findings are buried under them. A leak report from a
  zufuzz run therefore means this option did not reach the process, and
  zufuzz reports it as a configuration fault rather than as a finding.
- **`allocator_may_return_null=1`** — lets a huge allocation reach R’s
  own out-of-memory path, where it becomes an R error. Without it ASan
  aborts and you get a “finding” that is really the fuzzer asking for 2
  GB.
- **`abort_on_error=1`** — makes a report end in `SIGABRT`. This one is
  load-bearing: without it ASan exits with status 1, and a supervisor
  watching for a crash records *nothing at all*. The campaign looks
  clean.
- **`halt_on_error=1`** — UBSan otherwise prints and continues, so the
  input that caused it is long gone by the time anything notices.

## Check that it took effect

The failure worth designing against is a sanitized campaign that quietly
was not one: it finds fewer bugs, exits zero, and looks exactly like a
clean run.

So
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
checks. When `env` asks for `ASAN_OPTIONS` or `UBSAN_OPTIONS` and no
sanitizer runtime is in the process that will run the target, it warns
before the campaign starts:

``` r

fuzz_file("harness.R", corpus = "corpus", engine = "afl", env = san)
#> Warning message:
#> zufuzz: sanitizer options were given, but no sanitizer runtime is loaded in
#> this R. The campaign will run unsanitized: memory errors that do not crash
#> outright will go unnoticed. See vignette("sanitizers", package = "zufuzz").
```

The runtime counts as present only when it is actually in the process:
mapped as a library, read from `/proc/self/maps`, or linked into the R
executable that is mapped there. Clang links its runtime into the
program, so a clang-built sanitized R maps no `libasan`; its executable
names the runtime’s entry points instead, and that counts as present
too. Build flags and `LD_PRELOAD` are never counted as proof: they say
what was asked for, not what happened. When `env` preloads something, a
fresh R started with that environment is what is asked. On platforms
with no `/proc` nothing can be told, and
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
stays silent rather than guessing in either direction.

[`sanitizer_status()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_status.md)
asks the same question of the R you are in, and says what it saw:

``` r

sanitizer_status()
#> <zufuzz sanitizer status>
#>   sanitized (asan, ubsan)
#>    - runtime linked into the R executable: asan, ubsan
#>    - R builds packages with -fsanitize=address,undefined
```

## What a native finding looks like

A sanitizer abort kills the process outright, so no R code runs
afterwards and there is no R condition to record. zufuzz rebuilds the
finding from the log. Each `crash-` artifact a campaign leaves without a
sidecar gets one: from the campaign’s own log under the in-process
engine, where libFuzzer names the artifact after the report, and from
one re-run of the artifact under AFL++, which keeps none of its target’s
output. The sidecar’s `sanitizer` field holds the report’s kind,
category, `SUMMARY:` line and frames, the exit status and signal, and
the sanitizer options and preload in effect; the log itself is saved
beside the artifact as `crash-<sha1>.log`.
[`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md) runs
under the recorded options, and says so when a recorded preload is
missing here:

``` r

res <- replay("harness.R", "crash-9c1185a5...")
res$outcome
#> [1] "sanitizer"
res$native$category
#> [1] "heap-buffer-overflow"
res$native$top_frames
#> [1] "zujson_decode_utf8 utf8.c:204" "zujson_parse parse.c:77"
```

Two details in `top_frames` are deliberate. The sanitizer’s own
interceptors are dropped — frame \#0 of a heap overflow is
`__asan_memcpy`, which is true and tells you nothing — and so are R’s
evaluator frames, which appear in every finding and so cannot tell two
bugs apart.

The fingerprint is the kind, the category, and the top frame that
belongs to your code. Not the address, the pid, the shadow bytes, or the
build directory: those change between runs of the same defect, and a
fingerprint that follows them would match nothing and gate nothing.

## Findings that cannot be minimized

[`minimize()`](https://pedrobtz.github.io/zufuzz/reference/minimize.md)
confirms each smaller candidate by the fingerprint of an R error, so it
does not minimize sanitizer findings in this release; it says so rather
than reporting that the finding no longer reproduces. Two kinds of
native finding it would refuse in any case, and the refusal is the
correct answer rather than a limitation:

- **A bare signal with no report.** Nothing describes the defect, so a
  smaller input that also dies cannot be shown to die of the *same*
  thing. Both `afl-tmin` and libFuzzer’s `-minimize_crash` will happily
  shrink one crash into a different one and report success; zufuzz will
  not. Re-run under a sanitized build to get a report worth shrinking.
- **A leak report**, which means the options above did not take effect.

The artifact is still saved in both cases. It is a real input that
killed a real process, and it is worth keeping.

## `use_sigaltstack=0` is not needed

Ruzzy’s documented options include `use_sigaltstack=0`, because Ruby
installs a signal stack of its own. R installs one only for its own
SIGSEGV handler, and zufuzz starts every child with
`R_NO_SEGV_HANDLER=1`, so neither is there. Measured in zufuzz’s image:
a heap overflow is reported the same either way, and a stack overflow is
reported as `stack-overflow` with ASan’s default and is a bare SIGSEGV,
with no report, with `use_sigaltstack=0`. Leave it out.

## What sanitizers will not catch in R

- **Missing `PROTECT` and premature GC.** Not memory-unsafe from ASan’s
  point of view — the memory is still mapped and still valid; it is just
  no longer yours. Use `fuzz(gc_torture = TRUE)` as the complement, and
  `rchk` for static checking.
- **Deep recursion in R code**, which surfaces as R’s “C stack usage”
  error.
- **R API misuse** such as passing the wrong `SEXP` type, which R’s own
  checks usually report as an ordinary R error — already a finding.

## Platforms

|  | Linux | macOS | Windows |
|----|----|----|----|
| Sanitized R build + AFL++ | yes, recommended | untested | no |
| Warning for an unsanitized campaign | yes | no, nothing to read | no, nothing to read |
| Reading a report someone else captured | yes | yes | yes |

Parsing, fingerprinting and refusing to minimize are pure R and work
everywhere, including on a report captured on another machine.

The in-process companion, zufuzz.libfuzzer, runs in a sanitized R too
(Configuration A), but on a clang-built one it can only detect: the
runtime in R’s executable defines the coverage callbacks a target’s
counters bind to, ahead of anything preloaded, so no native coverage
reaches libFuzzer. The companion’s startup check says so in as many
words. With R’s branches the only guide, libFuzzer’s input reduction
cuts a prefix only the native code checks out of a seed, as AFL++’s
trimming does; pass `reduce_inputs = 0`.

Stock R plus a sanitized target package (Configuration B) needs the
runtime preloaded ahead of R, the way Atheris ships
`asan_with_fuzzer.so`, and runs under the in-process companion,
zufuzz.libfuzzer, whose `preload_path()` is the libFuzzer to put in
front of the runtime, on Linux:

``` r

runtime <- system("gcc -print-file-name=libasan.so", intern = TRUE)
env <- san
env[["ASAN_OPTIONS"]] <- paste0(env[["ASAN_OPTIONS"]], ":verify_asan_link_order=0")
env[["LD_PRELOAD"]] <- paste(zufuzz.libfuzzer::preload_path(), runtime, sep = ":")
fuzz_file("harness.R", corpus = "corpus", env = env)
```

The runtime is the one of the compiler that built the target (clang’s is
`libclang_rt.asan-x86_64.so`).
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
judges whether that child is sanitized, not the R you call it from. On
macOS `LD_PRELOAD` is passed on as `DYLD_INSERT_LIBRARIES`, which System
Integrity Protection removes before R starts.
