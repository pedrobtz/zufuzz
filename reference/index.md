# Package index

## Running a campaign

The harness entry point and the ways to drive it.
[`fuzz()`](https://pedrobtz.github.io/zufuzz/reference/fuzz.md) is what
a harness script calls;
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
runs one in a child process so a finding does not end your session.

- [`fuzz()`](https://pedrobtz.github.io/zufuzz/reference/fuzz.md) : Run
  a fuzzing harness
- [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
  : Run a fuzzing harness in a child process
- [`fuzz_function()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_function.md)
  : Fuzz a single function

## Instrumentation

Rewriting R code so that reaching a branch is visible to an engine.
[`instrumentation_report()`](https://pedrobtz.github.io/zufuzz/reference/instrumentation_report.md)
is where to look when coverage seems thin: it lists what was replaced
and what the transformer declined to enter.

- [`instrument()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md)
  [`instrument_package()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md)
  [`instrument_all()`](https://pedrobtz.github.io/zufuzz/reference/instrument.md)
  : Instrument selected functions for coverage feedback
- [`instrumentation_report()`](https://pedrobtz.github.io/zufuzz/reference/instrumentation_report.md)
  : What instrumentation did, and did not, reach
- [`uninstrument()`](https://pedrobtz.github.io/zufuzz/reference/uninstrument.md)
  : Restore every instrumented binding

## Structured input

Turning fuzzed bytes into typed values and whole R objects. An object is
a pure function of its bytes, which is what lets an engine edit its
structure and lets you reproduce one exactly.

- [`fuzzed_data_provider()`](https://pedrobtz.github.io/zufuzz/reference/fuzzed_data_provider.md)
  : Turn fuzzed bytes into typed values
- [`r_object()`](https://pedrobtz.github.io/zufuzz/reference/r_object.md)
  : Describe the objects a campaign should generate
- [`draw()`](https://pedrobtz.github.io/zufuzz/reference/draw.md) :
  Generate objects from a spec, without an engine
- [`as_seed()`](https://pedrobtz.github.io/zufuzz/reference/as_seed.md)
  : Save a drawn object's bytes as a corpus seed
- [`object_from()`](https://pedrobtz.github.io/zufuzz/reference/object_from.md)
  : Render a crash artifact back into the object that caused it

## Reproducing a finding

Confirming a finding in a fresh, uninstrumented process, and shrinking
it without changing which bug it is.

- [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md) :
  Re-run one artifact through its harness, in a fresh process
- [`minimize()`](https://pedrobtz.github.io/zufuzz/reference/minimize.md)
  : Shrink a finding to a smaller input that fails the same way

## Sanitizers

The options a campaign over a sanitized R build needs, and whether the
runtime is really in the process.

- [`sanitizer_options()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_options.md)
  : Sanitizer options for a fuzzing child
- [`sanitizer_status()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_status.md)
  : Is this R process sanitized?

## Engines

zufuzz contains no engine. These report which are installed and what
would install the rest.

- [`engines()`](https://pedrobtz.github.io/zufuzz/reference/engines.md)
  [`engine_available()`](https://pedrobtz.github.io/zufuzz/reference/engines.md)
  : Which fuzzing engines are available
