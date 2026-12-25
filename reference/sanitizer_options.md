# Sanitizer options for a fuzzing child

The `ASAN_OPTIONS` and `UBSAN_OPTIONS` a campaign over a sanitized R
build needs, as a named character vector to pass to
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)'s
`env`. zufuzz sets none of them in its own process: it never owns a
sanitizer.

## Usage

``` r
sanitizer_options()
```

## Value

A named character vector with elements `ASAN_OPTIONS` and
`UBSAN_OPTIONS`.

## Details

Each option is there because a campaign misbehaves without it:
`detect_leaks=0`, because R leaves allocations for the operating system
at exit and every run would end in a leak report;
`allocator_may_return_null=1`, so a huge allocation reaches R's own
out-of-memory error instead of aborting; `abort_on_error=1`, so a report
ends in `SIGABRT`, which every engine records as a crash; and UBSan's
`halt_on_error=1`, so the input is still there when the report is
written.

`fuzz_file(engine = "afl")` adds the `symbolize=0` and UBSan
`abort_on_error=1` that `afl-fuzz` requires to the environment it gives
`afl-fuzz`, and to nothing else:
[`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
stays symbolized, because a fingerprint needs function names.

## See also

[`sanitizer_status()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_status.md),
and
[`vignette("sanitizers")`](https://pedrobtz.github.io/zufuzz/articles/sanitizers.md).

## Examples

``` r
sanitizer_options()
#>                                                                           ASAN_OPTIONS 
#> "detect_leaks=0:alloc_dealloc_mismatch=0:allocator_may_return_null=1:abort_on_error=1" 
#>                                                                          UBSAN_OPTIONS 
#>                                                   "print_stacktrace=1:halt_on_error=1" 
if (FALSE) {
fuzz_file("harness.R", corpus = "corpus", engine = "afl",
          env = sanitizer_options())
}
```
