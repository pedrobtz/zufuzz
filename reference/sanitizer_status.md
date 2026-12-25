# Is this R process sanitized?

Says whether a sanitizer runtime is in the running process, and what was
observed. The runtime counts as present only when the process itself
shows it: mapped as a library in `/proc/self/maps`, or linked into the R
executable mapped there, as clang links it. Build flags and `LD_PRELOAD`
are reported as evidence but never counted as proof: they say what was
asked for, not what happened.

## Usage

``` r
sanitizer_status()
```

## Value

A `zufuzz_sanitizer_status`, a list with:

- `sanitized`: `TRUE` only on definitive evidence that the runtime is in
  this process.

- `sanitizers`: the runtimes found (`"asan"`, `"ubsan"`, `"tsan"`,
  `"msan"`).

- `detectable`: whether this platform can answer at all.

- `configured`: the `-fsanitize=` values R builds packages with, from
  `R CMD config`; a proxy, not proof.

- `evidence`: what was observed, one line each.

- `options`:
  [`sanitizer_options()`](https://pedrobtz.github.io/zufuzz/reference/sanitizer_options.md).

## Details

On platforms with no `/proc/self/maps` (macOS, Windows) nothing can be
told: `detectable` is `FALSE` and `sanitized` is `FALSE`, which there
means "unknown", not "unsanitized".

## See also

[`vignette("sanitizers")`](https://pedrobtz.github.io/zufuzz/articles/sanitizers.md);
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md)
warns before a campaign whose `env` asks for sanitizer options that no
runtime will honour.

## Examples

``` r
sanitizer_status()
#> <zufuzz sanitizer status>
#>   not sanitized
#>    findings will be limited to crashes and R errors;
#>    see vignette("sanitizers", package = "zufuzz")
```
