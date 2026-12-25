# Instrument selected functions for coverage feedback

Rewrites the body of each selected closure so that reaching a branch
records a hit, then replaces the binding it came from. The rewrite
preserves value, visibility, laziness, evaluation order, error
propagation,
[`return()`](https://rdrr.io/r/base/function.html)/[`break`](https://rdrr.io/r/base/Control.html)/[`next`](https://rdrr.io/r/base/Control.html),
and [`on.exit()`](https://rdrr.io/r/base/on.exit.html).

## Usage

``` r
instrument(..., compare = TRUE)

instrument_package(
  pkg,
  exclude = character(),
  recursive = FALSE,
  compare = TRUE
)

instrument_all(exclude = character(), include_base = FALSE, compare = TRUE)
```

## Arguments

- ...:

  Selections, as strings: `"pkg::fn"`, `"pkg:::internal"`, or the name
  of a function in the calling environment.

- compare:

  Trace comparisons: `==`, `!=`,
  [`identical()`](https://rdrr.io/r/base/identical.html), `%in%`,
  [`startsWith()`](https://rdrr.io/r/base/startsWith.html),
  [`endsWith()`](https://rdrr.io/r/base/startsWith.html) and fixed
  [`grepl()`](https://rdrr.io/r/base/grep.html)/[`regexpr()`](https://rdrr.io/r/base/grep.html)
  in an `if` or `while` condition, and a
  [`switch()`](https://rdrr.io/r/base/switch.html) with named
  alternatives. Each still evaluates its call once, as written; under
  the `zufuzz.libfuzzer` engine, literal and variable operands are also
  handed to libFuzzer, so it can find a magic value it would not reach
  by coverage alone. Other engines ignore them. `FALSE` leaves
  comparisons as written.

- pkg:

  Package name.

- exclude:

  Function names to leave alone, bare or qualified.

- recursive:

  Also instrument the packages `pkg` imports or depends on, and theirs
  in turn, except base and recommended packages. Only loaded namespaces
  are instrumented. This is the analogue of Atheris's
  `instrument_imports()`.

- include_base:

  Also instrument base and recommended packages. Off by default: the
  noise and the cost are rarely worth it.

## Value

The
[`instrumentation_report()`](https://pedrobtz.github.io/zufuzz/reference/instrumentation_report.md),
invisibly.

## Details

Instrumentation must be complete before a campaign starts: attaching an
engine freezes the counter region, and a later call is an error rather
than a silent no-op.

All of these are no-ops when `ZUFUZZ_NO_INSTRUMENT` is set, which is how
an artifact is re-run against uninstrumented code.

## Examples

``` r
f <- function(x) if (x > 0) "positive" else "negative"
instrument("f")
f(1)
#> [1] "positive"
instrumentation_report()
#> <zufuzz instrumentation> 1 function(s), 3 site(s), 0 comparison site(s)
#>   version 2, digest b3dad497ed79
#>   sink none, JIT level 3
```
