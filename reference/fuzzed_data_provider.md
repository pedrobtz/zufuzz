# Turn fuzzed bytes into typed values

A harness receives one raw vector. Most targets want more than one value
out of it, and splitting bytes by hand is where harnesses go wrong. This
mirrors LLVM's `FuzzedDataProvider`, so corpora and habits carry over
from C++ and from Atheris.

## Usage

``` r
fuzzed_data_provider(data)
```

## Arguments

- data:

  A raw vector.

## Value

A `zufuzz_fdp` object; call its methods with `$`.

## Details

Two guarantees hold for every method:

- **Nothing errors, on any byte sequence.** Fuzzed input is adversarial
  by definition; a provider that threw would report a defect in the
  harness as a defect in the target.

- **Exhaustion is a value, not a failure.** Past the end of the input,
  methods return zero-length or zero-ish results and the cursor stops.

Bytes are taken from the front and integers from the back, as LLVM does,
so the two never overlap.

Arguments are another matter: a call the provider cannot honour is
refused with an error of class `zufuzz_bad_argument`, whatever the
bytes. That is an `NA` count to `consume_bytes()` or `consume_string()`
(a negative count takes nothing, `Inf` takes the rest), `bits` outside 1
to 32, bounds to `consume_int_in_range()` that are not whole numbers
from -2147483647 to 2147483647, and non-finite bounds to
`consume_number_in_range()`. Every result lies within the bounds given,
and none is `NA`. A provider restored from
[`saveRDS()`](https://rdrr.io/r/base/readRDS.html) or
[`serialize()`](https://rdrr.io/r/base/serialize.html) no longer has its
input and refuses with class `zufuzz_invalid_provider`.

## Examples

``` r
fdp <- fuzzed_data_provider(as.raw(c(1, 2, 3, 4, 5, 6, 7, 8)))
fdp$consume_bytes(2)
#> [1] 01 02
fdp$consume_int_in_range(1, 10)
#> [1] 9
fdp$remaining_bytes()
#> [1] 5
```
