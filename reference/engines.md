# Which fuzzing engines are available

zufuzz contains no engine. Instrumentation, the data provider, replay,
minimization and coverage reporting all work with none installed;
running a *campaign* needs one, and this says which are present.

## Usage

``` r
engines()

engine_available(engine)
```

## Arguments

- engine:

  Engine name.

## Value

A data frame with one row per engine: whether it is available, where it
was found, and what would install it.

`engine_available()` returns a single logical.

## Details

`"none"` is always available: it runs each listed input once, which is
what [`replay()`](https://pedrobtz.github.io/zufuzz/reference/replay.md)
and coverage reporting use.

## Examples

``` r
engines()
#> <zufuzz engines>
#>   none       yes   built in
#>   afl         no   apt install afl++, or build from github.com/AFLplusplus/AFLplusplus
#>   libfuzzer   no   provided by the zufuzz.libfuzzer companion package (not yet released)
#>   no campaign engine: instrument, generate, replay, minimize and
#>   coverage all still work; fuzz(engine = "none") runs inputs once
```
