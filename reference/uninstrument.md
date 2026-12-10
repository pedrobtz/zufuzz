# Restore every instrumented binding

Mostly for tests and interactive work: a campaign process exits rather
than tidying up. Refused, with an error of class `zufuzz_region_in_use`,
while the libFuzzer engine holds the counter region.

## Usage

``` r
uninstrument()
```

## Value

Invisibly, the number of bindings restored.
