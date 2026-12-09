# What instrumentation did, and did not, reach

Reports the selections that were instrumented, the regions the
transformer declined to enter, and any alias that still refers to an
uninstrumented copy. The last of these is the one worth reading:
replacing a binding cannot reach a closure someone already captured.

## Usage

``` r
instrumentation_report()
```

## Value

A `zufuzz_instrumentation_report`.
