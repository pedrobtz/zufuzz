# Generate objects from a spec, without an engine

The same machinery a campaign uses, driven by hand. `draw()` needs no
engine, no worker and no instrumentation, which is what makes it usable
for exploring a spec before committing a campaign to it.

## Usage

``` r
draw(spec, n = 1L, seed = NULL, bytes = NULL)
```

## Arguments

- spec:

  An
  [`r_object()`](https://pedrobtz.github.io/zufuzz/reference/r_object.md)
  spec.

- n:

  How many objects to draw.

- seed:

  Integer. Expanded to bytes through an internal PRNG that never touches
  `.Random.seed`, so drawing is reproducible without disturbing the
  caller's random stream.

- bytes:

  Raw vector to draw from instead of a seed. This is how an exact object
  is reproduced.

## Value

A list of objects, each carrying the bytes that produced it in a
`zufuzz_bytes` attribute.

## Examples

``` r
spec <- r_object(types = c("integer", "logical"), max_len = 4)
xs <- draw(spec, n = 3, seed = 42)
str(xs)
#> List of 3
#>  $ : logi [1:3] TRUE NA FALSE
#>   ..- attr(*, "zufuzz_bytes")= raw [1:576] 46 fe 87 a2 ...
#>  $ : logi FALSE
#>   ..- attr(*, "zufuzz_bytes")= raw [1:576] 4b e6 7a 0c ...
#>  $ : Named int [1:3] NA -521492939 -1905490197
#>   ..- attr(*, "names")= chr [1:3] "" "Qnv" ""
#>   ..- attr(*, "zufuzz_bytes")= raw [1:576] 51 ce 6e 76 ...
```
