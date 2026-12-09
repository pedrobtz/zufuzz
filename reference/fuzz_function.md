# Fuzz a single function

Generates a harness around `fn` and runs it through
[`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md).
The generated script is kept, and its path reported, so a one-liner that
finds something can be promoted into a real harness.

## Usage

``` r
fuzz_function(
  fn,
  corpus = NULL,
  ...,
  input = c("raw", "string"),
  expect = character(),
  instrument = NULL,
  harness_out = NULL
)
```

## Arguments

- fn:

  The function to fuzz. A function from a package namespace is referred
  to by name and re-resolved in the child; any other closure is
  serialized.

- corpus:

  Corpus directory.

- ...:

  Passed to
  [`fuzz_file()`](https://pedrobtz.github.io/zufuzz/reference/fuzz_file.md).

- input:

  `"raw"` passes the bytes; `"string"` passes text decoded from them.

- expect:

  Condition classes `fn` may legitimately raise for bad input. Caught
  narrowly around the call. Generic classes are rejected.

- instrument:

  Package to instrument; defaults to `fn`'s own package.

- harness_out:

  Where to write the generated harness. A temporary file by default.

## Value

A `zufuzz_result`, with the harness path in `$harness`.
