# Render a crash artifact back into the object that caused it

Triage then inspects a value rather than a hexdump.

## Usage

``` r
object_from(artifact, spec)
```

## Arguments

- artifact:

  Path to an artifact.

- spec:

  The spec the harness used.

## Value

The object those bytes generate.
