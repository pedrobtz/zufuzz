## Submission

This is a first submission.

## Test environments

The package's GitHub Actions CI (the shared `r-cmd-check.yml` workflow of
pedrobtz/r-actions), each leg running `R CMD check --as-cran`:

* macos-latest, R release
* windows-latest, R release
* windows-latest, R-devel
* ubuntu-latest, R release, with no fuzzing engine installed
* ubuntu-latest, R oldrel-1
* ubuntu-latest, R release, with AFL++ installed (the only leg that runs the
  engine-dependent tests)
* the `clang23`, `ubuntu-clang` and `ubuntu-gcc16` R-devel containers
* `nosuggests` (no Suggests installed) and `nold`

The native checks over the package's four C files: ASan and UBSan,
valgrind, rchk, gctorture, LTO, and the compiler analyzers.

## R CMD check results

0 errors | 0 warnings | 2 notes

* This is a new submission.

```
checking R code for possible problems ... NOTE
  Found the following possibly unsafe calls:
  File 'zufuzz/R/instrument.R':
    unlockBinding(name, env)
```

This one is inherent to what the package does, and is left visible on
purpose. zufuzz instruments R code for coverage-guided fuzzing, which means
rewriting a function's body and putting it back where it came from; namespace
bindings are locked, so unlocking is the mechanism. The same call appears in
other instrumentation and mocking packages for the same reason.

It is used narrowly: only on a binding that was already locked, only to
replace an existing binding (never to add one), and the lock is restored via
`on.exit()` so a failure part-way cannot leave a namespace writable.
`uninstrument()` puts every original back, and the undo record is written as
each binding is replaced rather than at the end, so an error mid-package is
still fully reversible.

We considered routing the call through `get("unlockBinding", baseenv())` to
avoid the note and decided against it: the note exists to tell you the package
does binding surgery, and it does.

## Notes for the reviewer

zufuzz drives external fuzzing engines. The package itself contains no
engine: its compiled code is plain C against R's API, and a test in the
package asserts that the shared object references no symbol that could end
the R process, signal it, write to its standard streams, or belong to a
fuzzing engine or sanitizer. There should therefore be no "compiled code
calls ..." NOTE.

Engines are optional and external, declared in `SystemRequirements`. The
package installs, loads, and checks with none of them present, which is the
configuration checked on all platforms. No test or example starts a fuzzing
campaign, downloads anything, or writes outside `tempdir()`.

## Method references

There is no published method to cite in the Description. zufuzz applies
coverage-guided fuzzing, as the AFL++ and libFuzzer engines do, to R code;
it implements no algorithm from a paper of its own.
