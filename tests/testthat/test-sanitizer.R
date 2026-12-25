# Stage 10: reading a sanitizer report out of a dead process.
#
# The fixtures in tests/testthat/fixtures/sanitizer/ are real output,
# captured by compiling a deliberate defect and running it, except the few
# stage-10.PROVENANCE marks hand-made (#165). The linux-*.log four come from
# gcc and clang under ASan and UBSan, inside a stock R, captured by
# docker/capture-sanitizer-logs.R (#57); the toolchain is in
# linux-captured.PROVENANCE. That matters more here than usual: the whole file is a parser,
# and a parser tested against invented input only proves it can read what its
# author imagined. Two of the tests below exist because real output disagreed
# with what I had assumed.
#
# None of this needs a sanitizer to run, which is the point: the parser is
# pure, so it is tested identically on a machine that has no ASan at all.

test_that("an ASan report yields the fields a sidecar promises", {
  r <- parse_sanitizer_log(log_fixture("linux-clang-asan.log"))

  expect_identical(r$kind, "asan")
  expect_identical(r$category, "heap-buffer-overflow")
  expect_identical(r$function_name, "C_consume")
  expect_match(r$location, "/zufuzzasan/src/consume\\.c:21:5$")
  expect_match(r$summary, "^SUMMARY: AddressSanitizer")
})

test_that("a UBSan report parses despite having no `in <function>` part", {
  # Real clang output, and the reason this test exists:
  #
  #   SUMMARY: AddressSanitizer: heap-buffer-overflow san.c:10 in main
  #   SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior ub.c:2:55<space>
  #
  # Reading the ASan line and requiring " in <function>" -- the obvious
  # reading -- silently drops the location for every UBSan finding.
  r <- parse_sanitizer_log(log_fixture("ubsan-shift.log"))

  expect_identical(r$kind, "ubsan")
  expect_identical(r$category, "undefined-behavior")
  expect_identical(r$location, "ub.c:2:55")
  expect_true(is.na(r$function_name))
  # UBSan describes the defect on its first line, not on an ERROR line.
  expect_match(r$message, "shift exponent 40 is too large")
})

test_that("the frames kept are the ones that name the code under test", {
  r <- parse_sanitizer_log(log_fixture("linux-clang-asan.log"))
  expect_match(log_fixture("linux-clang-asan.log")[[4]], "#0 .* __asan_memcpy")

  # Frame #0 of a heap overflow is __asan_memcpy: true, and useless. R's
  # evaluator frames are constant across every finding, so they cannot tell
  # two bugs apart.
  expect_false(any(grepl("__asan_memcpy", r$top_frames)))
  expect_false(any(grepl("bcEval|Rf_eval|R_doDotCall", r$top_frames)))
  expect_match(r$top_frames[[1L]], "^C_consume ")
})

test_that("only the first stack is kept, not the allocation stack after it", {
  # An ASan report carries several stacks -- where the bad access happened,
  # and separately where the memory was allocated. Concatenating them produces
  # a frame list that reads like one call stack and is not.
  r <- parse_sanitizer_log(log_fixture("asan-heap-overflow.log"))
  expect_length(r$top_frames, 1L)
  expect_false(any(grepl("malloc", r$top_frames)))
})

test_that("the same defect fingerprints the same across runs", {
  # Two real runs of one binary. The logs differ as text -- different pid,
  # different ASLR addresses -- and a fingerprint that followed those would
  # match nothing and gate nothing.
  a <- log_fixture("asan-heap-overflow.log")
  b <- log_fixture("asan-heap-overflow-rerun.log")
  expect_false(identical(a, b))

  fa <- fingerprint_sanitizer(parse_sanitizer_log(a))
  fb <- fingerprint_sanitizer(parse_sanitizer_log(b))
  expect_identical(fa$digest, fb$digest)
})

test_that("the same defect fingerprints the same from a different build tree", {
  # A container, a reviewer's checkout and CI all build in different
  # directories. If the path went into the fingerprint, every confirmed
  # reproduction would be reported as a different bug.
  original <- log_fixture("linux-clang-asan.log")
  moved <- gsub(
    "/tmp/Rtmp[^/]+/zufuzz-fixture-[^/]+/",
    "/home/reviewer/",
    original
  )
  expect_false(identical(original, moved))

  expect_identical(
    fingerprint_sanitizer(parse_sanitizer_log(original))$digest,
    fingerprint_sanitizer(parse_sanitizer_log(moved))$digest
  )
})

test_that("different defects fingerprint differently", {
  overflow <- fingerprint_sanitizer(parse_sanitizer_log(log_fixture(
    "linux-clang-asan.log"
  )))
  shift <- fingerprint_sanitizer(parse_sanitizer_log(log_fixture(
    "ubsan-shift.log"
  )))
  expect_false(identical(overflow$digest, shift$digest))
})

test_that("a bare signal is recorded but never fingerprinted", {
  # Design section 10: a death with no report has nothing stable to hash, so
  # claiming a fingerprint would let minimize() shrink one crash into another
  # and call it the same bug.
  r <- native_finding(log_fixture("no-report.log"), status = 139L)

  expect_identical(r$kind, "signal")
  expect_identical(r$signal, 11L)
  expect_identical(r$signal_name, "SIGSEGV")
  expect_true(is.na(r$category))
  expect_null(fingerprint_sanitizer(r))
  expect_match(r$message, "no sanitizer report")
})

test_that("a report cut off before its SUMMARY is classified but not fingerprinted", {
  # The process was killed mid-write. Recognising the ERROR line keeps the
  # finding filed as ASan rather than as a bare signal, but there is no
  # category to compare, so sameness still cannot be claimed.
  r <- parse_sanitizer_log(log_fixture("asan-truncated.log"))

  expect_identical(r$kind, "asan")
  expect_true(isTRUE(r$truncated))
  expect_true(is.na(r$category))
  expect_null(fingerprint_sanitizer(r))
})

test_that("a leak report is a configuration fault, not a finding", {
  # zufuzz disables LSan on purpose: R leaves allocations for the OS at exit.
  # A leak report therefore means detect_leaks=0 never reached the process.
  # Filing it as a defect would send someone after R's own exit behaviour --
  # and its SUMMARY is a sentence, so the generic parse reads "8" as the
  # category.
  r <- parse_sanitizer_log(log_fixture("lsan-leak.log"))

  expect_identical(r$kind, "lsan")
  expect_true(isTRUE(r$misconfigured))
  expect_true(is.na(r$category))
  expect_null(fingerprint_sanitizer(r))
  expect_match(r$message, "detect_leaks=0 did not")
})

test_that("a clean run is not a finding", {
  expect_null(parse_sanitizer_log("all inputs ran"))
  expect_null(parse_sanitizer_log(character(0)))
  expect_null(parse_sanitizer_log(NULL))
  # Exit status zero and no report: nothing happened.
  expect_null(native_finding("all inputs ran", status = 0L))
})

test_that("signals are read from an exit status the way a shell reports them", {
  expect_identical(death_by_signal(134L), 6L)
  expect_identical(death_by_signal(139L), 11L)
  expect_identical(death_by_signal(-9L), 9L)
  expect_true(is.na(death_by_signal(0L)))
  expect_true(is.na(death_by_signal(1L)))
  expect_true(is.na(death_by_signal(NA_integer_)))
  expect_true(is.na(death_by_signal(NULL)))
})

test_that("the documented options are the ones design section 10 justifies", {
  opts <- sanitizer_options()
  # Each of these earns its place, and abort_on_error is load-bearing: without
  # it ASan exits 1 and a supervisor records no crash at all.
  expect_match(opts[["ASAN_OPTIONS"]], "abort_on_error=1")
  expect_match(opts[["ASAN_OPTIONS"]], "detect_leaks=0")
  expect_match(opts[["ASAN_OPTIONS"]], "allocator_may_return_null=1")
  expect_match(opts[["UBSAN_OPTIONS"]], "halt_on_error=1")
  expect_match(opts[["UBSAN_OPTIONS"]], "print_stacktrace=1")
})

test_that("the exported status has the fields its page documents (#120)", {
  # The oracle is ?sanitizer_status: these six fields, in this order, and
  # the options it carries are the exported sanitizer_options().
  expect_true(all(
    c("sanitizer_options", "sanitizer_status") %in%
      getNamespaceExports("zufuzz")
  ))
  st <- zufuzz::sanitizer_status()
  expect_named(
    st,
    c(
      "sanitized",
      "sanitizers",
      "detectable",
      "configured",
      "evidence",
      "options"
    )
  )
  expect_identical(st$options, zufuzz::sanitizer_options())
  expect_named(zufuzz::sanitizer_options(), c("ASAN_OPTIONS", "UBSAN_OPTIONS"))
  # Without /proc nothing can be told, and that is never a "yes".
  if (!st$detectable) {
    expect_false(st$sanitized)
  }
})

test_that("the runtime is detected from the process map, not from intent", {
  # Fixture maps files, so this runs on every platform rather than only where
  # /proc exists.
  expect_identical(
    maps_evidence(test_path("fixtures", "sanitizer", "maps-sanitized.txt")),
    "asan"
  )
  expect_length(
    maps_evidence(test_path("fixtures", "sanitizer", "maps-plain.txt")),
    0L
  )
  expect_null(maps_evidence(tempfile("definitely-not-here-")))
})

test_that("status never claims sanitized without proof, and says so when it cannot tell", {
  st <- sanitizer_status()
  expect_s3_class(st, "zufuzz_sanitizer_status")
  expect_type(st$sanitized, "logical")

  # An env var says what was asked for, never what happened. On a machine with
  # no sanitizer this must still report unsanitized.
  old <- Sys.getenv("LD_PRELOAD", unset = NA)
  Sys.setenv(LD_PRELOAD = "/nowhere/libasan.so.8")
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("LD_PRELOAD")
    } else {
      Sys.setenv(LD_PRELOAD = old)
    },
    add = TRUE
  )
  faked <- sanitizer_status()
  if (!faked$detectable) {
    expect_false(faked$sanitized)
  }
  # It is still reported as evidence -- the user should see the mismatch.
  expect_true(any(grepl("preloaded", faked$evidence)))
})

test_that("the status prints, and an undetectable platform says so", {
  st <- sanitizer_status()
  out <- capture.output(print(st))
  expect_true(any(grepl("zufuzz sanitizer status", out)))
  if (!st$detectable) {
    # "not sanitized" would be a claim; this platform cannot support one.
    expect_true(any(grepl("unknown", out)))
  }
})

test_that("asking for a sanitizer and not getting one is reported", {
  # The quiet failure this prevents: a campaign that was believed to be
  # sanitized runs, finds less, and exits zero -- indistinguishable from a
  # clean result. The status is injected so this is exercised on every
  # platform, not only where /proc/self/maps exists.
  detectable_plain <- list(detectable = TRUE, sanitized = FALSE)
  expect_warning(
    warn_if_unsanitized(c(ASAN_OPTIONS = "detect_leaks=0"), detectable_plain),
    "will run unsanitized"
  )

  # Actually sanitized: nothing to say.
  expect_silent(
    warn_if_unsanitized(
      c(ASAN_OPTIONS = "detect_leaks=0"),
      list(detectable = TRUE, sanitized = TRUE)
    )
  )
  # No sanitizer asked for: not this function's business.
  expect_silent(warn_if_unsanitized(c(FOO = "bar"), detectable_plain))
  expect_silent(warn_if_unsanitized(character(0), detectable_plain))
  # Cannot tell: staying quiet beats nagging about something unverifiable.
  expect_silent(
    warn_if_unsanitized(
      c(ASAN_OPTIONS = "x"),
      list(detectable = FALSE, sanitized = FALSE)
    )
  )
})

test_that("replay reports a native death without inventing a fingerprint", {
  # classify_replay() is the seam where a log becomes a finding, so it is
  # checked directly rather than by arranging a real segfault in a test.
  segv <- classify_replay(
    list(status = 139L, stderr = "", timeout = FALSE),
    tempfile("no-sidecars-")
  )
  expect_identical(segv$outcome, "signal")
  expect_null(segv$fingerprint)

  report <- paste(
    readLines(
      test_path("fixtures", "sanitizer", "linux-gcc-asan.log"),
      warn = FALSE
    ),
    collapse = "\n"
  )
  asan <- classify_replay(
    list(status = 134L, stderr = report, timeout = FALSE),
    tempfile("no-sidecars-")
  )
  expect_identical(asan$outcome, "sanitizer")
  expect_true(nzchar(asan$fingerprint))
  expect_identical(asan$native$category, "heap-buffer-overflow")

  # Exited non-zero with no report and no signal: the harness failed to load.
  # Calling that a crash would invent a finding.
  broken <- classify_replay(
    list(
      status = 1L,
      stderr = "there is no package called 'nope'",
      timeout = FALSE
    ),
    tempfile("no-sidecars-")
  )
  expect_identical(broken$outcome, "infrastructure")
  expect_null(broken$fingerprint)
})

test_that("minimize explains why a native finding cannot be shrunk", {
  signal <- native_finding("nothing to report", status = 139L)
  expect_match(refuse_native_minimize(signal), "bare SIGSEGV")
  expect_match(refuse_native_minimize(signal), "same thing")

  leak <- parse_sanitizer_log(log_fixture("lsan-leak.log"))
  expect_match(refuse_native_minimize(leak), "detect_leaks=0")

  # A described defect can be shrunk, so there is nothing to refuse.
  asan <- parse_sanitizer_log(log_fixture("linux-gcc-asan.log"))
  expect_null(refuse_native_minimize(asan))
  expect_null(refuse_native_minimize(NULL))
})

# The rest of this file works on logs captured from a small C binary. This one
# is the real thing: a heap overflow inside a .Call, in a package built with
# -fsanitize=address, under a stock Linux R, captured by
# docker/verify-sanitizer-path.R in CI. It is the only fixture here with R's
# evaluator in the stack and with glibc's fortified wrappers in it, and it is
# the shape that exposed a bug no hand-written fixture did.

test_that("glibc's fortified wrapper does not become the defect", {
  r <- parse_sanitizer_log(log_fixture("asan-glibc-fortified.log"))

  # An overflow through memcpy reports the inline wrapper from
  # /usr/include/.../string_fortified.h *before* the caller that got the
  # length wrong. That frame is byte identical for every memcpy overflow in
  # every package, so building the fingerprint on it merged unrelated bugs.
  expect_match(r$top_frames[[1L]], "C_consume")
  expect_false(any(grepl("string_fortified|/usr/include/", r$top_frames)))
})

test_that("R's evaluator is filtered out of a real in-process crash", {
  r <- parse_sanitizer_log(log_fixture("asan-glibc-fortified.log"))
  # This stack has seventeen frames of R below the defect. They are identical
  # for every finding reached through .Call, so they cannot tell two bugs
  # apart, and they would bury the one frame anybody wants to see.
  expect_false(any(grepl(
    "bcEval|Rf_eval|R_doDotCall|R_execClosure|run_Rmainloop|_start|__libc_start_main",
    r$top_frames
  )))
  expect_true(length(r$top_frames) >= 1L)
})

test_that("the SUMMARY is kept verbatim even when it names a libc wrapper", {
  r <- parse_sanitizer_log(log_fixture("asan-glibc-fortified.log"))

  # The sanitizer's own words are recorded unedited -- rewriting them would
  # make the sidecar disagree with the log a reader is holding. So
  # `function_name` here really is "memcpy", straight out of the SUMMARY
  # line, and `top_frames[[1]]` is the answer worth acting on. The two fields
  # mean different things and this is the case that shows it.
  expect_match(r$summary, "^SUMMARY: AddressSanitizer: heap-buffer-overflow")
  expect_identical(r$function_name, "memcpy")
  expect_match(r$location, "string_fortified\\.h:29$")
  expect_match(r$top_frames[[1L]], "C_consume")
})

test_that("a real in-process overflow fingerprints on the package's own frame", {
  original <- log_fixture("asan-glibc-fortified.log")
  fp <- fingerprint_sanitizer(parse_sanitizer_log(original))

  expect_false(is.null(fp))
  expect_match(fp$call, "C_consume")
  expect_false(grepl("/home/runner", fp$call))

  # CI, a container and a reviewer's checkout build in different directories.
  moved <- gsub(
    "/home/runner/work/zufuzz/zufuzz/",
    "/build/pkg/",
    original,
    fixed = TRUE
  )
  expect_false(identical(original, moved))
  expect_identical(
    fp$digest,
    fingerprint_sanitizer(parse_sanitizer_log(moved))$digest
  )
})

# -- distinct defects, distinct fingerprints (#43) ------------------------
#
# The pairs below are the real in-process capture with the package's own
# frame renamed and moved, exactly as two defects in one package would differ.
# The names are the ones the old symbol-prefix filter took for R or libc
# frames: R's own sources begin `do_` and `R_`, glibc's `str` and `mem`, and
# so may a package's.

test_that("issue #43: package frames named like R's or libc's keep defects apart", {
  pairs <- list(
    c("do_parse", "do_decode"),
    c("R_pkg_read", "R_pkg_write"),
    c("strparse", "strscan"),
    c("memtable", "memstore")
  )
  for (pair in pairs) {
    a <- parse_sanitizer_log(renamed_report(pair[[1L]], "a.c", 10L))
    b <- parse_sanitizer_log(renamed_report(pair[[2L]], "b.c", 20L))
    # The package's own frame is the defect, whatever it is called.
    expect_match(a$top_frames[[1L]], pair[[1L]], fixed = TRUE)
    expect_match(b$top_frames[[1L]], pair[[2L]], fixed = TRUE)
    expect_false(
      identical(
        fingerprint_sanitizer(a)$digest,
        fingerprint_sanitizer(b)$digest
      ),
      info = paste(pair, collapse = " vs ")
    )
  }
})

test_that("issue #43: a rerun of one renamed defect fingerprints the same", {
  for (symbol in c("do_parse", "R_pkg_read", "strparse", "memtable")) {
    first <- renamed_report(symbol)
    # A rerun differs in addresses and pid, never in frames.
    rerun <- gsub("0x7fa5", "0x7f11", first, fixed = TRUE)
    rerun <- gsub("==6551==", "==9876==", rerun, fixed = TRUE)
    expect_false(identical(first, rerun))
    expect_identical(
      fingerprint_sanitizer(parse_sanitizer_log(first))$digest,
      fingerprint_sanitizer(parse_sanitizer_log(rerun))$digest
    )
  }
})

test_that("frames are classified by the file they are in", {
  # R's evaluator, wherever R was built, and the sanitizer and libc around it.
  expect_identical(
    frame_class(c(
      "R_doDotCall /tmp/R-4.6.1/src/main/dotcode.c:754",
      "bcEval (/usr/lib/R/lib/libR.so+0x1c2d3)",
      "Rf_eval (libR.dylib:x86_64+0x1234)",
      "_start (/opt/R/4.6.1/lib/R/bin/exec/R+0x10d4)",
      "__asan_memcpy (/usr/lib/x86_64-linux-gnu/libasan.so.8+0x3bf30)",
      "malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69",
      "memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29",
      "__libc_start_main (/usr/lib/x86_64-linux-gnu/libc.so.6+0x2a28a)",
      "start+0xbef (dyld:x86_64+0xfffffffffffde52f)",
      "do_parse /src/pkg/src/a.c:10",
      "R_init_pkg /src/pkg/src/init.c:5",
      "strparse /src/pkg/src/s.c:3",
      "main san.c:10",
      "pkg_fn (/usr/lib/R/site-library/pkg/libs/pkg.so+0x99)"
    )),
    c(
      rep("r", 4L),
      rep("sanitizer", 2L),
      rep("system", 3L),
      rep("package", 5L)
    )
  )
})

# -- frame caps (#82) ------------------------------------------------------

test_that("the frames kept straddle their cap of five", {
  original <- log_fixture("asan-glibc-fortified.log")
  at <- grep("#1 0x7fa546b624fe in C_consume", original, fixed = TRUE)[[1L]]
  with_frames <- function(k) {
    frames <- sprintf(
      "    #1 0x7fa546b624fe in pkg_frame_%d /src/pkg/src/f%d.c:%d",
      seq_len(k),
      seq_len(k),
      seq_len(k)
    )
    c(original[seq_len(at - 1L)], frames, original[-seq_len(at)])
  }
  for (k in 4:6) {
    r <- parse_sanitizer_log(with_frames(k))
    expect_length(r$top_frames, min(k, 5L))
    expect_identical(
      sub(" .*$", "", r$top_frames),
      sprintf("pkg_frame_%d", seq_len(min(k, 5L)))
    )
  }
})

# -- signals from real children (#58) --------------------------------------

test_that("children killed by a signal decode to the signal sent", {
  skip_on_os("windows")
  skip_if_not(nzchar(Sys.which("sh")), "no sh")
  for (sig in c("SEGV", "ABRT", "BUS", "KILL")) {
    # processx reports a signal death as the negated signal number, so the
    # kernel's number for the signal sent by name is the oracle.
    direct <- processx::run(
      "sh",
      c("-c", sprintf("kill -%s $$", sig)),
      error_on_status = FALSE
    )
    # The kernel is the oracle; where the shell cannot signal itself (CI's
    # gcc-asan container, #114) there is nothing to compare with.
    skip_if(direct$status >= 0L, "sh cannot signal itself here")
    number <- -direct$status
    # The shell's own table names that number, in dash and in bash alike;
    # dash does not map a name to its number.
    expect_identical(
      system2("sh", c("-c", shQuote(paste("kill -l", number))), stdout = TRUE),
      sig
    )
    # A shell reports it as 128 + the number.
    shell <- processx::run(
      "sh",
      c("-c", sprintf("sh -c 'kill -%s $$'; exit $?", sig)),
      error_on_status = FALSE
    )
    for (status in c(direct$status, shell$status)) {
      found <- native_finding("", status = status)
      expect_identical(found$signal, number, info = sig)
      expect_identical(found$signal_name, paste0("SIG", sig), info = sig)
    }
  }
})

test_that("SIGBUS has its own number on Linux and on the BSDs", {
  expect_identical(signal_name(7L, "Linux"), "SIGBUS")
  expect_identical(signal_name(10L, "Linux"), "SIGUSR1")
  expect_identical(signal_name(10L, "Darwin"), "SIGBUS")
  expect_identical(signal_name(7L, "Darwin"), NA_character_)
  expect_identical(signal_name(NA_integer_, "Linux"), NA_character_)
})

# #57: logs captured on Linux by docker/capture-sanitizer-logs.R (in
# sanitizer.yaml), from gcc and clang, ASan and UBSan, over R; provenance in
# fixtures/sanitizer/linux-captured.PROVENANCE.
test_that("gcc's UBSan report, which has no SUMMARY line, is read (#57)", {
  # gcc's libubsan under halt_on_error=1 prints the runtime error and the
  # stack, and stops: there is no SUMMARY line to read, and a parser that
  # needed one returned NULL for every gcc UBSan finding.
  log <- log_fixture("linux-gcc-ubsan.log")
  expect_false(any(grepl("^SUMMARY:", log)))

  r <- parse_sanitizer_log(log)
  expect_identical(r$kind, "ubsan")
  expect_identical(r$tool, "UndefinedBehaviorSanitizer")
  expect_identical(r$category, "undefined-behavior")
  expect_identical(r$location, "consume.c:38:9")
  expect_true(is.na(r$function_name))
  expect_identical(
    r$message,
    paste(
      "consume.c:38:9: runtime error: signed integer overflow:",
      "5 + 2147483647 cannot be represented in type 'int'"
    )
  )
  expect_length(r$top_frames, 1L)
  expect_match(
    r$top_frames[[1]],
    "^C_overflow /.*/zufuzzasan/src/consume\\.c:38$"
  )
  expect_null(r$truncated)
  expect_false(is.null(fingerprint_sanitizer(r)))
})

test_that("each captured Linux report reads to its known answer (#57)", {
  # One defect per sanitizer, built by both compilers: the same bug must give
  # the same kind, category and first frame whichever compiled it, while the
  # location and function are what each compiler's SUMMARY says.
  fixture <- "/zufuzzasan/src/consume\\.c"
  want <- list(
    "linux-gcc-asan.log" = list(
      kind = "asan",
      category = "heap-buffer-overflow",
      location = "^/usr/include/x86_64-linux-gnu/bits/string_fortified\\.h:29$",
      function_name = "memcpy",
      frame = paste0("^C_consume /.*", fixture, ":21$")
    ),
    "linux-clang-asan.log" = list(
      kind = "asan",
      category = "heap-buffer-overflow",
      location = paste0(fixture, ":21:5$"),
      function_name = "C_consume",
      frame = paste0("^C_consume /.*", fixture, ":21:5$")
    ),
    "linux-gcc-ubsan.log" = list(
      kind = "ubsan",
      category = "undefined-behavior",
      location = "^consume\\.c:38:9$",
      function_name = NA_character_,
      frame = paste0("^C_overflow /.*", fixture, ":38$")
    ),
    "linux-clang-ubsan.log" = list(
      kind = "ubsan",
      category = "undefined-behavior",
      location = "^consume\\.c:38:19$",
      function_name = NA_character_,
      frame = paste0("^C_overflow /.*", fixture, ":38:19$")
    )
  )
  digests <- character(0)
  for (f in names(want)) {
    w <- want[[f]]
    r <- parse_sanitizer_log(log_fixture(f))
    expect_identical(r$kind, w$kind, info = f)
    expect_identical(
      r$tool,
      if (w$kind == "asan") {
        "AddressSanitizer"
      } else {
        "UndefinedBehaviorSanitizer"
      },
      info = f
    )
    expect_identical(r$category, w$category, info = f)
    expect_match(r$location, w$location, info = f)
    expect_identical(r$function_name, w$function_name, info = f)
    # R's evaluator and the runtime's interceptors are filtered out, so the
    # defect's own frame is the only one left.
    expect_length(r$top_frames, 1L)
    expect_match(r$top_frames[[1L]], w$frame, info = f)
    digests[[f]] <- fingerprint_sanitizer(r)$digest
  }
  # Each compiler's two reports are two bugs.
  expect_false(identical(
    digests[["linux-gcc-asan.log"]],
    digests[["linux-gcc-ubsan.log"]]
  ))
  expect_false(identical(
    digests[["linux-clang-asan.log"]],
    digests[["linux-clang-ubsan.log"]]
  ))
})

test_that("LD_PRELOAD is passed on as DYLD_INSERT_LIBRARIES on macOS only", {
  base <- c(PATH = "/bin")
  env <- c(LD_PRELOAD = "/lib/preload.so")
  mac <- preload_for_child(c(base, env), env, sysname = "Darwin")
  expect_identical(mac[["DYLD_INSERT_LIBRARIES"]], "/lib/preload.so")
  expect_identical(mac[["LD_PRELOAD"]], "/lib/preload.so")
  linux <- preload_for_child(c(base, env), env, sysname = "Linux")
  expect_false("DYLD_INSERT_LIBRARIES" %in% names(linux))
  expect_identical(linux, c(base, env))

  # A DYLD_INSERT_LIBRARIES the caller gave is theirs, and an empty or
  # missing LD_PRELOAD asks for nothing.
  own <- c(env, DYLD_INSERT_LIBRARIES = "/lib/other.dylib")
  expect_identical(
    preload_for_child(c(base, own), own, sysname = "Darwin")[[
      "DYLD_INSERT_LIBRARIES"
    ]],
    "/lib/other.dylib"
  )
  expect_identical(
    preload_for_child(base, c(LD_PRELOAD = ""), sysname = "Darwin"),
    base
  )
  expect_identical(preload_for_child(base, character(), "Darwin"), base)
})

test_that("a preload is found under each name that preloads", {
  expect_identical(child_preload(c(LD_PRELOAD = "/a.so")), "/a.so")
  expect_identical(child_preload(c(AFL_PRELOAD = "/b.so")), "/b.so")
  expect_identical(child_preload(c(DYLD_INSERT_LIBRARIES = "/c.so")), "/c.so")
  expect_identical(child_preload(c(LD_PRELOAD = "", X = "1")), character(0))
  expect_identical(child_preload(c(ASAN_OPTIONS = "x")), character(0))
  expect_identical(child_preload(character()), character(0))
})

test_that("a runtime preloaded into the child is judged in the child (#101)", {
  rt <- asan_runtime_for_tests()
  skip_if(is.null(rt), "no ASan runtime to preload (Linux with gcc only)")
  opts <- sanitizer_options()

  # This R has no runtime, but the child will: nothing to warn about, under
  # either name. It warned before #101, judging this R.
  expect_silent(warn_if_unsanitized(c(opts, LD_PRELOAD = rt)))
  expect_silent(warn_if_unsanitized(c(opts, AFL_PRELOAD = rt)))
  # A preload the dynamic linker cannot load leaves the child unsanitized,
  # and that is said, about the child.
  expect_warning(
    warn_if_unsanitized(c(opts, LD_PRELOAD = "/nowhere/libasan.so.8")),
    "loaded in the child"
  )
  # Without a preload it is still this R that is asked.
  expect_warning(warn_if_unsanitized(opts), "loaded in this R")
})

test_that("fuzz_file() gives the child the runtime env preloads", {
  skip_without_install()
  rt <- asan_runtime_for_tests()
  skip_if(is.null(rt), "no ASan runtime to preload (Linux with gcc only)")
  out <- tempfile("zufuzz-maps-")
  result <- expect_silent(fuzz_file(
    harness("harness-maps.R"),
    corpus = corpus_with(as.raw(1)),
    env = c(sanitizer_options(), LD_PRELOAD = rt, ZUFUZZ_TEST_MAPS_OUT = out),
    quiet = TRUE
  ))
  expect_identical(result$stop_reason, "budget")
  expect_identical(readLines(out), "asan")

  # The control: the same run without the preload has no runtime.
  fuzz_file(
    harness("harness-maps.R"),
    corpus = corpus_with(as.raw(1)),
    env = c(ZUFUZZ_TEST_MAPS_OUT = out),
    quiet = TRUE
  )
  expect_identical(readLines(out), "none")
})

# #113: clang links the runtime into the program, so a clang-built sanitized
# R maps no libasan, and the map alone read it as unsanitized. The oracle
# is the compiler: it either put the runtime in the program or did not.
test_that("issue #113: a runtime inside the executable is evidence, its absence is not", {
  skip_without_asan_program()
  asan <- compiled_program(TRUE)
  plain <- compiled_program(FALSE)
  expect_true("asan" %in% exe_evidence(asan))
  expect_identical(exe_evidence(plain), character(0))
  expect_null(exe_evidence(tempfile("no-such-program-")))
})

test_that("issue #113: status counts a runtime linked into the executable", {
  skip_without_asan_program()
  plain_maps <- test_path("fixtures", "sanitizer", "maps-plain.txt")
  linked <- read_sanitizer_status(
    maps = plain_maps,
    exe = compiled_program(TRUE)
  )
  expect_true(linked$sanitized)
  expect_true(linked$detectable)
  expect_true("asan" %in% linked$sanitizers)
  expect_true(any(grepl(
    "runtime linked into the R executable: asan",
    linked$evidence,
    fixed = TRUE
  )))
  expect_true(any(grepl(
    "sanitized (asan",
    capture.output(print(linked)),
    fixed = TRUE
  )))

  # Neither the map nor the program has one: unsanitized, and said so.
  neither <- read_sanitizer_status(
    maps = plain_maps,
    exe = compiled_program(FALSE)
  )
  expect_false(neither$sanitized)
  expect_true(neither$detectable)
  expect_identical(neither$sanitizers, character(0))

  # The map has one and the program does not: the map still counts.
  mapped <- read_sanitizer_status(
    maps = test_path("fixtures", "sanitizer", "maps-sanitized.txt"),
    exe = compiled_program(FALSE)
  )
  expect_true(mapped$sanitized)
  expect_identical(mapped$sanitizers, "asan")

  # No map to read: unknown, whatever the program holds.
  unknown <- read_sanitizer_status(
    maps = tempfile("no-maps-"),
    exe = compiled_program(TRUE)
  )
  expect_false(unknown$sanitized)
  expect_false(unknown$detectable)
})

test_that("issue #113: the child probe judges the child's executable, as this R judges its own", {
  skip_if_not(file.exists("/proc/self/maps"), "needs /proc (Linux)")
  # A preload that does not exist: ld.so says so and starts R without it,
  # so the child runs this R's executable and loads no package, and is
  # sanitized exactly when that executable is. Not this process's whole
  # status: here a package's shared object can bring the runtime in (the
  # sanitizer CI legs build every package with -fsanitize, over a plain
  # R), and the child loads none.
  child <- child_sanitizer_status(c(
    ASAN_OPTIONS = "detect_leaks=0",
    LD_PRELOAD = "/nonexistent/zufuzz-no-such-preload.so"
  ))
  expect_true(child$detectable)
  expect_identical(child$sanitized, length(exe_evidence()) > 0L)
})

test_that("issue #165: every sanitizer fixture is named in a PROVENANCE file", {
  dir <- test_path("fixtures", "sanitizer")
  files <- list.files(dir)
  provenance <- files[endsWith(files, ".PROVENANCE")]
  text <- unlist(lapply(file.path(dir, provenance), readLines))
  named <- vapply(
    setdiff(files, provenance),
    function(f) any(grepl(f, text, fixed = TRUE)),
    logical(1)
  )
  expect_identical(names(named)[!named], character(0))
})

test_that("issue #167: a stack with no package frame keeps its head, not nothing", {
  frames <- c(
    "__asan_memcpy+0xeb2 (libclang_rt.asan_osx_dynamic.dylib:x86_64h+0x9c542)",
    "Rf_eval /tmp/R-4.6.1/src/main/eval.c:1167",
    "R_execClosure /tmp/R-4.6.1/src/main/eval.c:2389",
    "bcEval /tmp/R-4.6.1/src/main/eval.c:7515",
    "memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29",
    "__libc_start_main /build/glibc/csu/libc-start.c:332"
  )
  expect_true(all(frame_class(frames) != "package"))
  expect_identical(informative_frames(frames), frames[1:5])
  log <- c(
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1",
    sprintf(
      "    #%d 0x%012x in %s",
      seq_along(frames) - 1L,
      seq_along(frames),
      frames
    ),
    "SUMMARY: AddressSanitizer: heap-buffer-overflow eval.c:1167 in Rf_eval"
  )
  parsed <- parse_sanitizer_log(log)
  expect_identical(parsed$top_frames, frames[1:5])
})
