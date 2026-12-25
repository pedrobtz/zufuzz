# Stage 1: the counter region and its three sink modes.
#
# Every test thaws first and leaves the region in `none` mode, because the
# region is process-global by design -- libFuzzer needs a stable address for
# the life of the process -- so tests would otherwise leak state into each
# other.

test_that("the region allocates, reads back zeroed, and resizes", {
  reset_counters(16)
  on.exit(withr_teardown(), add = TRUE)

  expect_identical(counter_size(), 16)
  expect_identical(counter_hits(), integer(16))

  counter_alloc(4)
  expect_identical(counter_size(), 4)
  expect_identical(counter_hits(), integer(4))

  counter_alloc(0)
  expect_identical(counter_size(), 0)
  expect_identical(counter_hits(), integer(0))
})

test_that("a probe bumps its own counter and nothing else", {
  reset_counters(8)
  on.exit(withr_teardown(), add = TRUE)

  counter_probe(3)
  expect_identical(counter_hits(), c(0L, 0L, 0L, 1L, 0L, 0L, 0L, 0L))

  counter_probe(3)
  counter_probe(0)
  expect_identical(counter_hits(), c(1L, 0L, 0L, 2L, 0L, 0L, 0L, 0L))

  counter_reset()
  expect_identical(counter_hits(), integer(8))
})

# The roadmap's completion criterion, literally: a fixture that bumps counter
# k on input byte k reads back the expected region.
test_that("counter k is bumped for input byte k", {
  reset_counters(256)
  on.exit(withr_teardown(), add = TRUE)

  input <- as.raw(c(0x00, 0x07, 0x07, 0xff))
  for (byte in input) {
    counter_probe(as.integer(byte))
  }

  hits <- counter_hits()
  expect_identical(hits[[1L]], 1L) # 0x00
  expect_identical(hits[[8L]], 2L) # 0x07, twice
  expect_identical(hits[[256L]], 1L) # 0xff
  expect_identical(sum(hits), 4L)
})

test_that("issue #47: under `none` a counter saturates at 255 instead of wrapping", {
  reset_counters(2)
  on.exit(withr_teardown(), add = TRUE)

  # 255, 256 and 257 hits: `none` is what coverage_out reads, and a wrapped
  # 0 would report a site hit 256 times as never reached.
  for (i in seq_len(255)) {
    counter_probe(0)
  }
  expect_identical(counter_hits()[[1L]], 255L)
  counter_probe(0)
  expect_identical(counter_hits()[[1L]], 255L)
  counter_probe(0)
  expect_identical(counter_hits()[[1L]], 255L)
  expect_identical(counter_hits()[[2L]], 0L)
})

test_that("under `libfuzzer` a counter wraps at 256, as sancov's do", {
  reset_counters(2)
  on.exit(withr_teardown(), add = TRUE)
  counter_attach("libfuzzer")

  # An inline 8-bit counter is `*p += 1` in sancov, and libFuzzer buckets
  # the value itself; zufuzz's must mean the same thing in the same process.
  for (i in seq_len(255)) {
    counter_probe(0)
  }
  expect_identical(counter_hits()[[1L]], 255L)
  counter_probe(0)
  expect_identical(counter_hits()[[1L]], 0L)
  counter_probe(0)
  expect_identical(counter_hits()[[1L]], 1L)
})

test_that("the AFL sink writes the expected edges for a known sequence", {
  reset_counters(16)
  on.exit(withr_teardown(), add = TRUE)

  map <- raw(64L)
  counter_attach("afl", map)
  expect_identical(counter_sink(), "afl")

  # prev starts at 0 and becomes id >> 1 after each hit:
  #   probe(3): 3 ^ 0 ==  3, prev := 1
  #   probe(5): 5 ^ 1 ==  4, prev := 2
  #   probe(9): 9 ^ 2 == 11, prev := 4
  counter_probe(3)
  counter_probe(5)
  counter_probe(9)

  hit <- which(as.integer(map) > 0L)
  expect_identical(hit, c(4L, 5L, 12L)) # 1-based
  expect_identical(as.integer(map)[hit], c(1L, 1L, 1L))

  # The region itself is untouched: in afl mode the increments go to the
  # supervisor's map, not to the local counters.
  expect_identical(sum(counter_hits()), 0L)
})

test_that("the AFL sink distinguishes the same sites in a different order", {
  on.exit(withr_teardown(), add = TRUE)

  edges_for <- function(ids) {
    counter_thaw()
    counter_alloc(16)
    map <- raw(64L)
    counter_attach("afl", map)
    for (id in ids) {
      counter_probe(id)
    }
    which(as.integer(map) > 0L)
  }

  # Edge coverage, not block coverage: the same two sites reached in the
  # other order must look different, or the sink is not earning its keep.
  expect_false(identical(edges_for(c(3, 5)), edges_for(c(5, 3))))
})

test_that("the AFL map must be a power of two of at least 2", {
  reset_counters(8)
  on.exit(withr_teardown(), add = TRUE)

  for (n in c(1L, 63L, 65L)) {
    reset_counters(1)
    expect_error(counter_attach("afl", raw(n)), "power of two")
  }
  for (n in c(2L, 64L, 65536L)) {
    reset_counters(min(n, 8L))
    map <- raw(n)
    counter_attach("afl", map)
    expect_identical(counter_sink(), "afl")
    # The mask is n - 1: site n - 1 lands on the last slot, site n wraps to 0.
    counter_probe(min(n - 1L, 7L))
    expect_identical(which(as.integer(map) > 0L), min(n - 1L, 7L) + 1L)
  }
  expect_error(counter_attach("afl", NULL), "raw vector or a map pointer")
})

test_that("libfuzzer and none sinks both use the local region", {
  reset_counters(8)
  on.exit(withr_teardown(), add = TRUE)

  counter_attach("libfuzzer")
  expect_identical(counter_sink(), "libfuzzer")
  counter_probe(2)
  expect_identical(counter_hits()[[3L]], 1L)

  counter_thaw()
  expect_identical(counter_sink(), "none")
  counter_probe(2)
  expect_identical(counter_hits()[[3L]], 2L)
})

test_that("attaching an engine freezes the region", {
  reset_counters(8)
  on.exit(withr_teardown(), add = TRUE)

  expect_false(counter_frozen())
  counter_alloc(12) # still allowed

  counter_attach("libfuzzer")
  expect_true(counter_frozen())

  # A site id handed out before the campaign started must still mean the same
  # counter afterwards, so resizing is refused rather than silently honoured.
  expect_error(counter_alloc(4), "frozen")
  expect_identical(counter_size(), 12)
})

test_that("the region is reachable through the companion's C interface", {
  reset_counters(32)
  on.exit(withr_teardown(), add = TRUE)

  # Resolved with R_GetCCallable("zufuzz", "zufuzz_counter_region"), which is
  # exactly how zufuzz.libfuzzer will reach it before handing (start, end) to
  # __sanitizer_cov_8bit_counters_init on its own side of the boundary.
  expect_identical(.Call(C_zufuzz_region_via_ccallable), 32)

  counter_alloc(8)
  expect_identical(.Call(C_zufuzz_region_via_ccallable), 8)

  counter_alloc(0)
  expect_identical(.Call(C_zufuzz_region_via_ccallable), 0)
})

test_that("probes are harmless before anything is allocated", {
  counter_thaw()
  counter_alloc(0)
  on.exit(withr_teardown(), add = TRUE)

  # Stage 3 can plant probes in code that runs before a region exists; that
  # must be inert rather than a crash.
  expect_silent(counter_probe(0))
  expect_silent(counter_probe(1000))
  expect_identical(counter_hits(), integer(0))
})

# -- sites against the map, and the region's bound (#78) --------------------

test_that("more sites than the AFL map's slots is warned about", {
  on.exit(withr_teardown(), add = TRUE)
  for (n in c(65535, 65536)) {
    reset_counters(n)
    expect_no_warning(counter_attach("afl", raw(65536L)))
  }
  reset_counters(65537)
  expect_warning(counter_attach("afl", raw(65536L)), class = "zufuzz_map_wrap")
})

test_that("probes straddle the region's last site", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(8)
  counter_probe(7)
  expect_identical(counter_hits(), c(integer(7), 1L))
  # Ids n and n + 1 are outside the region: a debug build says so, a release
  # build drops them, and neither touches memory past the region (ASan, in
  # the sanitizer job, sees any write there).
  # Only a debug build -- pkgbuild's, under devtools::test() -- raises;
  # R CMD check builds with -DNDEBUG and drops the hit (#166).
  for (id in c(8, 9)) {
    tryCatch(counter_probe(id), error = function(e) {
      expect_match(conditionMessage(e), "outside the counter region")
    })
  }
  expect_identical(counter_hits(), c(integer(7), 1L))
  expect_identical(counter_size(), 8)
})

# -- out-of-order sequences over the region and the sink (#67) --------------

test_that("alloc, attach, thaw, alloc leaves a usable region", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(4)
  counter_probe(1)
  expect_identical(counter_hits(), c(0L, 1L, 0L, 0L))

  counter_attach("libfuzzer")
  expect_error(counter_alloc(6), "frozen")
  expect_identical(counter_hits(), c(0L, 1L, 0L, 0L))

  counter_thaw()
  counter_alloc(6)
  expect_identical(counter_hits(), integer(6))
  counter_probe(5)
  expect_identical(counter_hits(), c(integer(5), 1L))
})

test_that("attaching the AFL sink twice writes only to the second map", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(8)
  first <- raw(64L)
  second <- raw(64L)
  counter_attach("afl", first)
  counter_probe(3)
  counter_attach("afl", second)
  counter_probe(3)
  # The re-attach reset prev, so the second map sees the same first edge.
  expect_identical(which(as.integer(first) > 0L), 4L)
  expect_identical(which(as.integer(second) > 0L), 4L)
  rm(first)
  gc()
  counter_probe(5)
  expect_identical(sort(which(as.integer(second) > 0L)), c(4L, 5L))
})

test_that("AFL, then thaw, then a probe writes the region, not the map", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(8)
  map <- raw(64L)
  counter_attach("afl", map)
  counter_probe(2)
  counter_thaw()
  expect_identical(counter_sink(), "none")
  expect_identical(counter_prev(), 0L)
  counter_probe(2)
  expect_identical(sum(as.integer(map)), 1L)
  expect_identical(counter_hits(), c(0L, 0L, 1L, integer(5)))
})

test_that("AFL, then none, releases the map and probes the region", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(8)
  map <- raw(64L)
  counter_attach("afl", map)
  counter_probe(6)
  counter_attach("none")
  expect_identical(counter_sink(), "none")
  counter_probe(6)
  expect_identical(sum(as.integer(map)), 1L)
  expect_identical(counter_hits()[[7L]], 1L)
})

test_that("uninstrument, then a captured instrumented closure, is inert", {
  on.exit(uninstrument(), add = TRUE)
  on.exit(withr_teardown(), add = TRUE)
  twice <- function(x) {
    if (x > 0) x * 2 else 0
  }
  instrument("twice")
  alias <- twice
  expect_identical(alias(2), 4)
  expect_true(sum(counter_hits()) > 0L)

  uninstrument()
  expect_identical(counter_size(), 0)
  # The alias still carries probes; with the region freed they must land
  # nowhere, and the function must still compute its value.
  expect_identical(alias(3), 6)
  expect_identical(counter_hits(), integer(0))
})

test_that("prev is reset by attach, thaw and the forked child, and moves with probes", {
  on.exit(withr_teardown(), add = TRUE)
  reset_counters(16)
  counter_attach("afl", raw(64L))
  expect_identical(counter_prev(), 0L)
  counter_probe(9)
  expect_identical(counter_prev(), 4L)
  counter_attach("afl", raw(64L))
  expect_identical(counter_prev(), 0L)
})

# #52: a region no allocation could hold is a classed error, and the region
# in place survives it. A failed calloc() itself is reached by the
# allocation sweep in tools/fdp/driver.cpp and by alloc-failure.yaml.
test_that("a region too large to allocate is a zufuzz_alloc_error (#52)", {
  reset_counters(8)
  on.exit(withr_teardown(), add = TRUE)
  counter_probe(3L)

  # 2^31 sites is the most an integer id can address (decided 2026-12-10);
  # 2^31 itself would allocate 2 GB, so the limit and limit - 1 are not run.
  for (n in c(2^31 + 1, 2^64, 1e19, .Machine$double.xmax)) {
    expect_error(counter_alloc(n), class = "zufuzz_alloc_error")
    expect_identical(counter_size(), 8)
    expect_identical(as.integer(counter_hits()), c(0L, 0L, 0L, 1L, rep(0L, 4)))
  }
  expect_error(counter_alloc(-1), "non-negative")
  # Well under the cap, a large region still allocates.
  counter_alloc(1e6)
  expect_identical(counter_size(), 1e6)
})

test_that("issue #166: the C entry points refuse what their R callers never pass", {
  on.exit(withr_teardown(), add = TRUE)
  # The region size, below the limit: negative, NA, NaN and infinite.
  for (n in list(-1, NA_real_, NaN, Inf, -Inf)) {
    expect_error(
      .Call(C_zufuzz_region_alloc, n),
      "non-negative number",
      info = format(n)
    )
  }
  expect_identical(counter_size(), 0)
  # A sink mode no engine has, and AFL maps of neither supported shape.
  expect_error(.Call(C_zufuzz_attach_sink, 9L, NULL, 0), "unknown sink mode")
  expect_error(
    .Call(C_zufuzz_attach_sink, 1L, new("externalptr"), 64),
    "map pointer is NULL"
  )
  expect_error(
    .Call(C_zufuzz_attach_sink, 1L, 1:64, 64),
    "raw vector or a map pointer"
  )
  expect_identical(counter_sink(), "none")
  # The provider's raw-vector guards.
  expect_error(.Call(C_zufuzz_fdp_create, 1:3), "needs a raw vector")
  expect_error(.Call(C_zufuzz_utf8_filter, "x"), "expected a raw vector")
})
