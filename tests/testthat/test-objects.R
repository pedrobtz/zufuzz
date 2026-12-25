# Stage 8: bytes to R objects.
#
# One rule underneath all of it (design section 11): an object is a pure,
# deterministic function of the bytes. No RNG, no clock, no environment. Lose
# that and an engine's mutations stop being structural edits, minimize() stops
# shrinking objects, artifacts stop replaying, and draw() stops matching what
# the campaign saw. Most of this file is that rule, from different angles.

test_that("a spec validates its types", {
  expect_error(r_object(types = "frobnicator"), "unknown type")
  expect_error(r_object(types = character()), "at least one type")
  expect_s3_class(r_object(), "r_object_spec")
  expect_output(print(r_object()), "r_object spec")
})

test_that("the spec bounds what is generated", {
  set.seed(1)
  spec <- r_object(types = "integer", max_len = 5, max_depth = 0)
  for (i in seq_len(50)) {
    obj <- fuzzed_data_provider(random_bytes(64))$consume_object(spec)
    expect_true(is.integer(obj) || is.null(obj))
    expect_lte(length(obj), 5L)
  }
})

test_that("list nesting stops at max_depth", {
  set.seed(2)
  spec <- r_object(types = c("list", "integer"), max_len = 3, max_depth = 2)

  depth_of <- function(x) {
    if (!is.list(x) || !length(x)) {
      return(0L)
    }
    1L + max(vapply(x, depth_of, integer(1)))
  }

  for (i in seq_len(100)) {
    obj <- fuzzed_data_provider(random_bytes(400))$consume_object(spec)
    # Bounded by the spec, not by how the bytes happen to fall -- otherwise a
    # mutator could drive the generator into unbounded recursion.
    expect_lte(depth_of(obj), 3L)
  }
})

# The invariant, stated directly.
test_that("draw() and consume_object() agree, byte for byte", {
  set.seed(3)
  spec <- r_object(max_len = 6, max_depth = 2)
  for (i in seq_len(60)) {
    bytes <- random_bytes(300)
    from_draw <- draw(spec, bytes = bytes)[[1L]]
    attr(from_draw, "zufuzz_bytes") <- NULL
    from_provider <- fuzzed_data_provider(bytes)$consume_object(spec)
    # One implementation, two front doors. A second implementation in R would
    # drift, and the drift would be silent.
    expect_identical(from_draw, from_provider)
  }
})

test_that("generation never errors, for any bytes, at either level", {
  set.seed(4)
  for (validity in c("strict", "nasty")) {
    spec <- r_object(max_len = 8, max_depth = 2, validity = validity)
    for (i in seq_len(200)) {
      bytes <- random_bytes(sample.int(400, 1))
      expect_silent(fuzzed_data_provider(bytes)$consume_object(spec))
    }
  }
})

test_that("strict produces nothing that base constructors would not", {
  set.seed(5)
  spec <- r_object(
    types = c("logical", "integer", "double", "character"),
    max_len = 6,
    max_depth = 0,
    validity = "strict"
  )
  for (i in seq_len(200)) {
    obj <- fuzzed_data_provider(random_bytes(200))$consume_object(spec)
    if (is.null(obj) || !length(obj)) {
      next
    }
    expect_false(anyNA(obj))
    if (is.double(obj)) {
      expect_true(all(is.finite(obj)))
    }
  }
})

test_that("nasty reaches NA of every type, and the special doubles", {
  set.seed(6)
  spec <- r_object(max_len = 6, max_depth = 1, validity = "nasty")
  seen <- character(0)
  for (i in seq_len(600)) {
    obj <- fuzzed_data_provider(random_bytes(300))$consume_object(spec)
    flat <- tryCatch(unlist(obj, use.names = FALSE), error = function(e) NULL)
    if (is.null(flat) || !length(flat)) {
      next
    }
    if (is.logical(flat) && anyNA(flat)) {
      seen <- c(seen, "NA_logical")
    }
    if (is.integer(flat) && anyNA(flat)) {
      seen <- c(seen, "NA_integer")
    }
    if (is.character(flat) && anyNA(flat)) {
      seen <- c(seen, "NA_character")
    }
    if (is.double(flat)) {
      if (any(is.nan(flat))) {
        seen <- c(seen, "NaN")
      }
      if (any(is.infinite(flat))) {
        seen <- c(seen, "Inf")
      }
      if (any(is.na(flat) & !is.nan(flat))) seen <- c(seen, "NA_real")
    }
  }
  # These are legal, representable, and the things R code most often forgets;
  # a `nasty` level that never produced them would be `strict` with a longer
  # name.
  expect_true(all(
    c("NA_logical", "NA_integer", "NA_character", "NaN", "Inf", "NA_real") %in%
      seen
  ))
})

test_that("names are generated, and duplicates and blanks are allowed", {
  set.seed(7)
  spec <- r_object(types = "integer", max_len = 6, max_depth = 0, names = TRUE)
  any_named <- FALSE
  for (i in seq_len(300)) {
    obj <- fuzzed_data_provider(random_bytes(200))$consume_object(spec)
    if (!is.null(names(obj))) {
      any_named <- TRUE
      expect_length(names(obj), length(obj))
    }
  }
  expect_true(any_named)

  unnamed <- r_object(
    types = "integer",
    max_len = 6,
    max_depth = 0,
    names = FALSE
  )
  for (i in seq_len(100)) {
    obj <- fuzzed_data_provider(random_bytes(120))$consume_object(unnamed)
    expect_null(names(obj))
  }
})

test_that("the same seed draws the same objects, and different seeds differ", {
  spec <- r_object(max_len = 6, max_depth = 2)
  expect_identical(draw(spec, n = 5, seed = 42), draw(spec, n = 5, seed = 42))
  expect_false(identical(
    draw(spec, n = 5, seed = 42),
    draw(spec, n = 5, seed = 43)
  ))
  # Each drawn object comes from its own byte stream.
  xs <- draw(spec, n = 3, seed = 11)
  bytes <- lapply(xs, attr, "zufuzz_bytes")
  expect_false(identical(bytes[[1L]], bytes[[2L]]))
})

test_that("draw() never touches .Random.seed", {
  spec <- r_object(max_len = 6, max_depth = 2)
  set.seed(123)
  before <- get(".Random.seed", envir = globalenv())
  invisible(draw(spec, n = 50, seed = 7))
  # Drawing must not disturb the caller's random stream, or an analysis that
  # happens to draw objects becomes irreproducible.
  expect_identical(get(".Random.seed", envir = globalenv()), before)

  # And without a seed either.
  invisible(draw(spec, n = 3))
  expect_identical(get(".Random.seed", envir = globalenv()), before)
})

test_that("every drawn object carries the bytes that produced it", {
  spec <- r_object(max_len = 4, max_depth = 1)
  objs <- draw(spec, n = 5, seed = 3)
  # The loop below proves nothing over no objects (#170).
  expect_length(objs, 5L)
  for (obj in objs) {
    bytes <- attr(obj, "zufuzz_bytes")
    expect_true(is.raw(bytes))
    expect_gt(length(bytes), 0L)

    # And those bytes reproduce it exactly.
    again <- draw(spec, bytes = bytes)[[1L]]
    expect_identical(attr(again, "zufuzz_bytes"), bytes)
    attr(again, "zufuzz_bytes") <- NULL
    stripped <- obj
    attr(stripped, "zufuzz_bytes") <- NULL
    expect_identical(again, stripped)
  }
})

test_that("as_seed() writes bytes a campaign can start from", {
  spec <- r_object(max_len = 4, max_depth = 1)
  obj <- draw(spec, n = 1, seed = 21)[[1L]]
  corpus <- tempfile("zufuzz-corpus-")

  path <- as_seed(obj, corpus)
  expect_true(file.exists(path))
  # The round trip: explore interactively, keep the interesting shapes, start
  # a campaign from them.
  reloaded <- draw(spec, bytes = readBin(path, "raw", file.info(path)$size))[[
    1L
  ]]
  attr(reloaded, "zufuzz_bytes") <- NULL
  stripped <- obj
  attr(stripped, "zufuzz_bytes") <- NULL
  expect_identical(reloaded, stripped)
})

test_that("as_seed() refuses an object it cannot account for", {
  expect_error(as_seed(list(1, 2), tempfile()), "did not come from draw")
})

test_that("object_from() renders an artifact back into the object", {
  spec <- r_object(max_len = 4, max_depth = 1)
  bytes <- as.raw(c(
    3,
    141,
    59,
    26,
    53,
    58,
    97,
    93,
    23,
    84,
    62,
    64,
    33,
    83,
    27,
    95
  ))

  dir <- tempfile("zufuzz-art-")
  dir.create(dir, recursive = TRUE)
  path <- write_artifact(bytes, new_sidecar(bytes, "crash"), dir)

  obj <- object_from(path, spec)
  # Triage inspects a value rather than a hexdump.
  expect_identical(attr(obj, "zufuzz_bytes"), bytes)
  attr(obj, "zufuzz_bytes") <- NULL
  expect_identical(obj, fuzzed_data_provider(bytes)$consume_object(spec))

  expect_error(object_from("no-such-artifact", spec), "no such artifact")
})

test_that("the whole surface works with no engine and nothing instrumented", {
  # This is the point of keeping fdp.c free of any engine dependency: the
  # provider and generator are usable in a plain session, and on Windows.
  expect_identical(counter_sink(), "none")
  spec <- r_object(max_len = 4, max_depth = 1)
  expect_silent(draw(spec, n = 3, seed = 1))
  expect_silent(fuzzed_data_provider(as.raw(1:32))$consume_object(spec))
})

test_that("the same bytes give an identical object in a fresh session", {
  skip_if(is.na(installed_zufuzz_lib()), "zufuzz is not installed")

  bytes_literal <- "as.raw(c(3,141,59,26,53,58,97,93,23,84,62,64,33,83,27,95,2,71,82,81))"
  script <- sprintf(
    "
    lib <- Sys.getenv('ZUFUZZ_TEST_LIB'); if (nzchar(lib)) .libPaths(c(lib, .libPaths()))
    library(zufuzz)
    spec <- r_object(max_len = 4, max_depth = 1)
    obj <- fuzzed_data_provider(%s)$consume_object(spec)
    cat(digest::digest(obj, algo = 'sha1'))
  ",
    bytes_literal
  )

  from_child <- run_rscript_expr(script)
  expect_true(nzchar(from_child))

  spec <- r_object(max_len = 4, max_depth = 1)
  here <- digest::digest(
    fuzzed_data_provider(eval(parse(text = bytes_literal)))$consume_object(
      spec
    ),
    algo = "sha1"
  )
  # A corpus has to mean the same thing in the session that recorded it and
  # the one that replays it.
  expect_identical(from_child, here)
})

# -- limits (Stage 14) ----------------------------------------------------

test_that("issue #41: the draw size straddles its 65536-byte cap", {
  # The cap itself, at limit - 1, limit and limit + 1.
  expect_identical(cap_draw_bytes(65535), 65535L)
  expect_identical(cap_draw_bytes(65536), 65536L)
  expect_identical(cap_draw_bytes(65537), 65536L)

  # Through a spec: 64 + max_len * (max_depth + 1) * 32 moves in steps of 32,
  # so the nearest specs below, at and above the cap are these.
  at <- function(max_len) {
    bytes_needed(r_object(max_len = max_len, max_depth = 0L))
  }
  expect_identical(at(2045L), 65504L)
  expect_identical(at(2046L), 65536L)
  expect_identical(at(2047L), 65536L)

  # Past 2^31 / 128 the product used to overflow 32-bit integers to NA.
  expect_identical(bytes_needed(r_object(max_len = 2^24)), 65536L)
  expect_identical(
    bytes_needed(r_object(max_len = .Machine$integer.max, max_depth = 100L)),
    65536L
  )
})

test_that("issue #41: a max_len of 2^24 draws", {
  spec <- r_object(types = "integer", max_len = 2^24, max_depth = 0L)
  drawn <- draw(spec, n = 1L, seed = 1L)
  expect_length(drawn, 1L)
  expect_true(is.integer(drawn[[1L]]))
  expect_lte(length(drawn[[1L]]), 2^24)
  expect_identical(length(attr(drawn[[1L]], "zufuzz_bytes")), 65536L)
})

test_that("max_len and max_depth are reached exactly and never exceeded", {
  nesting <- function(x) {
    if (!is.list(x) || !length(x)) {
      return(if (is.list(x)) 1L else 0L)
    }
    1L + max(vapply(x, nesting, integer(1)))
  }
  longest <- function(x) {
    if (!is.list(x)) {
      return(length(x))
    }
    max(length(x), vapply(x, longest, integer(1)), 0L)
  }
  withr::local_seed(14)
  for (max_depth in 0:3) {
    spec <- r_object(
      types = c("list", "integer"),
      max_len = 3L,
      max_depth = max_depth,
      names = FALSE
    )
    drawn <- draw(spec, n = 300L, seed = 7L)
    consumed <- lapply(seq_len(300L), function(i) {
      fuzzed_data_provider(random_bytes(256L))$consume_object(spec)
    })
    for (objs in list(drawn, consumed)) {
      depths <- vapply(objs, nesting, integer(1))
      lengths <- vapply(objs, longest, integer(1))
      expect_identical(max(depths), max_depth, info = paste("depth", max_depth))
      expect_identical(max(lengths), 3L, info = paste("depth", max_depth))
    }
  }
})

test_that("max_depth and max_len are bounded, and refused past the bound", {
  expect_identical(r_object(max_depth = 99L)$max_depth, 99L)
  expect_identical(r_object(max_depth = 100L)$max_depth, 100L)
  expect_error(r_object(max_depth = 101L), class = "zufuzz_bad_argument")
  expect_error(r_object(max_depth = 1e4), class = "zufuzz_bad_argument")
  expect_identical(
    r_object(max_len = .Machine$integer.max)$max_len,
    .Machine$integer.max
  )
  expect_error(
    r_object(max_len = .Machine$integer.max + 1),
    class = "zufuzz_bad_argument"
  )
  for (bad in list(NA, -1, Inf, c(1, 2), "3")) {
    expect_error(r_object(max_len = bad), class = "zufuzz_bad_argument")
    expect_error(r_object(max_depth = bad), class = "zufuzz_bad_argument")
  }
})

test_that("the deepest spec nests all the way down without exhausting the stack", {
  # Bytes that choose a one-element list at every level reach max_depth, the
  # worst case for recursion; it must succeed rather than overflow.
  spec <- r_object(
    types = "list",
    max_len = 1L,
    max_depth = 100L,
    names = FALSE
  )
  x <- draw(spec, bytes = as.raw(rep(255L, 4096L)))[[1L]]
  depth <- 0L
  while (is.list(x) && length(x)) {
    x <- x[[1L]]
    depth <- depth + 1L
  }
  expect_identical(depth, 100L)
})

test_that("strings reach 16 bytes and names 8, and never more", {
  withr::local_seed(76)
  # Letters only, so no byte is dropped as invalid UTF-8 and each length the
  # generator picks arrives whole; random bytes, through draw(), bound it.
  letters_bytes <- function(n) as.raw(sample(0x41:0x5a, n, replace = TRUE))
  for (validity in c("nasty", "strict")) {
    spec <- r_object(
      types = "character",
      max_len = 4L,
      max_depth = 0L,
      validity = validity
    )
    exact <- lapply(seq_len(400L), function(i) {
      fuzzed_data_provider(letters_bytes(300L))$consume_object(spec)
    })
    any_bytes <- c(
      draw(spec, n = 400L, seed = 76L),
      lapply(seq_len(400L), function(i) {
        fuzzed_data_provider(random_bytes(300L))$consume_object(spec)
      })
    )
    lens <- function(xs, f) {
      nchar(unlist(lapply(xs, f)), type = "bytes", allowNA = TRUE)
    }
    expect_identical(max(lens(exact, identity), na.rm = TRUE), 16L)
    expect_identical(max(lens(exact, names)), 8L)
    expect_lte(max(lens(any_bytes, identity), na.rm = TRUE), 16L)
    expect_lte(max(lens(any_bytes, names)), 8L)
  }
})

# #150: known answers for object assembly. Every test above compares the
# generator with itself (same bytes, same object), which a change to the
# decoding passes. These pin what given bytes become, so such a change fails
# here until generator_version or provider_version is bumped and the fixture
# regenerated.
#
# The first four are worked by hand from the documented algorithm (test-fdp.R
# has it): with one type on offer the type costs no byte; a length in 0..1 or
# 0..3 and a bool cost one byte each, from the back; a 32-bit integer costs
# four from the back, the first taken most significant; a string's length in
# 0..16 costs one byte from the back, b %% 17, and its bytes come from the
# front.
test_that("object assembly gives the hand-worked objects for given bytes", {
  logical3 <- r_object(
    "logical",
    max_len = 3,
    validity = "strict",
    names = FALSE
  )
  # Back to front: n = 3 %% 4 = 3, then bools 1, 0, 1.
  expect_identical(
    draw(logical3, bytes = as.raw(c(0x01, 0x00, 0x01, 0x03)))[[1L]],
    structure(c(TRUE, FALSE, TRUE), zufuzz_bytes = as.raw(c(1, 0, 1, 3)))
  )

  integer1 <- r_object(
    "integer",
    max_len = 1,
    validity = "strict",
    names = FALSE
  )
  # n = 1 %% 2 = 1, then 0x80, 0x00, 0x00, 0x07 is 0x80000007 as an int32.
  bytes <- as.raw(c(0x07, 0x00, 0x00, 0x80, 0x01))
  obj <- fuzzed_data_provider(bytes)$consume_object(integer1)
  expect_identical(obj, -2147483641L)

  character1 <- r_object(
    "character",
    max_len = 1,
    validity = "strict",
    names = FALSE
  )
  # n = 1, length 2 %% 17 = 2, then "hi" from the front.
  bytes <- c(charToRaw("hi"), as.raw(c(0x02, 0x01)))
  expect_identical(
    fuzzed_data_provider(bytes)$consume_object(character1),
    "hi"
  )

  nested <- r_object(
    c("list", "logical"),
    max_len = 1,
    max_depth = 1,
    validity = "strict",
    names = FALSE
  )
  # Type 1 + 0 %% 2 = list, n = 1; inside, at the depth limit, logical is the
  # only type and costs nothing, n = 1, then bool 1.
  bytes <- as.raw(c(0x01, 0x01, 0x01, 0x00))
  expect_identical(
    fuzzed_data_provider(bytes)$consume_object(nested),
    list(TRUE)
  )
})

test_that("object assembly gives the recorded objects for the fixture's bytes", {
  fixture <- readRDS(test_path("fixtures", "objects", "known-answers.rds"))
  # The fixture was made under these versions. Bumping one is the deliberate
  # way to change the decoding, and it means regenerating the fixture with
  # tools/objects/known-answers.R.
  expect_identical(fixture$provider, provider_version)
  expect_identical(fixture$generator, generator_version)
  expect_gte(length(fixture$cases), 50L)

  for (i in seq_along(fixture$cases)) {
    case <- fixture$cases[[i]]
    spec <- do.call(r_object, case$spec)
    got <- fuzzed_data_provider(case$bytes)$consume_object(spec)
    expect_identical(got, case$object, info = paste("case", i))
    # identical() takes -0 for 0 and ignores encoding marks; serialize() does
    # neither, and version 2 writes no native-encoding header, so this
    # compares the same in every locale.
    expect_identical(
      serialize(got, NULL, version = 2L),
      serialize(case$object, NULL, version = 2L),
      info = paste("case", i)
    )
  }
})
