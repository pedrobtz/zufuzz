# Stage 8: the byte-to-value mapping.
#
# The expectations below are computed by hand from the documented algorithm,
# not captured from a run. A test that records what the code currently does
# would pass forever and tell you nothing about whether a corpus still means
# what it meant.
#
# The algorithm, for the cases asserted here:
#   bytes    taken from the front, in order
#   integers taken from the back; each byte shifts the accumulator left 8 and
#            ORs in, so the last byte of the input is the most significant
#   in_range width = max - min + 1; enough bytes to cover width - 1; then
#            min + (raw %% width)

test_that("bytes come from the front, in order", {
  fdp <- fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))
  expect_identical(fdp$consume_bytes(2), as.raw(c(1, 2)))
  expect_identical(fdp$remaining_bytes(), 2)
  expect_identical(fdp$consume_bytes(1), as.raw(3))
  expect_identical(fdp$consume_remaining_bytes(), as.raw(4))
  expect_identical(fdp$remaining_bytes(), 0)
})

test_that("integers come from the back", {
  # One byte needed for 0..255, so the *last* byte is taken: 4.
  expect_identical(
    fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))$consume_int_in_range(0, 255),
    4L
  )
  # Two bytes for 0..65535: last byte then the one before, so (4 << 8) | 3.
  expect_identical(
    fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))$consume_int_in_range(0, 65535),
    1027L
  )
  # min is an offset, not a mask.
  expect_identical(
    fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))$consume_int_in_range(100, 355),
    104L
  )
})

test_that("front and back never overlap", {
  fdp <- fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))
  expect_identical(fdp$consume_int_in_range(0, 255), 4L) # takes the back byte
  expect_identical(fdp$consume_bytes(3), as.raw(c(1, 2, 3))) # front sees the rest
  expect_identical(fdp$remaining_bytes(), 0)
  # Exhausted: no byte is handed out twice.
  expect_identical(fdp$consume_bytes(1), raw(0))
})

test_that("a range of one value needs no bytes at all", {
  fdp <- fuzzed_data_provider(as.raw(c(7, 8)))
  expect_identical(fdp$consume_int_in_range(5, 5), 5L)
  expect_identical(fdp$remaining_bytes(), 2)
})

test_that("a reversed range is accepted rather than refused", {
  # Fuzzed code computes its own bounds; refusing here would turn a target's
  # quirk into a harness error.
  fdp <- fuzzed_data_provider(as.raw(c(1, 2, 3, 4)))
  expect_identical(fdp$consume_int_in_range(255, 0), 4L)
})

test_that("nothing errors and everything is defined when input is empty", {
  fdp <- fuzzed_data_provider(raw(0))
  expect_identical(fdp$remaining_bytes(), 0)
  expect_identical(fdp$consume_bytes(10), raw(0))
  expect_identical(fdp$consume_remaining_bytes(), raw(0))
  expect_identical(fdp$consume_string(), "")
  expect_identical(fdp$consume_int(), 0L)
  expect_identical(fdp$consume_int_in_range(1, 100), 1L)
  expect_identical(fdp$consume_bool(), FALSE)
  expect_identical(fdp$consume_probability(), 0)
  expect_true(is.numeric(fdp$consume_double()))
  expect_identical(fdp$consume_int_list(5), rep(0L, 5L))
  expect_null(fdp$pick_value(list()))
})

test_that("one byte is enough for every method", {
  for (method in c(
    "consume_int",
    "consume_bool",
    "consume_probability",
    "consume_double"
  )) {
    fdp <- fuzzed_data_provider(as.raw(42))
    expect_silent(fdp[[method]]())
  }
  fdp <- fuzzed_data_provider(as.raw(42))
  expect_identical(fdp$consume_bytes(1), as.raw(42))
})

test_that("a partly exhausted provider keeps returning values", {
  fdp <- fuzzed_data_provider(as.raw(c(1, 2)))
  fdp$consume_bytes(2)
  expect_identical(fdp$remaining_bytes(), 0)
  # Everything past the end is a value, not a failure.
  expect_identical(fdp$consume_int(), 0L)
  expect_identical(fdp$consume_bool(), FALSE)
  expect_identical(fdp$consume_string(), "")
})

# The provider is handed adversarial bytes by definition. Erroring would
# report a defect in the harness as a defect in the target.
test_that("consume_string never errors, on any byte sequence", {
  set.seed(1)
  for (i in seq_len(300)) {
    bytes <- as.raw(sample.int(256, sample.int(64, 1), replace = TRUE) - 1L)
    for (enc in c("utf8", "ascii", "bytes")) {
      value <- fuzzed_data_provider(bytes)$consume_string(encoding = enc)
      expect_type(value, "character")
      expect_length(value, 1L)
      expect_false(is.na(value))
    }
  }
})

test_that("strings never contain an embedded NUL", {
  # R strings cannot hold one at all; rawToChar() errors on it, and that error
  # would belong to the harness rather than the target.
  bytes <- as.raw(c(65, 0, 66, 0, 67))
  expect_identical(
    fuzzed_data_provider(bytes)$consume_string(encoding = "bytes"),
    "ABC"
  )
  expect_identical(
    fuzzed_data_provider(bytes)$consume_string(encoding = "ascii"),
    "ABC"
  )
})

test_that("ascii encoding masks every byte to seven bits", {
  bytes <- as.raw(c(0xC1, 0xE2)) # 193, 226 -> 65, 98
  expect_identical(
    fuzzed_data_provider(bytes)$consume_string(encoding = "ascii"),
    "Ab"
  )
})

test_that("utf8 output is valid UTF-8 whatever went in", {
  set.seed(2)
  for (i in seq_len(200)) {
    bytes <- as.raw(sample.int(256, sample.int(32, 1), replace = TRUE) - 1L)
    value <- fuzzed_data_provider(bytes)$consume_string(encoding = "utf8")
    expect_true(isTRUE(validUTF8(value)) || !nzchar(value))
  }
})

# NA_integer_ is INT_MIN. A provider that returned it would make every harness
# handle a case the fuzzer invented rather than the target's own domain.
test_that("integers are never NA", {
  set.seed(3)
  for (i in seq_len(400)) {
    bytes <- as.raw(sample.int(256, sample.int(16, 1), replace = TRUE) - 1L)
    fdp <- fuzzed_data_provider(bytes)
    expect_false(is.na(fdp$consume_int()))
    expect_false(is.na(fdp$consume_int_in_range(-1000, 1000)))
    expect_false(anyNA(fdp$consume_int_list(4)))
  }
})

test_that("logicals are never NA", {
  set.seed(4)
  for (i in seq_len(200)) {
    bytes <- as.raw(sample.int(256, sample.int(8, 1), replace = TRUE) - 1L)
    expect_false(is.na(fuzzed_data_provider(bytes)$consume_bool()))
  }
})

test_that("probabilities stay in the unit interval", {
  set.seed(5)
  for (i in seq_len(200)) {
    bytes <- as.raw(sample.int(256, 16, replace = TRUE) - 1L)
    p <- fuzzed_data_provider(bytes)$consume_probability()
    expect_gte(p, 0)
    expect_lt(p, 1)
  }
})

test_that("numbers in range stay in range", {
  set.seed(6)
  for (i in seq_len(200)) {
    bytes <- as.raw(sample.int(256, 16, replace = TRUE) - 1L)
    v <- fuzzed_data_provider(bytes)$consume_number_in_range(-5, 5)
    expect_gte(v, -5)
    expect_lte(v, 5)
    expect_false(is.na(v))
  }
})

test_that("consume_double reaches the special values, but only when allowed", {
  seen <- character(0)
  for (b in 0:255) {
    v <- fuzzed_data_provider(as.raw(c(rep(0, 8), b)))$consume_double(
      allow_special = TRUE
    )
    if (is.nan(v)) {
      seen <- c(seen, "NaN")
    }
    if (identical(v, Inf)) {
      seen <- c(seen, "Inf")
    }
    if (identical(v, -Inf)) {
      seen <- c(seen, "-Inf")
    }
    if (!is.nan(v) && is.na(v)) seen <- c(seen, "NA")
  }
  # These take different paths through most numeric code, which is where real
  # defects live, so they have to be reachable.
  expect_true(all(c("NaN", "Inf", "-Inf", "NA") %in% seen))

  set.seed(7)
  for (i in seq_len(200)) {
    bytes <- as.raw(sample.int(256, 16, replace = TRUE) - 1L)
    v <- fuzzed_data_provider(bytes)$consume_double(allow_special = FALSE)
    expect_true(is.finite(v))
  }
})

test_that("consumed lengths never exceed what was there", {
  set.seed(8)
  for (i in seq_len(200)) {
    n <- sample.int(32, 1)
    bytes <- as.raw(sample.int(256, n, replace = TRUE) - 1L)
    fdp <- fuzzed_data_provider(bytes)
    taken <- length(fdp$consume_bytes(sample.int(64, 1)))
    expect_lte(taken, n)
    expect_identical(fdp$consumed_bytes() + fdp$remaining_bytes(), as.double(n))
  }
})

test_that("an absurd length does not allocate absurdly", {
  fdp <- fuzzed_data_provider(as.raw(1:8))
  # Four fuzzed bytes can ask for four billion elements; clamping is what
  # stops a harness dying of a length the target never chose.
  expect_lte(length(fdp$consume_int_list(1e12)), 1e6)
  expect_identical(length(fdp$consume_int_list(-1)), 0L)
  expect_identical(length(fdp$consume_int_list(NA)), 0L)
})

test_that("pick_value chooses from the vector it was given", {
  set.seed(9)
  choices <- c("a", "b", "c", "d")
  for (i in seq_len(50)) {
    bytes <- as.raw(sample.int(256, 4, replace = TRUE) - 1L)
    expect_true(fuzzed_data_provider(bytes)$pick_value(choices) %in% choices)
  }
})

test_that("the same bytes give the same values, every time", {
  bytes <- as.raw(c(9, 8, 7, 6, 5, 4, 3, 2, 1))
  read_all <- function() {
    fdp <- fuzzed_data_provider(bytes)
    list(
      fdp$consume_bytes(2),
      fdp$consume_int_in_range(1, 1000),
      fdp$consume_double(),
      fdp$consume_string(2),
      fdp$consume_bool()
    )
  }
  expect_identical(read_all(), read_all())
})

test_that("the provider copies its input rather than borrowing it", {
  bytes <- as.raw(c(1, 2, 3, 4))
  fdp <- fuzzed_data_provider(bytes)
  bytes[[1L]] <- as.raw(99)
  # A provider that changed meaning underneath a harness would break
  # reproduction in a way nobody could debug.
  expect_identical(fdp$consume_bytes(1), as.raw(1))
})

test_that("reset rewinds to the start", {
  fdp <- fuzzed_data_provider(as.raw(1:4))
  first <- fdp$consume_bytes(2)
  fdp$reset()
  expect_identical(fdp$remaining_bytes(), 4)
  expect_identical(fdp$consume_bytes(2), first)
})

test_that("a provider prints its state", {
  expect_output(print(fuzzed_data_provider(as.raw(1:4))), "data provider")
})

# The provider's one promise is that nothing errors on any input. A length
# that arrives as NULL or integer(0) -- a harness computing one and getting
# nothing -- used to be "subscript out of bounds".
test_that("a zero-length or absent length is zero, not an error", {
  fdp <- fuzzed_data_provider(as.raw(1:8))
  expect_identical(clamp_count(NULL), 0L)
  expect_identical(clamp_count(integer(0)), 0L)
  expect_identical(clamp_count(character(0)), 0L)

  expect_identical(fdp$consume_int_list(NULL), integer(0))
  expect_identical(fdp$consume_double_list(integer(0)), numeric(0))
  expect_identical(fdp$consume_probability_list(NULL), numeric(0))
})

# -- ranges and counts at their limits (#40, #75) ---------------------------

test_that("issue #40: int ranges at the int32 bounds stay in range and are never NA", {
  # Known answers. Integers come from the back, the last byte most
  # significant; a width of 2^32 - 1 takes four bytes.
  zero <- fuzzed_data_provider(as.raw(rep(0, 8)))
  expect_identical(zero$consume_int_in_range(-int_max_r, int_max_r), -int_max_r)

  ones <- fuzzed_data_provider(as.raw(rep(0xff, 8)))
  # raw = 2^32 - 1, which is 0 modulo the width.
  expect_identical(ones$consume_int_in_range(-int_max_r, int_max_r), -int_max_r)

  top <- fuzzed_data_provider(as.raw(c(0xfe, 0xff, 0xff, 0xff)))
  # raw = 0xfffffffe = 2^32 - 2, the last value of the width.
  expect_identical(top$consume_int_in_range(-int_max_r, int_max_r), int_max_r)

  # Either side of each bound: one value inside, and the edges themselves.
  near_top <- fuzzed_data_provider(as.raw(c(1, 1)))
  expect_identical(
    near_top$consume_int_in_range(int_max_r - 1, int_max_r),
    int_max_r
  )
  near_bottom <- fuzzed_data_provider(as.raw(c(0, 0)))
  expect_identical(
    near_bottom$consume_int_in_range(-int_max_r, -int_max_r + 1),
    -int_max_r
  )
  expect_identical(
    fuzzed_data_provider(raw(0))$consume_int_in_range(int_max_r, int_max_r),
    int_max_r
  )

  withr::local_seed(40)
  for (i in 1:50) {
    p <- fuzzed_data_provider(as.raw(sample(0:255, 8, replace = TRUE)))
    v <- p$consume_int_in_range(-int_max_r, int_max_r)
    expect_false(is.na(v))
    expect_true(v >= -int_max_r && v <= int_max_r)
  }
})

test_that("issue #40: bounds an R integer cannot hold are refused", {
  p <- fuzzed_data_provider(as.raw(rep(0, 8)))
  bad <- list(
    c(-2^31, 0),
    c(0, 2^31),
    c(0, 3e9),
    c(NA, 1),
    c(0, Inf),
    c(0.5, 3)
  )
  for (b in bad) {
    expect_error(
      p$consume_int_in_range(b[[1L]], b[[2L]]),
      class = "zufuzz_bad_argument"
    )
  }
  # Nothing was consumed by a refusal.
  expect_identical(p$remaining_bytes(), 8)
})

test_that("issue #40: the widest double range gives finite numbers inside it", {
  big <- .Machine$double.xmax
  # Known answers: one byte picks the half, then eight make the fraction.
  zero <- fuzzed_data_provider(as.raw(rep(0, 16)))
  expect_identical(zero$consume_number_in_range(-big, big), -big)
  expect_identical(zero$remaining_bytes(), 7)

  ones <- fuzzed_data_provider(as.raw(rep(0xff, 16)))
  expect_identical(
    ones$consume_number_in_range(-big, big),
    big * (1 - 2^-53)
  )

  withr::local_seed(40)
  for (i in 1:50) {
    p <- fuzzed_data_provider(as.raw(sample(0:255, 9, replace = TRUE)))
    v <- p$consume_number_in_range(-big, big)
    expect_true(is.finite(v) && v >= -big && v <= big)
  }
  # A range whose width does fit takes eight bytes, as before.
  narrow <- fuzzed_data_provider(as.raw(rep(0, 16)))
  narrow$consume_number_in_range(-1, 1)
  expect_identical(narrow$remaining_bytes(), 8)

  p <- fuzzed_data_provider(as.raw(rep(0, 16)))
  expect_error(
    p$consume_number_in_range(-Inf, 1),
    class = "zufuzz_bad_argument"
  )
  expect_error(p$consume_number_in_range(NA, 1), class = "zufuzz_bad_argument")
})

test_that("issue #40: an NA byte count is refused, not read as everything", {
  p <- fuzzed_data_provider(as.raw(1:10))
  expect_error(p$consume_bytes(NA), class = "zufuzz_bad_argument")
  expect_error(p$consume_string(NA), class = "zufuzz_bad_argument")
  expect_identical(p$remaining_bytes(), 10)
  # A negative count takes nothing, -Inf included; Inf takes the rest.
  expect_identical(p$consume_bytes(-Inf), raw(0))
  expect_identical(p$consume_bytes(-1), raw(0))
  expect_identical(p$remaining_bytes(), 10)
  expect_identical(p$consume_bytes(Inf), as.raw(1:10))
})

test_that("byte counts straddle the bytes left", {
  for (n in c(9, 10, 11)) {
    p <- fuzzed_data_provider(as.raw(1:10))
    expect_identical(p$consume_bytes(n), as.raw(seq_len(min(n, 10))))
    expect_identical(p$remaining_bytes(), max(10 - n, 0))
  }
  for (n in c(2, 3, 4)) {
    p <- fuzzed_data_provider(charToRaw("abc"))
    expect_identical(p$consume_string(n), substr("abc", 1, n))
    expect_identical(p$remaining_bytes(), max(3 - n, 0))
  }
})

test_that("consume_int(bits) straddles 1 and 32", {
  p <- fuzzed_data_provider(as.raw(rep(0xff, 16)))
  expect_error(p$consume_int(0), class = "zufuzz_bad_argument")
  expect_error(p$consume_int(33), class = "zufuzz_bad_argument")
  expect_error(p$consume_int(NA), class = "zufuzz_bad_argument")
  expect_identical(p$remaining_bytes(), 16)

  # Known answers on all-ones bytes: the low `bits` bits, as an R integer.
  expect_identical(p$consume_int(1), 1L) # one byte
  expect_identical(p$consume_int(31), int_max_r) # four bytes
  expect_identical(p$consume_int(32), -1L) # four bytes
  expect_identical(p$remaining_bytes(), 7)

  # 0x80000000 is NA_integer_'s pattern, so it moves to the next value.
  na_bits <- fuzzed_data_provider(as.raw(c(0, 0, 0, 0x80)))
  expect_identical(na_bits$consume_int(32), -int_max_r)
})

test_that("clamp_count straddles its cap of 1e6", {
  expect_identical(clamp_count(1e6 - 1), 999999L)
  expect_identical(clamp_count(1e6), 1000000L)
  expect_identical(clamp_count(1e6 + 1), 1000000L)
  # Through a list method: the cap, not the request, sets the length.
  p <- fuzzed_data_provider(raw(0))
  expect_length(p$consume_probability_list(1e6 + 1), 1e6)
})

# -- the provider's native state (#70) ---------------------------------------

test_that("a provider restored from serialize() refuses with a class", {
  p <- fuzzed_data_provider(as.raw(1:8))
  restored <- unserialize(serialize(p, NULL))
  expect_error(restored$consume_bytes(1), class = "zufuzz_invalid_provider")
  expect_error(restored$remaining_bytes(), class = "zufuzz_invalid_provider")

  path <- withr::local_tempfile(fileext = ".rds")
  saveRDS(p, path)
  expect_error(
    readRDS(path)$consume_int(),
    class = "zufuzz_invalid_provider"
  )
  # The original is untouched.
  expect_identical(p$consume_bytes(8), as.raw(1:8))
})

test_that("a provider built from a temporary owns a copy of it", {
  # Large enough that R allocates the temporary with malloc() and frees it
  # with free(), so a borrowed pointer would be a use after free that ASan
  # (the sanitizer job) reports, and that the refill below makes visible
  # without it.
  n <- 1e5
  p <- fuzzed_data_provider(as.raw(rep(7, n)))
  gc()
  gc()
  refill <- lapply(1:20, function(i) as.raw(rep(9, n)))
  expect_identical(p$consume_bytes(n), as.raw(rep(7, n)))
  rm(refill)
})

# The UTF-8 filter (#63). Valid text must survive it byte for byte, or a
# corpus of real strings is silently rewritten; invalid sequences must go,
# or a harness is handed a string R cannot use.
test_that("random code points through intToUtf8() are kept exactly (#63)", {
  withr::local_seed(63)
  # Every encoded length and each boundary around a length change or the
  # surrogate gap, then random code points from the whole range.
  edges <- c(
    0x01,
    0x7F,
    0x80,
    0x7FF,
    0x800,
    0xD7FF,
    0xE000,
    0xFFFD,
    0xFFFF,
    0x10000,
    0xFFFFF,
    0x100000,
    0x10FFFF
  )
  cps <- sample.int(0x10FFFF, 20000L, replace = TRUE)
  cps <- cps[cps < 0xD800 | cps > 0xDFFF]
  for (k in seq_len(length(cps) %/% 100L)) {
    chunk <- c(sample(edges, 3L), cps[((k - 1L) * 100L + 1L):(k * 100L)])
    text <- intToUtf8(chunk)
    bytes <- charToRaw(text)
    expect_identical(utf8_filter(bytes), bytes)
    expect_identical(decode_string(bytes), enc2utf8(text))
  }
})

test_that("Markus Kuhn's stress file loses exactly its invalid sequences (#63)", {
  path <- test_path("fixtures", "utf8", "UTF-8-test.txt")
  bytes <- readBin(path, "raw", n = file.info(path)$size)
  expect_identical(length(bytes), 22781L)
  expect_false(validUTF8(rawToChar(bytes[bytes != as.raw(0)])))

  kept <- utf8_filter(bytes)
  expect_identical(kept, utf8_reference_filter(bytes))
  expect_true(validUTF8(rawToChar(kept)))

  has <- function(haystack, needle) {
    h <- paste(as.character(haystack), collapse = " ")
    grepl(paste(as.character(needle), collapse = " "), h, fixed = TRUE)
  }
  hex <- function(...) as.raw(c(...))
  # Section 1 and 2: valid text and the boundary code points stay.
  expect_true(has(kept, hex(0xCE, 0xBA, 0xE1, 0xBD, 0xB9, 0xCF, 0x83))) # kosme
  expect_true(has(kept, hex(0xF0, 0x90, 0x80, 0x80))) # U+10000
  expect_true(has(kept, hex(0xF4, 0x8F, 0xBF, 0xBF))) # U+10FFFF
  expect_true(has(kept, hex(0xEF, 0xBF, 0xBD))) # U+FFFD
  # Sections 3 to 5: impossible bytes, overlongs, surrogates and code
  # points past U+10FFFF go.
  for (bad in list(
    hex(0xFE),
    hex(0xFF),
    hex(0xC0, 0xAF), # overlong "/"
    hex(0xE0, 0x80, 0xAF), # overlong "/"
    hex(0xED, 0xA0, 0x80), # U+D800
    hex(0xED, 0xBF, 0xBF), # U+DFFF
    hex(0xF4, 0x90, 0x80, 0x80), # U+110000
    hex(0xF8, 0x88, 0x80, 0x80, 0x80) # five-byte form
  )) {
    expect_true(has(bytes, bad), info = paste(bad, collapse = " "))
    expect_false(has(kept, bad), info = paste(bad, collapse = " "))
  }
})

# #150: the byte-to-value mapping carries a version, recorded in every
# sidecar's `decoding`. It is written twice, once beside the R face and once
# beside the C core that is the mapping, and the two must not drift.
test_that("the provider's version is 1, in R and in the C provider", {
  expect_identical(provider_version, "1")
  expect_identical(.Call(C_zufuzz_fdp_version), 1L)
  expect_identical(provider_version, as.character(.Call(C_zufuzz_fdp_version)))
})
