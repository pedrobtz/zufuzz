# Stage 4: the record written beside an artifact.

test_that("artifact names follow libFuzzer's convention", {
  bytes <- as.raw(c(0x7a, 0x66))
  expect_match(artifact_name(bytes), "^crash-[0-9a-f]{40}$")
  expect_match(artifact_name(bytes, "timeout"), "^timeout-[0-9a-f]{40}$")
  # Same bytes, same name, on every engine and every platform.
  expect_identical(artifact_name(bytes), artifact_name(as.raw(c(0x7a, 0x66))))
  expect_false(identical(artifact_name(bytes), artifact_name(as.raw(0x7a))))
})

test_that("a sidecar has every field a reader is entitled to", {
  bytes <- as.raw(1:4)
  fp <- fingerprint_condition(tryCatch(stop("x"), error = function(e) e))
  sc <- new_sidecar(bytes, "crash", fingerprint = fp)

  expect_identical(sidecar_missing_fields(sc), character(0))
  expect_identical(sc$sha1, bytes_digest(bytes))
  expect_identical(sc$length, 4L)
  expect_identical(sc$fingerprint, fp$digest)
  expect_identical(sc$condition$message, "x")
})

test_that("a sidecar names the artifact that is actually on disk", {
  dir <- tempfile("zufuzz-sc-")
  bytes <- as.raw(c(9, 8, 7))
  sc <- new_sidecar(bytes, "crash")
  path <- write_artifact(bytes, sc, dir)

  expect_true(file.exists(path))
  expect_identical(basename(path), sc$artifact)
  expect_identical(readBin(path, "raw", 10L), bytes)

  round_tripped <- read_sidecar(path)
  expect_identical(round_tripped$sha1, sc$sha1)
  expect_identical(sidecar_missing_fields(round_tripped), character(0))
})

# A corpus gets committed, attached to issues and shared. Process environments
# hold credentials. This is the one field that must never be captured.
test_that("no environment variable reaches the sidecar", {
  marker <- "zufuzz-secret-value-do-not-record"
  old <- Sys.getenv("ZUFUZZ_TEST_SECRET", unset = NA)
  Sys.setenv(ZUFUZZ_TEST_SECRET = marker)
  on.exit(
    if (is.na(old)) {
      Sys.unsetenv("ZUFUZZ_TEST_SECRET")
    } else {
      Sys.setenv(ZUFUZZ_TEST_SECRET = old)
    },
    add = TRUE
  )

  dir <- tempfile("zufuzz-sc-")
  bytes <- as.raw(1)
  path <- write_artifact(bytes, new_sidecar(bytes, "crash"), dir)

  json <- paste(readLines(paste0(path, ".json"), warn = FALSE), collapse = "\n")
  expect_false(grepl(marker, json, fixed = TRUE))
  expect_false(grepl("ZUFUZZ_TEST_SECRET", json, fixed = TRUE))
})

test_that("the sidecar records enough to explain a non-reproduction", {
  env <- capture_environment()
  expect_true(nzchar(env$r_version))
  expect_true(nzchar(env$platform))
  expect_true(length(env$lib_paths) >= 1L)
  expect_true("zufuzz" %in% names(env$packages))
})

test_that("environment mismatches are reported, never fatal", {
  recorded <- capture_environment()
  expect_identical(environment_mismatches(recorded), character(0))

  recorded$r_version <- "0.1"
  recorded$packages$zufuzz <- "0.0.0.1"
  notes <- environment_mismatches(recorded)

  # A finding from a different R build is still worth looking at, so this
  # reports rather than refuses.
  expect_true(any(grepl("^r_version:", notes)))
  expect_true(any(grepl("^package zufuzz:", notes)))
  expect_identical(environment_mismatches(NULL), character(0))
})

# #150: what the bytes meant when the finding was made. A change to the
# provider or the generator makes an old artifact a different input, and
# without this a replay could only say that the package version differs.
test_that("a sidecar is schema 4 and records the decoding versions", {
  sc <- new_sidecar(as.raw(1:3), "crash")
  expect_identical(sc$schema, "4")
  expect_identical(sc$decoding, list(provider = "1", generator = "1"))
  expect_identical(sc$decoding$provider, provider_version)
  expect_identical(sc$decoding$generator, generator_version)
  expect_true("decoding" %in% sidecar_required_fields)

  path <- write_artifact(as.raw(1:3), sc, withr::local_tempdir())
  json <- jsonlite::read_json(paste0(path, ".json"))
  expect_identical(json$schema, "4")
  expect_identical(json$decoding, list(provider = "1", generator = "1"))
})

test_that("a decoding mismatch is a note, never a refusal", {
  same <- list(provider = provider_version, generator = generator_version)
  expect_identical(decoding_mismatches(same), character(0))
  # A sidecar from before schema 4 records nothing to compare.
  expect_identical(decoding_mismatches(NULL), character(0))

  expect_identical(
    decoding_mismatches(list(provider = "0", generator = generator_version)),
    sprintf(
      "decoding provider: recorded 0, now %s; the bytes may not mean what they meant",
      provider_version
    )
  )
  notes <- decoding_mismatches(list(provider = "0", generator = "7"))
  expect_length(notes, 2L)
  expect_match(notes[[1L]], "^decoding provider: recorded 0, now 1;")
  expect_match(notes[[2L]], "^decoding generator: recorded 7, now 1;")
  # Half a record compares the half there is.
  expect_length(decoding_mismatches(list(generator = "7")), 1L)
})

test_that("a sidecar written without a fingerprint is still well formed", {
  # Native crashes and timeouts have no R condition to fingerprint; the
  # sidecar still has to be readable.
  bytes <- as.raw(1)
  sc <- new_sidecar(bytes, "timeout")
  expect_identical(sidecar_missing_fields(sc), character(0))
  expect_null(sc$fingerprint)

  dir <- tempfile("zufuzz-sc-")
  path <- write_artifact(bytes, sc, dir)
  expect_identical(read_sidecar(path)$kind, "timeout")
})

test_that("the environment capture survives an empty package list", {
  # order(NULL) errors, and a zero-length named vector has NULL names.
  expect_silent(capture_environment())
  expect_true(is.list(capture_environment()$packages))
})

test_that("every sidecar field reads back as the finding wrote it", {
  withr::defer(clean_slate())
  f <- function(data) if (length(data) > 2L) stop("long input") else NULL
  instrument("f")
  outcome <- invoke_target(f, as.raw(1:4))
  bytes <- as.raw(1:4)
  harness <- withr::local_tempfile(fileext = ".R", lines = "# a harness")
  sc <- new_sidecar(
    bytes,
    "crash",
    fingerprint = outcome$fingerprint,
    traceback = outcome$traceback,
    harness = harness,
    rng_seed = 7L,
    engine = "none"
  )
  path <- write_artifact(bytes, sc, withr::local_tempdir())
  back <- jsonlite::read_json(paste0(path, ".json"), simplifyVector = TRUE)

  expect_setequal(names(back), names(sc))
  for (field in names(sc)) {
    expect_identical(back[[field]], sc[[field]], info = field)
  }
  # And what was written is the finding, not a re-encoding of it.
  expect_identical(back$kind, "crash")
  expect_identical(back$sha1, digest::digest(bytes, "sha1", serialize = FALSE))
  expect_identical(back$length, 4L)
  expect_identical(back$engine, "none")
  expect_identical(back$fingerprint, outcome$fingerprint$digest)
  expect_identical(back$condition$classes, class(outcome$condition))
  expect_identical(back$condition$message, "long input")
  expect_identical(back$condition$call, outcome$fingerprint$call)
  expect_identical(back$condition$site, "stop(\"long input\")")
  expect_identical(back$traceback, outcome$traceback)
  expect_identical(back$harness$path, harness)
  expect_identical(back$rng_seed, 7L)
  expect_identical(back$instrumentation$functions, 1L)
  expect_identical(back$instrumentation$sites, instrumentation_report()$n_sites)
  expect_identical(back$environment$r_version, capture_environment()$r_version)
})

test_that("a sidecar with nothing optional reads back the same", {
  bytes <- raw(0)
  sc <- new_sidecar(bytes, "timeout")
  path <- write_artifact(bytes, sc, withr::local_tempdir())
  back <- read_sidecar(path)
  for (field in names(sc)) {
    expect_identical(back[[field]], sc[[field]], info = field)
  }
})

# #59: the name is SHA-1 of the input bytes, a format other tools read
# (libFuzzer, afl-cmin, anyone who greps a corpus). Checked against FIPS
# 180-4's own example vectors and against sha1sum over the file written,
# never against digest, which is the code that wrote it.
test_that("artifact names are FIPS 180-4 SHA-1 of the bytes (#59)", {
  vectors <- list(
    list(bytes = raw(0), sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    list(
      bytes = charToRaw("abc"),
      sha1 = "a9993e364706816aba3e25717850c26c9cd0d89d"
    ),
    list(
      bytes = charToRaw(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
      ),
      sha1 = "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    ),
    list(
      bytes = charToRaw(strrep("a", 1e6)),
      sha1 = "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    )
  )
  for (v in vectors) {
    expect_identical(artifact_name(v$bytes), paste0("crash-", v$sha1))
    expect_identical(
      artifact_name(v$bytes, "timeout"),
      paste0("timeout-", v$sha1)
    )
  }
})

test_that("a written artifact's name is sha1sum of its contents (#59)", {
  sha1sum <- Sys.which(c("sha1sum", "shasum"))
  sha1sum <- sha1sum[nzchar(sha1sum)]
  skip_if(!length(sha1sum), "neither sha1sum nor shasum is on PATH")
  # Every byte value, and a NUL and a newline at the end, where text-mode
  # handling would change what reaches the disk.
  bytes <- as.raw(c(0:255, 0x00, 0x0a))
  path <- write_artifact(
    bytes,
    new_sidecar(bytes, "crash"),
    withr::local_tempdir()
  )

  # The file on stdin: GNU sha1sum escapes a name holding a backslash, as
  # every Windows path does, by putting a backslash before the hash.
  out <- system2(sha1sum[[1]], stdin = path, stdout = TRUE)
  expect_identical(basename(path), paste0("crash-", sub("\\s.*$", "", out)))
  expect_identical(readBin(path, "raw", 1000L), bytes)
})
