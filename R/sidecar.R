# The JSON record written next to an artifact.
#
# An artifact is bytes; the sidecar is everything needed to decide what those
# bytes mean and whether the finding still stands. Design section 8 is the
# schema.
#
# One rule with teeth: environment variables are never captured. A fuzzing
# corpus gets committed, attached to issues and shared, and process
# environments hold credentials.

# Schema 4 (#150) adds `decoding`, the provider and generator versions the
# artifact's bytes were read under.
sidecar_schema_version <- "4"

#' SHA-1 of raw bytes, matching libFuzzer's artifact naming
#'
#' @noRd
bytes_digest <- function(bytes) {
  digest::digest(bytes, algo = "sha1", serialize = FALSE)
}

#' The artifact file name for some input
#'
#' `crash-<sha1>` is libFuzzer's convention, kept on every engine so that a
#' corpus and its findings mean the same thing wherever they were produced.
#'
#' @noRd
artifact_name <- function(bytes, kind = "crash") {
  paste0(kind, "-", bytes_digest(bytes))
}

# Versions and library paths, because "it does not reproduce" is usually one
# of these. Deliberately excluded: Sys.getenv(), which is where secrets live.
capture_environment <- function() {
  loaded <- loadedNamespaces()
  versions <- vapply(
    loaded,
    function(p) {
      tryCatch(as.character(utils::packageVersion(p)), error = function(e) {
        NA_character_
      })
    },
    character(1)
  )
  list(
    r_version = paste(R.version$major, R.version$minor, sep = "."),
    platform = R.version$platform,
    os = Sys.info()[["sysname"]],
    locale = Sys.getlocale("LC_CTYPE"),
    lib_paths = .libPaths(),
    # order(NULL) errors, and a named vector of length zero has NULL names.
    packages = if (length(versions)) {
      as.list(versions[order(names(versions))])
    } else {
      list()
    }
  )
}

#' Build a sidecar record
#'
#' @noRd
new_sidecar <- function(
  bytes,
  kind,
  fingerprint = NULL,
  traceback = character(0),
  harness = NA_character_,
  rng_seed = NULL,
  engine = "none",
  extra = list(),
  sanitizer = NULL
) {
  report <- instrumentation_report()
  # JSON has no typed NA and no empty-vector type, so a field holding either
  # came back as something else: NA_integer_ as the string "NA", NA as null,
  # character(0) as an empty list (#60). An absent value is written as null
  # and read back as NULL, so every field reads back as it was written.
  absent_na <- function(x) if (length(x) == 1L && is.na(x)) NULL else x
  list(
    schema = sidecar_schema_version,
    kind = kind,
    artifact = artifact_name(bytes, kind),
    sha1 = bytes_digest(bytes),
    length = length(bytes),
    created = format(Sys.time(), "%Y-%m-%dT%H:%M:%S%z"),
    engine = engine,
    fingerprint = if (is.null(fingerprint)) NULL else fingerprint$digest,
    condition = if (is.null(fingerprint)) {
      NULL
    } else {
      list(
        classes = fingerprint$classes,
        message = fingerprint$message,
        call = fingerprint$call,
        site = fingerprint$site
      )
    },
    traceback = if (length(traceback)) as.character(traceback),
    harness = list(
      path = absent_na(harness),
      digest = if (is.na(harness) || !file.exists(harness)) {
        NULL
      } else {
        digest::digest(file = harness, algo = "sha1")
      }
    ),
    instrumentation = list(
      version = report$version,
      digest = absent_na(report$digest),
      sites = report$n_sites,
      functions = report$n_functions,
      jit = absent_na(report$jit)
    ),
    rng_seed = rng_seed,
    # What these bytes meant (schema 4, #150): a change to either version
    # can make the same artifact a different input.
    decoding = list(provider = provider_version, generator = generator_version),
    environment = capture_environment(),
    # A native finding's report, read from the log of the process that died
    # (schema 3, design section 8); null for an R error.
    sanitizer = sanitizer,
    extra = extra
  )
}

#' Write an artifact and its sidecar
#'
#' @return The artifact path, invisibly.
#' @noRd
write_artifact <- function(bytes, sidecar, dir) {
  dir.create(dir, recursive = TRUE, showWarnings = FALSE)
  path <- file.path(dir, sidecar$artifact)
  writeBin(bytes, path)
  # auto_unbox so a scalar reads as a scalar rather than a one-element array;
  # null so an absent fingerprint is null rather than missing, which keeps the
  # shape stable for anything reading it.
  jsonlite::write_json(
    sidecar,
    paste0(path, ".json"),
    auto_unbox = TRUE,
    null = "null",
    pretty = TRUE
  )
  invisible(path)
}

#' @noRd
read_sidecar <- function(artifact_path) {
  json <- paste0(artifact_path, ".json")
  if (!file.exists(json)) {
    return(NULL)
  }
  jsonlite::read_json(json, simplifyVector = TRUE)
}

# The fields anything reading a sidecar is entitled to find. Checked in tests
# rather than asserted at write time: a sidecar is written on a failure path,
# and refusing to record a finding because a field is missing would lose the
# finding.
sidecar_required_fields <- c(
  "schema",
  "kind",
  "artifact",
  "sha1",
  "length",
  "created",
  "engine",
  "traceback",
  "harness",
  "instrumentation",
  "decoding",
  "environment"
)

#' @noRd
sidecar_missing_fields <- function(sidecar) {
  setdiff(sidecar_required_fields, names(sidecar))
}

# Differences that explain "it did not reproduce". Reported, never fatal:
# a finding from a different R build is still worth looking at.
#' @noRd
environment_mismatches <- function(recorded, current = capture_environment()) {
  if (is.null(recorded)) {
    return(character(0))
  }
  out <- character(0)
  # The locale too: it decides how messages are translated and how strings
  # are written, so a finding that fails to replay across two can say why.
  for (field in c("r_version", "platform", "os", "locale")) {
    was <- recorded[[field]]
    now <- current[[field]]
    if (!is.null(was) && !identical(as.character(was), as.character(now))) {
      out <- c(out, sprintf("%s: recorded %s, now %s", field, was, now))
    }
  }
  recorded_pkgs <- recorded$packages
  if (length(recorded_pkgs)) {
    shared <- intersect(names(recorded_pkgs), names(current$packages))
    for (p in shared) {
      was <- as.character(recorded_pkgs[[p]])
      now <- as.character(current$packages[[p]])
      if (!identical(was, now)) {
        out <- c(out, sprintf("package %s: recorded %s, now %s", p, was, now))
      }
    }
  }
  out
}

# A provider or generator other than the one that wrote the sidecar (#150).
# The same bytes may then be a different input, so a finding that replays as
# `normal` may only have moved. Reported, never fatal, like the environment:
# the bytes are still worth looking at. A sidecar before schema 4 records
# none, and gives no note.
#' @noRd
decoding_mismatches <- function(
  recorded,
  current = list(provider = provider_version, generator = generator_version)
) {
  out <- character(0)
  for (field in c("provider", "generator")) {
    was <- recorded[[field]]
    now <- current[[field]]
    if (!is.null(was) && !identical(as.character(was), as.character(now))) {
      out <- c(
        out,
        sprintf(
          "decoding %s: recorded %s, now %s; the bytes may not mean what they meant",
          field,
          was,
          now
        )
      )
    }
  }
  out
}
