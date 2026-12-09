# Self harness: parse_sanitizer_log() (#54).
#
# Two oracles. Any text at all parses without an error, to NULL or to a
# report whose fields have their types. And a report built from fuzzed
# fields -- ASan or UBSan grammar, an interceptor frame, package frames,
# R's evaluator frames, a pid and addresses -- parses back to exactly
# those fields: kind, category, location, function, message and top
# frames; and the same report under another pid and other addresses
# fingerprints the same.
library(zufuzz)
here <- dirname(sub(
  "^--file=",
  "",
  grep("^--file=", commandArgs(), value = TRUE)[1]
))
source(file.path(here, "self.R"))

san <- self_copy(c(
  "parse_sanitizer_log",
  "parse_summary",
  "parse_frames",
  "informative_frames",
  "frame_class",
  "split_frame",
  "report_message",
  "parse_sanitizer_log_without_summary",
  "fingerprint_sanitizer"
))

# Names from an alphabet that cannot spell a runtime's or a system path's
# marker (`libasan`, `/bits/`, `/src/main/`): those frames are filtered by
# where they are, and a package frame must never look like one.
ident <- function(fdp, prefix) {
  chars <- c(letters[1:6], 0:9, "_")
  n <- fdp$consume_int_in_range(1, 10)
  paste0(
    prefix,
    paste(chars[fdp$consume_int_list(n, bits = 8) %% 17 + 1], collapse = "")
  )
}

hex <- function(fdp) {
  sprintf("0x%06x%06x", fdp$consume_int(24), fdp$consume_int(24))
}

build_report <- function(fdp, f, pid, addr) {
  frames <- vapply(
    seq_along(f$fns),
    function(i) sprintf("%s %s:%d", f$fns[[i]], f$files[[i]], f$lines[[i]]),
    character(1)
  )
  stack <- c(
    if (f$interceptor) {
      sprintf("__asan_memcpy (/usr/lib/x86_64-linux-gnu/libasan.so.8+%s)", addr)
    },
    frames,
    "R_doDotCall /tmp/R-4.6.1/src/main/dotcode.c:754",
    "Rf_eval /tmp/R-4.6.1/src/main/eval.c:1167"
  )
  stack <- sprintf("    #%d %s in %s", seq_along(stack) - 1L, addr, stack)
  if (identical(f$kind, "asan")) {
    lines <- c(
      "=================================================================",
      sprintf(
        "==%d==ERROR: AddressSanitizer: %s on address %s at pc %s bp %s sp %s",
        pid,
        f$category,
        addr,
        addr,
        addr,
        addr
      ),
      sprintf("READ of size %d at %s thread T0", f$size, addr),
      stack,
      "",
      sprintf(
        "SUMMARY: AddressSanitizer: %s %s in %s",
        f$category,
        f$location,
        f$fns[[1]]
      ),
      sprintf("==%d==ABORTING", pid)
    )
  } else {
    lines <- c(
      sprintf("%s: runtime error: %s", f$location, f$what),
      stack,
      "",
      sprintf(
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior %s ",
        f$location
      )
    )
  }
  c(f$noise, lines)
}

test_one_input <- function(data) {
  fdp <- fuzzed_data_provider(data)

  # Any text: no error, and a report's fields have their types.
  text <- fdp$consume_string(fdp$consume_int_in_range(0, 512))
  r <- san$parse_sanitizer_log(text)
  check(
    is.null(r) ||
      (is.list(r) && is.character(r$kind) && is.character(r$top_frames)),
    "parse_sanitizer_log() returned a malformed report for ",
    deparse(text)
  )

  # A report from fuzzed fields reads back as those fields.
  kind <- if (fdp$consume_bool()) "asan" else "ubsan"
  k <- fdp$consume_int_in_range(1, 7)
  fns <- vapply(seq_len(k), function(i) ident(fdp, "pkg_"), character(1))
  files <- vapply(
    seq_len(k),
    function(i) sprintf("/home/%s/src/%s.c", ident(fdp, "d"), ident(fdp, "f")),
    character(1)
  )
  lines <- fdp$consume_int_list(k, bits = 14) + 1L
  col <- fdp$consume_int_in_range(1, 200)
  f <- list(
    kind = kind,
    category = if (kind == "asan") {
      ident(fdp, "heap-")
    } else {
      "undefined-behavior"
    },
    fns = fns,
    files = files,
    lines = lines,
    location = if (kind == "asan") {
      sprintf("%s:%d", files[[1]], lines[[1]])
    } else {
      sprintf("%s:%d:%d", files[[1]], lines[[1]], col)
    },
    what = sprintf(
      "signed integer overflow: %d + %d",
      fdp$consume_int(16),
      col
    ),
    interceptor = fdp$consume_bool(),
    size = fdp$consume_int_in_range(1, 64),
    noise = rep("R output before the report", fdp$consume_int_in_range(0, 3))
  )
  log <- build_report(fdp, f, fdp$consume_int(16), hex(fdp))
  again <- build_report(fdp, f, fdp$consume_int(16) + 1L, hex(fdp))
  r <- san$parse_sanitizer_log(log)

  want_frames <- utils::head(sprintf("%s %s:%d", fns, files, lines), 5L)
  check(!is.null(r), "no report in ", paste(log, collapse = "\n"))
  check(identical(r$kind, kind), "kind ", r$kind, ", built ", kind)
  check(
    identical(r$category, f$category),
    "category ",
    r$category,
    ", built ",
    f$category
  )
  check(
    identical(r$location, f$location),
    "location ",
    r$location,
    ", built ",
    f$location
  )
  check(
    identical(r$function_name, if (kind == "asan") fns[[1]] else NA_character_),
    "function ",
    r$function_name
  )
  check(
    identical(r$top_frames, want_frames),
    "frames ",
    paste(r$top_frames, collapse = " | "),
    ", built ",
    paste(want_frames, collapse = " | ")
  )
  check(
    identical(
      r$message,
      if (kind == "asan") {
        sub("^.*ERROR:\\s+", "", grep("ERROR:", log, value = TRUE))
      } else {
        sprintf("%s: runtime error: %s", f$location, f$what)
      }
    ),
    "message ",
    r$message
  )
  fp <- san$fingerprint_sanitizer(r)
  fp2 <- san$fingerprint_sanitizer(san$parse_sanitizer_log(again))
  check(
    !is.null(fp) && identical(fp$digest, fp2$digest),
    "the same report under another pid and addresses fingerprints differently"
  )
}

fuzz(test_one_input, quiet = TRUE)
