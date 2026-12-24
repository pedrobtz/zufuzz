# System V shared-memory segments for the attach tests, made the way afl-fuzz
# makes them (shmget, IPC_PRIVATE, 0600). R has no binding for shmget(), so
# perl's core IPC::SysV does it; tests skip where perl or SysV is missing.
# The segment is removed when the calling test ends.

skip_without_shm_segments <- function() {
  skip_on_os("windows")
  skip_if_not(isTRUE(.Call(C_zufuzz_afl_supported)), "no shared memory")
  skip_if_not(nzchar(Sys.which("perl")), "no perl to create a segment")
}

local_shm_segment <- function(size, env = parent.frame()) {
  counter_thaw()
  counter_alloc(0)
  id <- system2(
    "perl",
    c(
      "-MIPC::SysV=IPC_PRIVATE,IPC_CREAT,S_IRUSR,S_IWUSR",
      "-e",
      shQuote(sprintf(
        "my $id = shmget(IPC_PRIVATE, %.0f, S_IRUSR|S_IWUSR|IPC_CREAT); defined $id or exit 1; print $id",
        size
      ))
    ),
    stdout = TRUE,
    stderr = FALSE
  )
  if (!length(id) || !nzchar(id[[1L]])) {
    skip("could not create a System V segment")
  }
  id <- id[[1L]]
  withr::defer(
    {
      .Call(C_zufuzz_afl_detach)
      counter_thaw()
      system2(
        "perl",
        c(
          "-MIPC::SysV=IPC_RMID",
          "-e",
          shQuote(sprintf("shmctl(%s, IPC_RMID, 0)", id))
        )
      )
    },
    envir = env
  )
  id
}

# Mappings of one SysV segment in this process, from /proc/self/maps (Linux):
# the inode column of a SysV mapping is the segment id.
sysv_mappings <- function(id) {
  maps <- readLines("/proc/self/maps")
  fields <- strsplit(trimws(maps), "[[:space:]]+")
  sum(vapply(
    fields,
    function(f) {
      length(f) >= 6L && f[[5L]] == id && grepl("SYSV", f[[6L]], fixed = TRUE)
    },
    logical(1)
  ))
}

# -- the edge map against afl-showmap (#56) ---------------------------------

# AFL's edge map for one run, from the order its sites ran in, by AFL's own
# formula (AFL's technical_details.txt, python-afl): map[cur ^ prev]++, then
# prev = cur >> 1, with prev 0 at the start of each child and the index
# taken modulo the map size. A named integer vector, index to count.
afl_edge_map <- function(ids, map_size = 65536L) {
  prev <- 0L
  idx <- integer(length(ids))
  for (k in seq_along(ids)) {
    idx[[k]] <- bitwAnd(bitwXor(ids[[k]], prev), map_size - 1L)
    prev <- bitwShiftR(ids[[k]], 1L)
  }
  counts <- table(idx)
  stats::setNames(as.integer(counts), names(counts))
}

# What afl-showmap prints for a map: every entry but one as it is. AFL++'s
# own instrumentation sets map[0] in every run as a sign of life, so
# afl-showmap takes one off it before printing (afl-showmap.c,
# `trace_bits[0] -= 1`), and an entry left at 0 is not printed.
afl_showmap_view <- function(map) {
  if ("0" %in% names(map)) {
    map[["0"]] <- map[["0"]] - 1L
  }
  map[map > 0L]
}

# afl-showmap -r output, one "index:count" line per entry the map holds, as
# the same named integer vector.
read_showmap <- function(path) {
  parts <- strsplit(readLines(path), ":", fixed = TRUE)
  idx <- vapply(parts, function(p) as.integer(p[[1L]]), 0L)
  counts <- vapply(parts, function(p) as.integer(p[[2L]]), 0L)
  o <- order(idx)
  stats::setNames(counts[o], as.character(idx[o]))
}

# The sites one input reaches, from the counters' own report of a run-once
# pass (coverage_out), as a data frame of id and hits.
reached_sites <- function(harness, bytes) {
  coverage <- tempfile("showmap-coverage-", fileext = ".json")
  input <- write_input(bytes, tempfile("showmap-once-"))
  run_harness(
    harness,
    input,
    tempfile("showmap-art-"),
    ZUFUZZ_TEST_COVERAGE = coverage
  )
  sites <- jsonlite::fromJSON(coverage)$sites
  sites[sites$hits > 0L, c("id", "hits")]
}

# afl-showmap over a directory of inputs, in raw-count mode: the map AFL read
# back for each input, and the shared-memory id it handed the target.
run_showmap <- function(showmap, harness, inputs) {
  in_dir <- tempfile("showmap-in-")
  out_dir <- tempfile("showmap-out-")
  dir.create(in_dir)
  for (name in names(inputs)) {
    writeBin(inputs[[name]], file.path(in_dir, name))
  }
  record <- tempfile("showmap-shm-")
  run <- processx::run(
    showmap,
    c(
      "-r",
      "-i",
      in_dir,
      "-o",
      out_dir,
      "--",
      rscript_bin(),
      "--vanilla",
      normalizePath(harness)
    ),
    env = child_env(
      AFL_SKIP_BIN_CHECK = "1",
      AFL_NO_UI = "1",
      R_NO_SEGV_HANDLER = "1",
      ZUFUZZ_TEST_SHM_RECORD = record
    ),
    error_on_status = FALSE,
    timeout = 300
  )
  maps <- lapply(names(inputs), function(name) {
    path <- file.path(out_dir, name)
    if (file.exists(path)) read_showmap(path) else NULL
  })
  list(
    run = run,
    maps = stats::setNames(maps, names(inputs)),
    shm_id = if (file.exists(record)) readLines(record) else NA_character_
  )
}

# afl-showmap built with POSIX shared memory (AFL++'s USEMMAP, the macOS
# default), which tools/ci/install-afl-engine.sh builds for the afl-engine
# job and names in ZUFUZZ_AFL_SHOWMAP_POSIX. Unset: skip. Set and missing:
# the leg that asked for it did not get it, which is a failure.
posix_showmap <- function() {
  path <- Sys.getenv("ZUFUZZ_AFL_SHOWMAP_POSIX")
  skip_if_not(
    nzchar(path),
    "no afl-showmap built with POSIX shared memory (ZUFUZZ_AFL_SHOWMAP_POSIX)"
  )
  if (!file.exists(path)) {
    stop("ZUFUZZ_AFL_SHOWMAP_POSIX names ", path, ", which does not exist")
  }
  path
}
