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
