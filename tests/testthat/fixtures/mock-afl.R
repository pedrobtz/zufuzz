# Fixture: a mock AFL supervisor, the other side of the fork-server words.
#
#   Rscript mock-afl.R plan.json result.json
#
# Run only as a subprocess of the test process, never inside it: the worker it
# starts forks, and its children end by signal. The plan names a harness, its
# arguments and environment, and a list of steps; the mock starts the harness
# with its control pipe on descriptor 198 and its status pipe on 199, exactly
# as afl-fuzz does, then plays the steps:
#
#   {"op": "send", "hex": "00000000"}   write these bytes to the control pipe
#   {"op": "read", "n": 4}              read up to n bytes of status, or EOF
#   {"op": "sleep", "secs": 0.2}
#   {"op": "close"}                     close the control pipe (supervisor done)
#   {"op": "tempdir"}                   does the worker's tempdir() still exist?
#
# It then drains the status pipe to EOF, waits for the worker, and writes what
# it observed: every chunk read, the worker's exit status and its stderr. The
# record is the oracle; the mock itself decides nothing.

args <- commandArgs(trailingOnly = TRUE)
plan <- jsonlite::read_json(args[[1L]], simplifyVector = FALSE)
result_path <- args[[2L]]

hex_raw <- function(hex) {
  if (!nzchar(hex)) {
    return(raw(0))
  }
  as.raw(strtoi(
    substring(hex, seq(1, nchar(hex), 2), seq(2, nchar(hex), 2)),
    16L
  ))
}
raw_hex <- function(bytes) paste(format(bytes), collapse = "")

# The worker's ends are blocking, as afl-fuzz's are; the mock reads its end
# without blocking so a silent worker becomes a recorded timeout, not a hang.
ctl <- processx::conn_create_pipepair(nonblocking = c(FALSE, FALSE))
st <- processx::conn_create_pipepair(nonblocking = c(TRUE, FALSE))

stderr_path <- tempfile("mock-afl-stderr-")
env <- c(Sys.getenv(), unlist(plan$env))
env <- env[!duplicated(names(env), fromLast = TRUE)]

worker <- processx::process$new(
  "bash",
  c(
    "-c",
    'exec 198<&3 199>&4 3<&- 4<&-; exec "$@"',
    "bash",
    file.path(R.home("bin"), "Rscript"),
    "--vanilla",
    plan$harness,
    unlist(plan$args)
  ),
  connections = list(ctl[[1L]], st[[2L]]),
  poll_connection = FALSE,
  stdin = if (is.null(plan$stdin)) NULL else plan$stdin,
  stdout = stderr_path,
  stderr = "2>&1",
  env = env,
  cleanup = TRUE
)
close(ctl[[1L]])
close(st[[2L]])

read_status <- function(n, timeout) {
  got <- raw(0)
  eof <- FALSE
  deadline <- Sys.time() + timeout
  while (length(got) < n && Sys.time() < deadline) {
    ready <- processx::poll(list(st[[1L]]), 200)[[1L]]
    if (identical(ready, "ready")) {
      chunk <- processx::conn_read_bytes(st[[1L]], n - length(got))
      got <- c(got, chunk)
      if (!length(chunk) && !processx::conn_is_incomplete(st[[1L]])) {
        eof <- TRUE
        break
      }
    } else if (identical(ready, "closed")) {
      eof <- TRUE
      break
    }
  }
  list(hex = raw_hex(got), eof = eof)
}

`%||%` <- function(x, y) if (is.null(x)) y else x
timeout <- plan$timeout %||% 60
reads <- list()
tempdirs <- list()
closed <- FALSE
send_failed <- FALSE

for (step in plan$steps) {
  switch(
    step$op,
    # A worker that already stopped closes its end; record that rather than
    # letting the write fail the mock.
    send = tryCatch(
      processx::conn_write(ctl[[2L]], hex_raw(step$hex)),
      error = function(e) send_failed <<- TRUE
    ),
    read = reads[[length(reads) + 1L]] <- read_status(step$n, timeout),
    sleep = Sys.sleep(step$secs),
    close = {
      close(ctl[[2L]])
      closed <- TRUE
    },
    tempdir = {
      dir <- readLines(plan$env$ZUFUZZ_MOCK_TEMPDIR)
      tempdirs[[length(tempdirs) + 1L]] <- dir.exists(dir)
    }
  )
}
if (!closed) {
  close(ctl[[2L]])
}

# Whatever the worker still writes after the plan, up to EOF.
rest <- read_status(1e6, timeout)

worker$wait(timeout * 1000)
if (worker$is_alive()) {
  worker$kill()
  status <- NA_integer_
} else {
  status <- worker$get_exit_status()
}

jsonlite::write_json(
  list(
    reads = reads,
    rest = rest,
    tempdirs = tempdirs,
    status = status,
    send_failed = send_failed,
    output = paste(readLines(stderr_path, warn = FALSE), collapse = "\n")
  ),
  result_path,
  auto_unbox = TRUE
)
