# Run-once inputs that never return (#205) or that end the R process (#208).
#
# The child writes the input it is about to run to `inflight-<pid>-<n>` in
# its artifact directory and removes it when the input returns. fuzz_file()
# watches that file: one that outlives the per-input `timeout` is a hang,
# and one left behind by a child that ended on its own is a death. Either
# becomes an artifact holding exactly that input, and the batch resumes
# after it in a fresh child. The oracle throughout is the fixture: it hangs
# or dies on the input beginning with "zf", and only on that one.
#
# These run on Windows too: processx kills a child there as everywhere, and
# pskill() terminates the process. Only the signal a replay reads is
# Unix-only, and that one expectation says so.

test_that("#205: a hanging input is stopped at the timeout, and the batch goes on", {
  skip_without_install()
  hang <- charToRaw("zf-hangs")
  corpus <- corpus_with(charToRaw("fine"), hang, charToRaw("boom"))
  out <- tempfile("zufuzz-hang-")
  result <- fuzz_file(
    harness("harness-hang.R"),
    corpus = corpus,
    timeout = 2,
    time_limit = 120,
    artifact_dir = out,
    quiet = TRUE
  )

  expect_identical(result$stop_reason, "finding")
  # Stopped at the timeout, not at the time limit.
  expect_false(result$timed_out)
  expect_lt(result$elapsed, 60)

  kinds <- vapply(result$findings, `[[`, "", "kind")
  expect_setequal(kinds, c("timeout", "crash"))
  hung <- result$findings[[which(kinds == "timeout")]]
  expect_identical(
    basename(hung$artifact),
    paste0("timeout-", bytes_digest(hang))
  )
  expect_identical(read_input(hung$artifact), hang)
  expect_identical(hung$sidecar$kind, "timeout")
  expect_identical(hung$sidecar$engine, "none")
  expect_identical(hung$sidecar$sha1, bytes_digest(hang))
  expect_identical(hung$fingerprint, fingerprint_timeout()$digest)
  expect_identical(as.numeric(hung$sidecar$extra$timeout), 2)
  expect_identical(sidecar_missing_fields(hung$sidecar), character(0))

  # The input after the hang ran: its R error is the other finding.
  after <- result$findings[[which(kinds == "crash")]]
  expect_identical(read_input(after$artifact), charToRaw("boom"))
  expect_false(is.na(after$fingerprint))

  # Nothing in flight is left behind.
  expect_length(list.files(out, pattern = "^inflight-"), 0L)

  # The artifact reproduces: a replay under the recorded timeout hangs again
  # and confirms the recorded fingerprint.
  again <- replay(harness("harness-hang.R"), hung$artifact)
  expect_identical(again$outcome, "timeout")
  expect_true(again$confirmed)
})

test_that("#205: two hanging inputs are two artifacts with one fingerprint", {
  skip_without_install()
  corpus <- corpus_with(charToRaw("zf-one"), charToRaw("zf-two"))
  result <- fuzz_file(
    harness("harness-hang.R"),
    corpus = corpus,
    timeout = 1,
    time_limit = 120,
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "finding")
  expect_length(result$findings, 2L)
  expect_identical(
    vapply(result$findings, `[[`, "", "kind"),
    c("timeout", "timeout")
  )
  # A timeout says nothing about where the input hung, so its fingerprint is
  # the kind alone.
  expect_identical(
    unique(vapply(result$findings, `[[`, "", "fingerprint")),
    fingerprint_timeout()$digest
  )
})

test_that("#205: the per-input timeout is in seconds and validated", {
  for (bad in list(0, -1, NA, "fast", c(1, 2))) {
    expect_error(
      fuzz_file(
        harness("harness-ok.R"),
        engine = "none",
        timeout = bad,
        quiet = TRUE
      ),
      class = "zufuzz_bad_argument"
    )
  }
})

test_that("#205: the time limit still ends a run as budget, with nothing in flight kept", {
  skip_without_install()
  out <- tempfile("zufuzz-hang-")
  result <- fuzz_file(
    harness("harness-hang.R"),
    corpus = corpus_with(charToRaw("zf-hangs")),
    timeout = 60,
    time_limit = 2,
    artifact_dir = out,
    quiet = TRUE
  )
  expect_identical(result$stop_reason, "budget")
  expect_true(result$timed_out)
  expect_length(result$findings, 0L)
  expect_length(list.files(out, all.files = TRUE, no.. = TRUE), 0L)
})

test_that("#208: an input that kills R leaves a crash artifact, and the batch goes on", {
  skip_without_install()
  fatal <- charToRaw("zf-kills")
  corpus <- corpus_with(charToRaw("fine"), fatal, charToRaw("boom"))
  out <- tempfile("zufuzz-kill-")
  result <- fuzz_file(
    harness("harness-kill.R"),
    corpus = corpus,
    timeout = 30,
    artifact_dir = out,
    quiet = TRUE
  )

  expect_identical(result$stop_reason, "finding")
  expect_length(result$findings, 2L)
  names <- vapply(result$findings, function(f) basename(f$artifact), "")
  died <- result$findings[[which(
    names == paste0("crash-", bytes_digest(fatal))
  )]]
  expect_identical(read_input(died$artifact), fatal)
  expect_identical(died$kind, "crash")
  expect_identical(died$sidecar$engine, "none")
  expect_identical(died$sidecar$sha1, bytes_digest(fatal))
  # A death, not the fixture's "pskill() did not end this process" error.
  expect_null(died$sidecar$condition)
  expect_identical(sidecar_missing_fields(died$sidecar), character(0))

  # The input after the death ran in a fresh child: its R error is the
  # other finding.
  after <- result$findings[[which(names != basename(died$artifact))]]
  expect_identical(read_input(after$artifact), charToRaw("boom"))
  expect_false(is.na(after$fingerprint))
  expect_length(list.files(out, pattern = "^inflight-"), 0L)

  # The artifact reproduces: a replay dies again.
  again <- replay(harness("harness-kill.R"), died$artifact)
  if (.Platform$OS.type == "windows") {
    # No signals on Windows: a terminated process has an exit code, which
    # replay() cannot tell from a harness that failed to load.
    expect_false(identical(again$status, 0L))
  } else {
    expect_identical(again$outcome, "signal")
    expect_identical(again$native$signal_name, "SIGKILL")
    expect_identical(died$sidecar$sanitizer$signal_name, "SIGKILL")
  }
})

test_that("#208: a run started without fuzz_file() leaves the input that killed it", {
  skip_without_install()
  fatal <- charToRaw("zf-kills")
  out <- tempfile("zufuzz-kill-")
  input <- write_input(fatal, tempfile("zufuzz-in-"), "seed")
  run <- run_harness(harness("harness-kill.R"), input, out)
  expect_false(identical(run$status, 0L))
  left <- list.files(out, pattern = "^inflight-[0-9]+-1$", full.names = TRUE)
  expect_length(left, 1L)
  expect_identical(read_input(left), fatal)
})

test_that("#208: run-once holds each input in flight while it runs, and only then", {
  out <- tempfile("zufuzz-inflight-")
  corpus <- corpus_with(charToRaw("first"), charToRaw("second"))
  seen <- list()
  target <- function(data) {
    held <- list.files(out, pattern = "^inflight-", full.names = TRUE)
    seen[[length(seen) + 1L]] <<- list(
      names = basename(held),
      bytes = lapply(held, read_input),
      data = data
    )
  }
  fuzz(target, args = corpus, engine = "none", artifact_dir = out, quiet = TRUE)

  expect_length(seen, 2L)
  for (i in seq_along(seen)) {
    expect_identical(
      seen[[i]]$names,
      sprintf("inflight-%d-%d", Sys.getpid(), i)
    )
    expect_identical(seen[[i]]$bytes, list(seen[[i]]$data))
  }
  # Nothing left, and no directory the run created only to hold them.
  expect_false(dir.exists(out))
})

test_that("#208: an error in before_each leaves nothing in flight", {
  out <- tempfile("zufuzz-inflight-")
  dir.create(out)
  expect_error(
    fuzz(
      function(data) NULL,
      args = corpus_with(charToRaw("x")),
      engine = "none",
      before_each = function() stop("before_each fails"),
      artifact_dir = out,
      quiet = TRUE
    ),
    "before_each fails"
  )
  expect_length(list.files(out, all.files = TRUE, no.. = TRUE), 0L)
})

test_that("#208: a resumed child skips the inputs already run", {
  out <- tempfile("zufuzz-inflight-")
  corpus <- corpus_with(charToRaw("a"), charToRaw("b"), charToRaw("c"))
  ran <- list()
  withr::local_envvar(ZUFUZZ_RESUME_AFTER = "2")
  res <- fuzz(
    function(data) ran[[length(ran) + 1L]] <<- data,
    args = corpus,
    engine = "none",
    artifact_dir = out,
    quiet = TRUE
  )
  expect_identical(ran, list(charToRaw("c")))
  expect_identical(res$inputs, 1L)
})
