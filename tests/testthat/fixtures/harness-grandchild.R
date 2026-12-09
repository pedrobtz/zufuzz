# Fixture: starts a grandchild that outlives the harness unless the launcher
# kills the whole tree (#73), writes its pid to ZUFUZZ_TEST_PIDFILE, then
# hangs until something stops it.
lib <- Sys.getenv("ZUFUZZ_TEST_LIB")
if (nzchar(lib)) {
  .libPaths(c(lib, .libPaths()))
}
pidfile <- Sys.getenv("ZUFUZZ_TEST_PIDFILE")
writeLines(as.character(Sys.getpid()), paste0(pidfile, ".harness"))
# processx starts the grandchild in a process group of its own, as a daemon
# or a server would put itself, so killing the harness's group misses it and
# only a tree kill that follows the environment marker can find it.
# An R process rather than /bin/sleep: macOS does not let another process
# read a system binary's environment, which is where the marker lives.
grandchild <- processx::process$new(
  file.path(R.home("bin"), "Rscript"),
  c("--vanilla", "-e", "Sys.sleep(300)"),
  cleanup = FALSE
)
writeLines(as.character(grandchild$get_pid()), pidfile)
Sys.sleep(300)
