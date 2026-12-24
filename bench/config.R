# The benchmarks' configuration, declared before the runs it governs
# (roadmap Stage 12): seeds, budgets and the spread a second run must fall
# within. bench/guided.R, bench/engines.R and bench/analyse.R read it, and
# every result directory's manifest.json records the values it ran with.

bench_config <- list(
  # Predeclared: every seed is run and reported, solved or not.
  seeds = 1:30,

  # Guided against unguided, per engine. Every campaign runs for `seconds`
  # of wall time or to its first finding. The equal-attempt verdict is read
  # at `execs` executions from the same run: neither engine's decisions
  # depend on its execution budget, so a run solved at E executions is the
  # run -runs=E (-E E) would have made. A run that stops unsolved short of
  # `execs` has no such verdict and is counted as censored.
  guided = list(
    libfuzzer = list(execs = 200000, seconds = 60),
    # AFL++: 15 000 executions fit in 900 s at the calibrated rate; the
    # calibration's one solve took 8362 executions and 386 s.
    afl = list(execs = 15000, seconds = 900)
  ),

  # The guided arm's median executions per second in the calibration,
  # bench.yaml run 51565394271 (seeds 101:102, outside the predeclared
  # ones, 1200 s per campaign). An execution budget must fit in the wall
  # time at this rate (bench/tests/test-campaign.R), or every unsolved run
  # is censored. Under AFL++ the guided arm runs a tenth as fast as the
  # unguided one (256 exec/s), because each child re-compiles the
  # instrumented closure (#125).
  calibrated_exec_per_sec = list(libfuzzer = 8215, afl = 22),

  # AFL++'s per-input timeout (-t), the same for every campaign and arm.
  # afl-fuzz's own choice is 20 ms, which an R child overruns on nearly
  # every input (bench/lib.R, afl_args()); 1000 ms is afl-fuzz's default
  # ceiling, and nothing a bench harness does takes that long.
  afl_timeout_ms = 1000,

  # Per-execution cost: each harness, under each engine, with and without
  # the target instrumented (`empty` has one arm), for a fixed number of
  # executions with seed 1.
  engines = list(
    harnesses = c("empty", "branchy", "dotcall", "package"),
    execs = list(libfuzzer = 100000, afl = 10000),
    max_len = 64
  ),

  # Sustained-run RSS: the package harness, instrumented, for `seconds`.
  rss = list(seconds = 600),

  # The stated spread. Relative, except `solved` (runs out of 30) and
  # `rss_growth` (MB), which are absolute. `ratio` and `ns_per_unit` are
  # bench/overhead.R's rows.
  tolerances = c(
    solved = 3,
    median_execs = 0.10,
    median_seconds = 0.30,
    exec_per_sec = 0.30,
    rss_growth = 16,
    ratio = 0.20,
    ns_per_unit = 0.30
  ),
  absolute = c("solved", "rss_growth")
)
