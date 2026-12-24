# The zutoml comparison's configuration (roadmap Stage 17), declared before
# the runs it governs. bench/zutoml/compare.R and bench/zutoml/analyse.R
# read it, and every result directory's manifest.json records the values it
# ran with.

zutoml_config <- list(
  # Predeclared: every seed is run and reported in every cell.
  seeds = 1:30,

  # The two seed corpora. "toml-test" is Stage 16's, the 745 documents of
  # tools/targets/zutoml/corpus/; its seeds already reach every site of
  # zutoml's R code that the harness can reach (69 of 575, Stage 16), so on
  # it the arms can only tie. "one-seed" is the single document `a = 1`
  # (bench/zutoml/one-seed/), which reaches 46: what each arm discovers
  # from there is the comparison that can tell them apart.
  corpora = c("toml-test", "one-seed"),

  # Equal executions (-runs) and equal wall time (-max_total_time), each a
  # campaign of its own, since coverage at E executions cannot be read off a
  # time-bounded run. 15 000 executions take 44 to 50 s at the guided arm's
  # rate, so neither budget dwarfs the other for that arm.
  budgets = list(execs = 15000, seconds = 60),

  # The guided arm's executions per second in the calibration, targets.yaml
  # run 51596132246 (seed 1, both corpora, both budgets): 290 to 340. The
  # unguided arm ran about 5 500, nearly twenty times as fast: it runs no
  # probe and no comparison hook, only the oracles.
  calibrated_exec_per_sec = list(guided = 310, unguided = 5500),

  # The stated spread a second run must fall within. `reached` (sites) and
  # `a12` are absolute; `exec_per_sec` is relative.
  tolerances = c(reached = 2, exec_per_sec = 0.30, a12 = 0.15),
  absolute = c("reached", "a12")
)
