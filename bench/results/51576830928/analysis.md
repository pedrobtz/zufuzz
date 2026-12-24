## Guided against unguided

| engine | arm | runs | budget_execs | budget_seconds | solved_execs | solved_seconds | censored_execs | median_execs | median_seconds | exec_per_sec | timeouts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| afl | guided | 30 | 15 000 | 900 | 22 | 23 | 0 | 9 280 | 458 | 21 | 0 |
| afl | unguided | 30 | 15 000 | 900 | 0 | 0 | 0 | > budget | > budget | 294 | 0 |
| libfuzzer | guided | 30 | 200 000 | 60 | 29 | 30 | 0 | 60 800 | 8.2 | 6 990 | NA |
| libfuzzer | unguided | 30 | 200 000 | 60 | 0 | 0 | 0 | > budget | > budget | 34 100 | NA |

| engine | a12_execs | a12_seconds | p_mw_execs | p_mw_seconds | p_fisher_execs | p_fisher_seconds |
| --- | --- | --- | --- | --- | --- | --- |
| afl | 0.867 | 0.883 | 0.00000000851 | 0.00000000293 | 0.000000000414 | 0.0000000000871 |
| libfuzzer | 0.983 | 1 | 0.00000000000229 | 0.000000000000606 | 0.000000000000000262 | 0.00000000000000000846 |

## Per-execution cost

| engine | harness | arm | execs | seconds | exec_per_sec | engine_exec_per_sec | peak_rss_mb |
| --- | --- | --- | --- | --- | --- | --- | --- |
| afl | empty | instrumented | 10 000 | 43.3 | 231 | 244 | 0 |
| afl | branchy | instrumented | 10 000 | 584 | 17.1 | 17.2 | 0 |
| afl | branchy | entry-only | 10 000 | 549 | 18.2 | 18.3 | 0 |
| afl | dotcall | instrumented | 10 000 | 51 | 196 | 205 | 0 |
| afl | dotcall | entry-only | 10 000 | 450 | 22.2 | 22.3 | 0 |
| afl | package | instrumented | 10 000 | 54.6 | 183 | 192 | 0 |
| afl | package | entry-only | 10 000 | 59.8 | 167 | 174 | 0 |
| libfuzzer | empty | instrumented | 100 000 | 3 | 33 400 | 50 000 | 98 |
| libfuzzer | branchy | instrumented | 100 000 | 186 | 536 | 537 | 98 |
| libfuzzer | branchy | entry-only | 100 000 | 3.22 | 31 000 | 33 300 | 99 |
| libfuzzer | dotcall | instrumented | 100 000 | 4.28 | 23 400 | 25 000 | 99 |
| libfuzzer | dotcall | entry-only | 100 000 | 4.03 | 24 800 | 33 300 | 99 |
| libfuzzer | package | instrumented | 100 000 | 15.4 | 6 490 | 6 670 | 107 |
| libfuzzer | package | entry-only | 100 000 | 5.91 | 16 900 | 20 000 | 100 |

## Sustained-run RSS (MB)

| engine | samples | seconds | first | at_60s | last | peak | growth |
| --- | --- | --- | --- | --- | --- | --- | --- |
| afl | 60 | 602 | 75.1 | 75.1 | 75.1 | 75.1 | 0 |
| libfuzzer | 60 | 601 | 109 | 109 | 110 | 110 | 0.83 |
