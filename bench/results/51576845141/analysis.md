## Guided against unguided

| engine | arm | runs | budget_execs | budget_seconds | solved_execs | solved_seconds | censored_execs | median_execs | median_seconds | exec_per_sec | timeouts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| afl | guided | 30 | 15 000 | 900 | 21 | 25 | 0 | 9 280 | 396 | 23.7 | 0 |
| afl | unguided | 30 | 15 000 | 900 | 0 | 0 | 0 | > budget | > budget | 281 | 0 |
| libfuzzer | guided | 30 | 200 000 | 60 | 29 | 30 | 0 | 60 800 | 7.2 | 7 120 | NA |
| libfuzzer | unguided | 30 | 200 000 | 60 | 0 | 0 | 0 | > budget | > budget | 35 700 | NA |

| engine | a12_execs | a12_seconds | p_mw_execs | p_mw_seconds | p_fisher_execs | p_fisher_seconds |
| --- | --- | --- | --- | --- | --- | --- |
| afl | 0.85 | 0.917 | 0.0000000239 | 0.000000000312 | 0.00000000179 | 0.00000000000274 |
| libfuzzer | 0.983 | 1 | 0.00000000000229 | 0.000000000000606 | 0.000000000000000262 | 0.00000000000000000846 |

## Per-execution cost

| engine | harness | arm | execs | seconds | exec_per_sec | engine_exec_per_sec | peak_rss_mb |
| --- | --- | --- | --- | --- | --- | --- | --- |
| afl | empty | instrumented | 10 000 | 27 | 370 | 403 | 0 |
| afl | branchy | instrumented | 10 000 | 502 | 19.9 | 20 | 0 |
| afl | branchy | entry-only | 10 000 | 446 | 22.4 | 22.6 | 0 |
| afl | dotcall | instrumented | 10 000 | 34.5 | 290 | 309 | 0 |
| afl | dotcall | entry-only | 10 000 | 394 | 25.4 | 25.6 | 0 |
| afl | package | instrumented | 10 000 | 38.6 | 259 | 276 | 0 |
| afl | package | entry-only | 10 000 | 41.7 | 240 | 253 | 0 |
| libfuzzer | empty | instrumented | 100 000 | 1.88 | 53 200 | 100 000 | 98 |
| libfuzzer | branchy | instrumented | 100 000 | 113 | 885 | 892 | 98 |
| libfuzzer | branchy | entry-only | 100 000 | 2.05 | 48 700 | 100 000 | 98 |
| libfuzzer | dotcall | instrumented | 100 000 | 2.58 | 38 700 | 50 000 | 99 |
| libfuzzer | dotcall | entry-only | 100 000 | 2.53 | 39 600 | 50 000 | 100 |
| libfuzzer | package | instrumented | 100 000 | 9.9 | 10 100 | 11 100 | 107 |
| libfuzzer | package | entry-only | 100 000 | 3.65 | 27 400 | 33 300 | 100 |

## Sustained-run RSS (MB)

| engine | samples | seconds | first | at_60s | last | peak | growth |
| --- | --- | --- | --- | --- | --- | --- | --- |
| afl | 60 | 601 | 75 | 75 | 75 | 75 | 0 |
| libfuzzer | 60 | 601 | 109 | 109 | 110 | 110 | 0.48 |
