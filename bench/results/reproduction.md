## Reproduction

| metric | first | second | tolerance | absolute | ok |
| --- | --- | --- | --- | --- | --- |
| afl/guided/solved_execs | 21 | 22 | 3 | TRUE | TRUE |
| afl/guided/solved_seconds | 25 | 23 | 3 | TRUE | TRUE |
| afl/guided/median_execs | 9 280 | 9 280 | 0.1 | FALSE | TRUE |
| afl/guided/median_seconds | 396 | 458 | 0.3 | FALSE | TRUE |
| afl/unguided/solved_execs | 0 | 0 | 3 | TRUE | TRUE |
| afl/unguided/solved_seconds | 0 | 0 | 3 | TRUE | TRUE |
| afl/unguided/median_execs | > budget | > budget | 0.1 | FALSE | TRUE |
| afl/unguided/median_seconds | > budget | > budget | 0.3 | FALSE | TRUE |
| libfuzzer/guided/solved_execs | 29 | 29 | 3 | TRUE | TRUE |
| libfuzzer/guided/solved_seconds | 30 | 30 | 3 | TRUE | TRUE |
| libfuzzer/guided/median_execs | 60 800 | 60 800 | 0.1 | FALSE | TRUE |
| libfuzzer/guided/median_seconds | 7.2 | 8.2 | 0.3 | FALSE | TRUE |
| libfuzzer/unguided/solved_execs | 0 | 0 | 3 | TRUE | TRUE |
| libfuzzer/unguided/solved_seconds | 0 | 0 | 3 | TRUE | TRUE |
| libfuzzer/unguided/median_execs | > budget | > budget | 0.1 | FALSE | TRUE |
| libfuzzer/unguided/median_seconds | > budget | > budget | 0.3 | FALSE | TRUE |
| afl/empty/instrumented/exec_per_sec | 370 | 231 | 0.3 | FALSE | FALSE |
| afl/branchy/instrumented/exec_per_sec | 19.9 | 17.1 | 0.3 | FALSE | TRUE |
| afl/branchy/entry-only/exec_per_sec | 22.4 | 18.2 | 0.3 | FALSE | TRUE |
| afl/dotcall/instrumented/exec_per_sec | 290 | 196 | 0.3 | FALSE | FALSE |
| afl/dotcall/entry-only/exec_per_sec | 25.4 | 22.2 | 0.3 | FALSE | TRUE |
| afl/package/instrumented/exec_per_sec | 259 | 183 | 0.3 | FALSE | TRUE |
| afl/package/entry-only/exec_per_sec | 240 | 167 | 0.3 | FALSE | FALSE |
| libfuzzer/empty/instrumented/exec_per_sec | 53 200 | 33 400 | 0.3 | FALSE | FALSE |
| libfuzzer/branchy/instrumented/exec_per_sec | 885 | 536 | 0.3 | FALSE | FALSE |
| libfuzzer/branchy/entry-only/exec_per_sec | 48 700 | 31 000 | 0.3 | FALSE | FALSE |
| libfuzzer/dotcall/instrumented/exec_per_sec | 38 700 | 23 400 | 0.3 | FALSE | FALSE |
| libfuzzer/dotcall/entry-only/exec_per_sec | 39 600 | 24 800 | 0.3 | FALSE | FALSE |
| libfuzzer/package/instrumented/exec_per_sec | 10 100 | 6 490 | 0.3 | FALSE | FALSE |
| libfuzzer/package/entry-only/exec_per_sec | 27 400 | 16 900 | 0.3 | FALSE | FALSE |
| afl/rss_growth | 0 | 0 | 16 | TRUE | TRUE |
| libfuzzer/rss_growth | 0.48 | 0.83 | 16 | TRUE | TRUE |

22 of 32 metrics within the stated spread
