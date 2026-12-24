## zutoml under the companion: sites of zutoml's R code reached

| corpus | budget | arm | runs | sites | reached_median | reached_min | reached_max | execs_median | seconds_median | exec_per_sec | findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| toml-test | execs | guided | 30 | 575 | 69 | 69 | 69 | 15 000 | 65.3 | 221 | 2 |
| toml-test | execs | unguided | 30 | 575 | 69 | 69 | 69 | 15 000 | 4.57 | 3 290 | 0 |
| toml-test | seconds | guided | 30 | 575 | 69 | 69 | 69 | 12 700 | 61.3 | 223 | 2 |
| toml-test | seconds | unguided | 30 | 575 | 69 | 69 | 69 | 224 000 | 61.2 | 3 660 | 0 |
| one-seed | execs | guided | 30 | 575 | 64 | 64 | 64 | 15 000 | 67.8 | 222 | 0 |
| one-seed | execs | unguided | 30 | 575 | 64 | 64 | 64 | 15 000 | 4.29 | 3 500 | 0 |
| one-seed | seconds | guided | 30 | 575 | 64 | 64 | 64 | 13 700 | 61.3 | 223 | 0 |
| one-seed | seconds | unguided | 30 | 575 | 64 | 64 | 64 | 232 000 | 61.2 | 3 790 | 0 |

## Guided against unguided

| corpus | budget | guided_median | unguided_median | a12 | p_mw |
| --- | --- | --- | --- | --- | --- |
| toml-test | execs | 69 | 69 | 0.5 | NA |
| toml-test | seconds | 69 | 69 | 0.5 | NA |
| one-seed | execs | 64 | 64 | 0.5 | NA |
| one-seed | seconds | 64 | 64 | 0.5 | NA |

## Sites one arm reached and the other never did

| corpus | budget | only_guided | only_unguided |
| --- | --- | --- | --- |
| toml-test | execs | 0 | 0 |
| toml-test | seconds | 0 | 0 |
| one-seed | execs | 0 | 0 |
| one-seed | seconds | 0 | 0 |


