## zutoml under the companion: sites of zutoml's R code reached

| corpus | budget | arm | runs | sites | reached_median | reached_min | reached_max | execs_median | seconds_median | exec_per_sec | findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| toml-test | execs | guided | 30 | 575 | 125 | 125 | 125 | 15 000 | 55.9 | 283 | 0 |
| toml-test | execs | unguided | 30 | 575 | 125 | 125 | 125 | 15 000 | 3.68 | 4 310 | 0 |
| toml-test | seconds | guided | 30 | 575 | 125 | 125 | 125 | 16 400 | 61.3 | 267 | 0 |
| toml-test | seconds | unguided | 30 | 575 | 125 | 125 | 125 | 292 000 | 61.2 | 4 770 | 0 |
| one-seed | execs | guided | 30 | 575 | 117 | 117 | 117 | 15 000 | 56.3 | 280 | 0 |
| one-seed | execs | unguided | 30 | 575 | 115 | 115 | 117 | 15 000 | 3.61 | 4 380 | 0 |
| one-seed | seconds | guided | 30 | 575 | 117 | 117 | 117 | 16 700 | 61.3 | 273 | 0 |
| one-seed | seconds | unguided | 30 | 575 | 115 | 115 | 117 | 301 000 | 61.2 | 4 920 | 0 |

## Guided against unguided

| corpus | budget | guided_median | unguided_median | a12 | p_mw |
| --- | --- | --- | --- | --- | --- |
| toml-test | execs | 125 | 125 | 0.5 | NA |
| toml-test | seconds | 125 | 125 | 0.5 | NA |
| one-seed | execs | 117 | 115 | 0.967 | 0.000000000000358 |
| one-seed | seconds | 117 | 115 | 0.967 | 0.000000000000358 |

## Sites one arm reached and the other never did

| corpus | budget | only_guided | only_unguided |
| --- | --- | --- | --- |
| toml-test | execs | 0 | 0 |
| toml-test | seconds | 0 | 0 |
| one-seed | execs | 0 | 0 |
| one-seed | seconds | 0 | 0 |


