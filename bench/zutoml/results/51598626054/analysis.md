## zutoml under the companion: sites of zutoml's R code reached

| corpus | budget | arm | runs | sites | reached_median | reached_min | reached_max | execs_median | seconds_median | exec_per_sec | findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| toml-test | execs | guided | 30 | 575 | 69 | 69 | 69 | 15 000 | 50.4 | 298 | 1 |
| toml-test | execs | unguided | 30 | 575 | 69 | 69 | 69 | 15 000 | 3.37 | 4 460 | 0 |
| toml-test | seconds | guided | 30 | 575 | 69 | 69 | 69 | 18 200 | 61.2 | 297 | 0 |
| toml-test | seconds | unguided | 30 | 575 | 69 | 69 | 69 | 306 000 | 61.2 | 5 010 | 0 |
| one-seed | execs | guided | 30 | 575 | 64 | 64 | 64 | 15 000 | 51.1 | 294 | 0 |
| one-seed | execs | unguided | 30 | 575 | 64 | 64 | 64 | 15 000 | 3.21 | 4 670 | 0 |
| one-seed | seconds | guided | 30 | 575 | 64 | 64 | 64 | 18 200 | 61.2 | 298 | 0 |
| one-seed | seconds | unguided | 30 | 575 | 64 | 64 | 64 | 318 000 | 61.2 | 5 200 | 0 |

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


