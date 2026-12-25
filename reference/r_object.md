# Describe the objects a campaign should generate

A declarative spec rather than a generator closure, so it can be
printed, compared, saved beside a harness, and given back to
[`object_from()`](https://pedrobtz.github.io/zufuzz/reference/object_from.md)
to render a crash artifact as the object that caused it. A finding's
sidecar does not record the spec; keep it with the harness.

## Usage

``` r
r_object(
  types = c("logical", "integer", "double", "character", "list"),
  max_len = 16L,
  max_depth = 3L,
  validity = c("nasty", "strict"),
  names = TRUE
)
```

## Arguments

- types:

  Which types may be generated.

- max_len:

  Longest vector or list to build, up to `.Machine$integer.max`.

- max_depth:

  How deep lists may nest, from 0 to 100.

- validity:

  `"strict"` builds only what base constructors produce. `"nasty"` adds
  the values that are representable and legal but that most code
  forgets: `NA` of every type, `NaN`, `±Inf`, `-0`, zero-length vectors,
  names and encoding marks. Every value is materialized: ALTREP forms
  such as `1:10` are not generated in this release. A crash at either
  level is a defect.

- names:

  Whether generated vectors and lists may carry names.

## Value

An `r_object_spec`.

## Examples

``` r
spec <- r_object(types = c("integer", "character"), max_len = 8)
draw(spec, n = 2, seed = 1)
#> [[1]]
#> character(0)
#> attr(,"zufuzz_bytes")
#>    [1] 42 46 74 1e 2b da 91 dd 51 55 e6 63 b1 53 54 46 e4 e2 c2 cd c2 e0 ff 4f
#>   [25] 6e 3a cb f3 51 c8 26 95 c8 b3 4d ec 88 a1 04 42 fc 10 1a 57 22 a0 41 37
#>   [49] a6 36 a1 2d 4d 32 cf 0b dd 2c 06 6f 1f e5 cc d9 af 6c 5c 96 9c a2 83 e2
#>   [73] 30 8c db d9 48 3b 6d f7 17 27 3b 4c 4d 41 4b ba e6 28 0d bc 2e 34 52 ab
#>   [97] ab 58 2d 6d 0e f8 61 0a 4b 41 47 9b 83 a2 49 80 5e 63 60 d6 fa 93 27 a2
#>  [121] 9b b2 7e 24 ad e1 cb 3e d8 6e 52 f9 27 13 32 7a 90 3f fe 00 55 2b 0d c0
#>  [145] 07 ae e2 ac 31 00 5b 7f f1 e3 7d a3 f3 e8 10 bc b0 bb 5f f6 d4 b5 cf 68
#>  [169] 24 26 27 1f 65 fd b1 9a 00 dd 97 e2 72 b5 20 82 be 65 b2 ed 78 1c bc 40
#>  [193] 17 5f ec 50 a8 f6 55 7f 12 2b 6b c5 7d 15 f5 e4 9d dc 5b c2 df 34 f7 4c
#>  [217] c0 79 49 67 d8 24 30 db 51 90 96 2d d8 41 25 da 48 1a f8 71 8d 43 5a 69
#>  [241] 96 a9 0b c9 41 53 a2 f5 96 f2 f0 2b d4 79 8f 91 07 96 fd e2 3f 55 e5 0d
#>  [265] 98 4f 7f 58 a7 2a 26 e6 05 58 8b a7 03 39 29 09 c6 37 dc 06 51 69 c2 5b
#>  [289] 47 ce c6 fb 59 45 7d 1b b9 bb 36 61 02 44 63 10 6a 0d c0 42 36 65 d5 88
#>  [313] b7 45 c4 7c 59 17 75 25 82 a8 9a 36 49 79 1a 7e 45 e6 d5 28 f9 dc df 8b
#>  [337] a8 05 95 b2 8d a7 37 e4 b5 aa e3 c1 17 79 17 d0 8d aa 24 86 d5 ab 2e 25
#>  [361] ba e8 9c fd 0a 13 2d f2 07 8e f9 44 60 25 22 05 f2 8c f9 c0 dc 59 dd 30
#>  [385] a2 6a 16 13 66 ea 6c 6f 7a 6e 4b e5 d8 dc a1 d5 31 0a df 7a aa 57 ab 46
#>  [409] 80 a0 4a 16 1e 55 bf 0d 5e 98 25 36 09 9b d0 33 cd bc 28 96 2b ff 57 b4
#>  [433] 37 f0 3c 07 0c 0b 2f 77 59 34 9d 15 74 e0 79 24 c2 f2 08 80 72 73 94 ba
#>  [457] db a5 fc 7d ed 1a 2d 07 8a cb 0b d5 c9 62 4d dc 59 26 3d c4 9c 3f 8a 25
#>  [481] 33 4d 7b b2 f5 7f 3c c2 b4 95 14 ba 2c 9c c3 37 03 3a 4c 02 c9 d2 e7 2b
#>  [505] 3f ea fb dc 77 8c 38 b5 7b 93 41 c4 8d 1c 8a 7b 49 88 44 21 1c c8 82 a4
#>  [529] dd ef 00 dd 97 23 25 90 b1 88 29 cb 0a b6 89 6b c6 c0 1d e1 d7 00 8a 8c
#>  [553] 72 10 df 39 13 b9 91 a0 b7 b0 2e eb 65 72 71 aa 36 9c a0 b4 7c 7f 4a d6
#>  [577] a7 e5 d7 68 15 2f 86 0d e7 53 c0 3f 8c 58 e0 70 95 59 e0 e7 04 31 7a 8e
#>  [601] 3c 55 ba 6b 1b 7e 0b 73 13 26 3d eb 2c 07 12 8d 48 0b 43 22 25 68 20 51
#>  [625] dd d8 25 bb ee 25 35 c1 11 77 58 7b 58 1b 20 ba 62 bc 1e 31 a7 35 01 0b
#>  [649] 17 85 4c 86 a3 7b c8 6f 5b 30 10 8a 3e 67 d7 41 eb 59 dc 21 c7 96 a2 10
#>  [673] 53 f3 50 36 b3 be 6c ff ba a3 3e c4 ea fa 12 ed 3e 77 b7 a9 b3 64 db 7b
#>  [697] e1 e8 2f 51 22 00 6b d4 06 2d ab 28 22 f8 b2 51 7b da 04 e6 07 21 fb e3
#>  [721] 1a d8 34 9f b2 dd 02 54 f1 a2 bb ae 45 41 1c 56 00 dd 0b 6b 6b 8e 72 5f
#>  [745] 89 34 0b ae 28 01 45 59 e6 92 a7 2b 42 e8 4d 23 f9 9c 71 95 30 11 19 d9
#>  [769] 2c 8d 51 94 a5 80 92 f9 f6 50 44 8e 9f 7d 78 4f fc f7 31 3d 0f ed 03 b3
#>  [793] bf 7e c4 11 09 ff 8b 96 d6 d9 61 6f 91 20 3a 66 b7 5e 26 b0 e4 4d db b7
#>  [817] 1d 6e fa f9 68 aa b1 43 eb 81 ab e6 19 6d 5d ba af 72 24 fc 8e 16 d8 5f
#>  [841] a9 24 aa ee 91 ff 7f 77 6c 72 2b ba 43 31 25 88 0a 78 a2 8a cb 91 3f 65
#>  [865] cd 1d 87 6b a3 5d 1e 12 88 fb 4d d8 66 f1 34 6a 6f 92 f3 0b 36 e5 71 a8
#>  [889] 8a c4 a9 25 b2 76 a5 ac a9 b2 7a 26 7a 45 ff 1f f6 d3 10 b4 44 58 91 5f
#>  [913] 13 6f 86 ae 7c 80 ed 3f c1 5f 43 96 81 fa c7 97 20 1d f1 c6 61 6f b5 9c
#>  [937] 7c 2b 7a 77 32 3d f0 17 a7 c1 18 97 f7 10 34 5d e7 d2 77 6f 12 cf a2 21
#>  [961] 74 60 e6 1b 49 d4 bd 12 82 1a 94 cf 5c 7b 6f 48 dd 52 e6 f0 2a f5 25 84
#>  [985] 18 3f d2 f6 61 7a f5 3d 4a 8f 54 27 c8 bf d8 80 56 49 eb 1c 10 c2 ef 9f
#> [1009] cd 01 2d 15 3c e5 e3 ac 55 59 62 25 8f 56 45 cd ab d3 3c 22 18 ce 0a 56
#> [1033] 2c f7 91 70 c2 97 18 b8 f2 c1 2f 97 f9 e9 d5 41 81 67 bb a9 e1 92 d8 ab
#> [1057] 05 69 a3 75 16 f6 9e 7a 19 f4 1c 95 06 52 52 26 2c 98 34 3c d1 5e a6 22
#> [1081] 66 45 f5 e4 bf 30 bd a3
#> 
#> [[2]]
#> [1] -1327788555 -1327485441  -550849332 -1591192169
#> attr(,"zufuzz_bytes")
#>    [1] 47 2e 68 88 49 55 5d 2c 9d 06 8d 5a ca d0 6d 92 ec 71 d6 12 4e a6 ed 4c
#>   [25] bc c0 02 85 5f cf 5f fd 3a 6a 36 4c 99 43 28 cf 03 27 0d 4e 94 17 05 43
#>   [49] b5 8d ed 57 a6 2a c9 10 57 4c b5 be 6f 61 74 17 92 ea b5 24 3a 76 93 61
#>   [73] b5 21 fb 36 26 50 f3 2f 8c ba ed 8c 2e f3 a4 1d 06 0a 30 88 ed fb 4a 51
#>   [97] ae f0 ea 5a 45 a8 c2 ba ee 6f 42 00 c8 7f 13 62 29 cb 46 60 f8 6e ae d1
#>  [121] 9d 47 0b 75 59 90 07 79 20 62 30 82 49 78 70 38 9f af a3 5d b3 0a 52 ea
#>  [145] 7a 38 be c8 8d eb ab 0a a8 74 af d8 27 7c e2 5e af ca 38 6f 46 68 eb bc
#>  [169] 6a a5 b2 c3 16 bd b5 da 9f 1d 6e f9 e8 9e f3 2b 63 25 5b c9 bf 7b 2a d5
#>  [193] 57 54 03 3b b1 dd 13 ad a9 38 d7 6d 13 c8 51 47 ed 3a c3 6e 77 a0 71 1d
#>  [217] c1 14 20 23 7f ae 3d b8 46 d4 ea 42 76 23 5e f3 67 72 4e 59 c1 bc 51 4e
#>  [241] ed f2 7e e8 1f ed a5 4b 67 1c e5 88 b6 9a 91 e1 e0 be 98 26 ef 67 d7 fc
#>  [265] 65 81 27 48 2a 93 f4 0b 5d 4d b5 68 37 66 a2 a4 b0 40 63 5b a9 2a af 33
#>  [289] ba 2e 0a cc f0 bc 1b ba 14 ba 46 c1 4d a7 8c a2 2d f8 d0 35 8a cd 10 9c
#>  [313] a9 a3 2a c4 90 aa 33 91 a0 df 96 5c bd 19 5b a2 9f 91 64 0d 1b b7 80 39
#>  [337] 81 41 8e dc 58 cd 2c 2b 14 8e 9a af 98 cb ce e4 91 35 e1 45 11 57 5d ae
#>  [361] e1 a3 0d 3b 7c e7 4b fb b4 1d fe 2b 54 f1 c3 cb 68 6f ec cd e0 a3 44 19
#>  [385] c0 35 e7 36 17 34 7b 5b 69 af a1 1d 4a be 7b 17 51 23 86 34 a6 a9 3b 7d
#>  [409] ce d5 27 90 7f ab 6f 1f 94 88 f8 25 72 54 a3 ab 7c 95 54 49 53 27 b3 be
#>  [433] 1a 8f df 4f e8 4a 8b c5 23 76 2b 32 7b c1 3a ed a7 7d b5 4b 38 3c 56 23
#>  [457] 11 5f 2e 18 5a 71 aa 27 03 41 17 17 2b 0b 3e a8 fb 2b aa af d2 25 a7 79
#>  [481] c8 06 17 25 f1 56 a9 cd d4 36 0c a9 14 50 2a 8d 36 bd 8e 6b f1 0a 74 b4
#>  [505] 9a f0 2b c5 73 7d ca c1 fc b7 69 74 9a f2 47 37 26 69 9d de 2d db 12 2f
#>  [529] 0f 2b fa 6e 33 46 e1 f7 fb e5 06 fa 43 d2 cc c5 77 cb 4a 3d a6 40 6d 71
#>  [553] 1a 6b 65 5d 43 8e 54 4e 1f 55 64 87 5b a4 cc 06 cc 51 6a 96 1b 92 e9 89
#>  [577] a5 20 ac c9 fa 58 ec 12 78 d3 be 90 e8 47 f8 32 2c ad 29 61 49 ed 12 f7
#>  [601] 6e 9c 5a a3 c6 8d 72 17 26 38 d8 a5 ef 33 2b 32 bc 5b d3 a5 a2 4a 18 25
#>  [625] 2d 46 fa eb 50 cb 21 67 f8 51 ab f4 07 fa cc 7b cc 37 68 a2 53 b1 23 71
#>  [649] 15 e2 a3 8d ed 3e e3 76 51 d7 dd 59 38 d0 fd 74 33 23 08 1a 8f 71 70 c5
#>  [673] 9e e9 4b d5 66 93 62 ee 69 6c 04 00 36 2f 9a 76 f7 bc 2a 20 3c 70 3f c3
#>  [697] 9d e6 ef 70 09 ef e9 09 d6 ba c5 97 df 7f 09 50 4e 1f 9e 77 e0 8b 96 7d
#>  [721] b6 f6 8e fd 0c 03 11 7a 68 93 b2 0f 11 d6 da 61 e4 bd 6c 86 e7 00 cf c0
#>  [745] 11 45 ec 30 41 27 40 e5 54 28 0c ed cb c6 34 46 7b 46 78 da 36 ec f5 e9
#>  [769] 6b a8 2d 82 1a 84 fb eb b1 4d 3f 2d a4 39 17 0d d1 99 f7 35 10 d8 fa 56
#>  [793] 6e 41 39 73 fe 58 05 c1 42 d3 45 b0 8c 5e 6e 04 e3 cb bb 34 46 5c af 57
#>  [817] 5c 36 f9 5c e7 3f 4c 5d 90 e7 c6 42 e0 aa e6 0f 73 3d 49 79 c0 c3 97 bf
#>  [841] 0e 75 58 cf 5c 90 ac 2a 5b 8e 10 2b cf e2 a6 93 e3 c3 be 75 4a d2 87 f9
#>  [865] 3d 88 1f 8b b1 ce 7d 57 4f 25 e2 4c 0a 38 cb f0 65 d6 8c b3 bb 8d 16 b3
#>  [889] 1d 80 9a fa 9b 24 ef ae 13 fa 02 d5 cb 7e b9 88 74 db fa be 6b 1c da 17
#>  [913] 4a e4 13 46 14 f1 41 fe a7 f0 a3 86 28 5c 36 5d 9d 7c 82 8f f1 b4 79 95
#>  [937] 02 b9 13 fa 8e 66 bb 13 08 34 9d 7c b4 a2 5f 36 a0 06 f7 90 3a 95 87 3b
#>  [961] b5 9b 82 2f 77 37 7e 42 32 07 76 9a 76 a7 66 5a d5 e8 78 2f eb 19 3a a3
#>  [985] d9 dd 88 55 0c 51 25 81 6a 8b 39 75 28 b0 1f da ee 2e 3f fc 17 d0 e4 66
#> [1009] 1a c1 45 7e 7c b1 33 11 d8 b1 1c d6 d0 76 63 6b ff 20 32 5f 3f b0 45 2a
#> [1033] d7 be 5e 43 5e 3b 55 b6 74 29 fa cd 9f ac 3d cf d8 e2 4f d5 a9 4d ab 3a
#> [1057] ea d5 4c 34 70 a6 6e 83 41 6a 97 55 28 a1 eb cc b4 2a df c3 ff 2d e0 b0
#> [1081] c5 f5 8d db b0 82 79 32
#> 
```
