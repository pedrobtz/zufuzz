/* Internal declarations shared by zufuzz's C sources.
 *
 * Layering rule (design section 15).  Nothing under src/ may reference a
 * fuzzing engine, and nothing here may terminate the process, write to the
 * standard streams, or send a signal.  A fatal condition is reported with
 * Rf_error(); a crash is signalled from R with tools::pskill().  Code that
 * genuinely needs exit(), abort() or libFuzzer belongs in the
 * zufuzz.libfuzzer companion package, which is distributed outside CRAN.
 *
 * tests/testthat/test-symbols.R enforces this against the built shared
 * object, so it holds for anything a header drags in as well.
 */

#ifndef ZUFUZZ_H
#define ZUFUZZ_H

#define R_NO_REMAP
#include <R.h>
#include <Rinternals.h>

#include <stddef.h>
#include <stdint.h>

/* AFL's worker protocol (Stage 6) needs System V shared memory to map the
 * supervisor's coverage bitmap.  Where that is absent -- notably Windows
 * under Rtools -- protocol_afl.c compiles to no-ops and the package loses
 * only the ability to attach to a supervisor.  Everything else, including
 * instrumentation, the data provider, replay, minimization and coverage
 * reporting, is unaffected.
 */
#if defined(_WIN32) || defined(__CYGWIN__)
#define ZUFUZZ_HAVE_SHM 0
#else
#define ZUFUZZ_HAVE_SHM 1
#endif

/* Where a probe's increment lands.  Fixed once, when an engine attaches;
 * see counters.c.  Kept in step with sink_mode() in R/counters.R. */
#define ZUFUZZ_SINK_NONE 0
#define ZUFUZZ_SINK_AFL 1
#define ZUFUZZ_SINK_LIBFUZZER 2

/* Installed by the companion package (Stage 9) to forward comparison
 * operands to libFuzzer's __sanitizer_weak_hook_* functions.  Declaring the
 * type here -- rather than the sanitizer functions themselves -- is what
 * keeps the engine's symbols out of this package. */
typedef void (*zufuzz_cmp_hook_fn)(uintptr_t pc, const void *a, const void *b,
                                   size_t n, int result);

/* counters.c */
SEXP zufuzz_probe(SEXP id_);
SEXP zufuzz_region_alloc(SEXP n_);
SEXP zufuzz_region_size(void);
SEXP zufuzz_region_read(void);
SEXP zufuzz_region_reset(void);
SEXP zufuzz_attach_sink(SEXP mode_, SEXP map_, SEXP size_);
SEXP zufuzz_sink_mode(void);
SEXP zufuzz_is_frozen(void);
SEXP zufuzz_thaw(void);
SEXP zufuzz_region_via_ccallable(void);
SEXP zufuzz_sink_prev(void);

/* counters.c, for protocol_afl.c and the unload hook. */
void zufuzz_sink_forget(const uint8_t *map);
void zufuzz_sink_child_reset(void);
void zufuzz_counters_unload(void);

/* counters.c, exported to the companion via R_RegisterCCallable(). */
void zufuzz_counter_region(uint8_t **start, uint8_t **end);
void zufuzz_set_cmp_hook(zufuzz_cmp_hook_fn fn);
void zufuzz_trace_cmp(uintptr_t pc, const void *a, const void *b, size_t n,
                      int result);

/* fdp.c -- the byte-to-value mapping, shared by the provider and draw(). */
SEXP zufuzz_fdp_create(SEXP data_);
SEXP zufuzz_fdp_remaining(SEXP ptr);
SEXP zufuzz_fdp_consumed(SEXP ptr);
SEXP zufuzz_fdp_bytes(SEXP ptr, SEXP n_);
SEXP zufuzz_fdp_int(SEXP ptr, SEXP bits_);
SEXP zufuzz_fdp_int_in_range(SEXP ptr, SEXP min_, SEXP max_);
SEXP zufuzz_fdp_double_in_range(SEXP ptr, SEXP min_, SEXP max_);
SEXP zufuzz_fdp_probability(SEXP ptr);
SEXP zufuzz_fdp_bool(SEXP ptr);
SEXP zufuzz_fdp_double(SEXP ptr, SEXP allow_special_);
SEXP zufuzz_fdp_reset(SEXP ptr);
SEXP zufuzz_utf8_filter(SEXP bytes_);

/* protocol_afl.c */
SEXP zufuzz_afl_supported(void);
SEXP zufuzz_afl_attach(SEXP id_, SEXP size_);
SEXP zufuzz_afl_map_ptr(void);
SEXP zufuzz_afl_map_size(void);
SEXP zufuzz_afl_forkserver(void);
SEXP zufuzz_afl_child_done(void);
SEXP zufuzz_afl_detach(void);
void zufuzz_afl_detach_map(void);

#endif /* ZUFUZZ_H */
