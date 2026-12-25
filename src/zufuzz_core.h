/* The R-free half of zufuzz's C: the provider's byte-to-value mapping
 * (fdp.c) and the counter region with its sinks (counters.c).
 *
 * Each of those files is two layers. The core below uses no R header and
 * calls no R function; the R entry points wrap it and are compiled only
 * when ZUFUZZ_CORE_ONLY is not defined. tools/fdp/ builds the core alone
 * with that macro, so the provider can be compared with LLVM's
 * FuzzedDataProvider.h and the counters with a model, and r-actions'
 * fuzz.yml and mutation.yml can build both without R (design section 14).
 *
 * The core never allocates through R, never errors, and reports a refusal
 * as a return value; the R layer turns it into a classed condition.
 */

#ifndef ZUFUZZ_CORE_H
#define ZUFUZZ_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -- the data provider (fdp.c) ------------------------------------------ */

/* The version of the byte-to-value mapping below (#150, design section 11).
 * Bumped by any change that makes some bytes give a different value; the R
 * face's provider_version (R/fdp.R) is the same number, and the sidecar
 * records it as decoding.provider. */
#define ZUFUZZ_PROVIDER_VERSION 1

typedef struct {
    uint8_t *data;
    size_t len;
    size_t front; /* next byte to hand out from the front */
    size_t back;  /* one past the last byte available from the back */
} zufuzz_fdp;

/* A provider owning a copy of `n` bytes, or NULL when an allocation failed;
 * nothing is left allocated then. */
zufuzz_fdp *zf_fdp_new(const uint8_t *data, size_t n);
void zf_fdp_free(zufuzz_fdp *fdp);
size_t zf_fdp_remaining(const zufuzz_fdp *fdp);
void zf_fdp_reset(zufuzz_fdp *fdp);

/* Up to `requested` bytes from the front: negative takes none, more than
 * remain (Inf included) takes the rest. `requested` must not be NaN. Sets
 * *take and returns where those bytes start. */
const uint8_t *zf_fdp_bytes(zufuzz_fdp *fdp, double requested, size_t *take);

/* 1 when `bits` is from 1 to 32. */
int zf_fdp_bits_ok(int bits);
/* The low `bits` of an integer read from the back; INT32_MIN, R's NA, is
 * returned as INT32_MIN + 1. `bits` must satisfy zf_fdp_bits_ok(). */
int32_t zf_fdp_int(zufuzz_fdp *fdp, int bits);

/* 1 when `x` is a whole number from -INT32_MAX to INT32_MAX. */
int zf_fdp_int_bound_ok(double x);
/* In [min(lo, hi), max(lo, hi)]; both bounds must satisfy
 * zf_fdp_int_bound_ok(). */
int32_t zf_fdp_int_in_range(zufuzz_fdp *fdp, int64_t lo, int64_t hi);

/* 1 when both bounds are finite. */
int zf_fdp_double_bounds_ok(double lo, double hi);
double zf_fdp_double_in_range(zufuzz_fdp *fdp, double lo, double hi);

double zf_fdp_probability(zufuzz_fdp *fdp);
int zf_fdp_bool(zufuzz_fdp *fdp);

/* What zf_fdp_double() returns besides an ordinary value. NaN and NA are
 * R's own bit patterns, which only the R layer knows. */
#define ZF_FDP_VALUE 0
#define ZF_FDP_NAN 1
#define ZF_FDP_NA 2
double zf_fdp_double(zufuzz_fdp *fdp, int allow_special, int *special);

/* Copies the well-formed UTF-8 sequences of `in` (RFC 3629) to `out`, which
 * holds at least `n` bytes, dropping NULs and every other byte; returns how
 * many were kept. */
size_t zf_utf8_filter(const uint8_t *in, size_t n, uint8_t *out);

/* -- the counter region and its sinks (counters.c) ---------------------- */

/* Where a probe's increment lands. Fixed once, when an engine attaches.
 * Kept in step with sink_mode() in R/counters.R. */
#define ZUFUZZ_SINK_NONE 0
#define ZUFUZZ_SINK_AFL 1
#define ZUFUZZ_SINK_LIBFUZZER 2

#define ZF_COUNTERS_OK 0
#define ZF_COUNTERS_FROZEN 1
#define ZF_COUNTERS_NOMEM 2

/* Replaces the region with `n` zeroed counters. Refused while frozen, and
 * when the allocation fails; the old region is kept in both cases. */
int zf_counters_alloc(size_t n);
const uint8_t *zf_counters_region(size_t *n);
void zf_counters_reset(void);
void zf_probe_hit(uint32_t id);

/* 1 when an AFL map of `n` bytes can be indexed by a mask: a power of two,
 * at least 2. */
int zf_map_size_ok(size_t n);
/* Sets the sink and freezes the region. Under ZUFUZZ_SINK_AFL, `map` is
 * borrowed and `n` must satisfy zf_map_size_ok(); otherwise both are
 * ignored. */
void zf_sink_attach(int mode, uint8_t *map, size_t n);
int zf_sink_mode(void);
int zf_counters_frozen(void);
uint32_t zf_sink_prev(void);
/* Back to the `none` sink, unfrozen. */
void zf_counters_thaw(void);
/* Frees the region and forgets everything, as on unload. */
void zf_counters_clear(void);

/* counters.c, for protocol_afl.c and the companion. */
void zufuzz_sink_forget(const uint8_t *map);
void zufuzz_sink_child_reset(void);
void zufuzz_counter_region(uint8_t **start, uint8_t **end);

/* Comparison forwarding (design section 5, Stage 9). The companion
 * installs a hook through R_GetCCallable("zufuzz", "zufuzz_set_cmp_hook")
 * and forwards what it is given to libFuzzer's __sanitizer_weak_hook_* and
 * __sanitizer_cov_trace_cmp8. Declaring the hook's type here -- rather than
 * the sanitizer functions themselves -- is what keeps the engine's symbols
 * out of this package. `site` is the comparison site's id in the plan; the
 * companion turns it into a synthetic pc. The bytes are only borrowed for
 * the call. */
#define ZUFUZZ_CMP_BYTES 1  /* a and b compared for equality */
#define ZUFUZZ_CMP_MEMMEM 2 /* a the haystack, b the needle */
#define ZUFUZZ_CMP_INT 3    /* a and b one int64_t each; an = bn = 8 */
typedef void (*zufuzz_cmp_hook_fn)(int kind, uint32_t site, const void *a,
                                   size_t an, const void *b, size_t bn);
void zufuzz_set_cmp_hook(zufuzz_cmp_hook_fn fn);
/* 1 while a hook is installed. */
int zufuzz_cmp_hooked(void);
/* Calls the hook, if any, with the arguments unchanged. */
void zufuzz_trace_cmp(int kind, uint32_t site, const void *a, size_t an,
                      const void *b, size_t bn);

#ifdef __cplusplus
}
#endif

#endif /* ZUFUZZ_CORE_H */
