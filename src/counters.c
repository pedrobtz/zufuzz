/* Coverage counter region and probe routine.
 *
 * One uint8_t region per process, sized from the instrumentation plan and
 * frozen when an engine attaches.  Probes planted by R/instrument.R (Stage 3)
 * call zufuzz_probe() with a dense site id; where that increment lands is the
 * sink mode, chosen once at attach time:
 *
 *   none       region[id]++            read back by coverage_out; saturates
 *   libfuzzer  region[id]++            the companion registers the region
 *   afl        map[id ^ prev]++        into the supervisor's shared bitmap
 *              prev = id >> 1
 *
 * The rule that outlives every engine decision: this file references no
 * __sanitizer_* symbol in any mode.  Registering the region with libFuzzer is
 * the companion's job, done through R_GetCCallable("zufuzz",
 * "zufuzz_counter_region").  That is what keeps zufuzz on CRAN, and what lets
 * a sanitized R build act as an AFL worker with nothing preloaded.
 *
 * Nothing here may end the process, signal it, or write to the standard
 * streams; a fatal condition is an R error.  tests/testthat/test-symbols.R
 * enforces that against the built object.
 *
 * Two layers, as in fdp.c. The core (zf_*, declared in zufuzz_core.h) is the
 * region, the probe and the sinks, and uses no R header: tools/fdp/ builds it
 * alone with ZUFUZZ_CORE_ONLY and checks it against a model. The R entry
 * points after it check arguments, hold the R object an AFL map borrows, and
 * raise the errors.
 */

#include "zufuzz_core.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* -- the core ------------------------------------------------------------ */

/* The region, and whether it may still be resized. */
static uint8_t *zf_region = NULL;
static size_t zf_region_n = 0;
static int zf_frozen = 0;

/* The sink. zf_afl_map is borrowed, never owned: in tests it is a raw vector
 * preserved on the R side, and from Stage 6 it is the supervisor's shared
 * memory. zf_afl_mask makes the wrap a mask rather than a division, which is
 * why the map size must be a power of two. */
static int zf_sink = ZUFUZZ_SINK_NONE;
static uint8_t *zf_afl_map = NULL;
static size_t zf_afl_mask = 0;
static uint32_t zf_afl_prev = 0;

/* Comparison forwarding (design section 5).  Stage 9 has the companion
 * install a hook here that forwards operand bytes to libFuzzer's
 * __sanitizer_weak_hook_* functions.  Until then, and under every other
 * sink, the call is a no-op -- but the call site exists from now on, so the
 * rewrite in Stage 9 changes only what the hook does, never where it is. */
static zufuzz_cmp_hook_fn zf_cmp_hook = NULL;

/* Hot path: one call per instrumented branch, so it stays branch-predictable
 * and allocates nothing. A stale id cannot corrupt memory: the region bound
 * is honoured in every build. */
void zf_probe_hit(uint32_t id) {
    if (zf_sink == ZUFUZZ_SINK_AFL) {
        if (zf_afl_map != NULL) {
            zf_afl_map[(id ^ zf_afl_prev) & zf_afl_mask]++;
            zf_afl_prev = id >> 1;
        }
        return;
    }
    if (zf_region != NULL && (size_t) id < zf_region_n) {
        /* Under `none` the region is read by coverage_out, where 0 means
         * "never reached", so the counter saturates at 255 (#47). Under
         * libFuzzer it wraps, as sancov's inline counters do, because
         * libFuzzer buckets the value itself. */
        if (zf_sink == ZUFUZZ_SINK_NONE) {
            if (zf_region[id] != UINT8_MAX) {
                zf_region[id]++;
            }
        } else {
            zf_region[id]++;
        }
    }
}

int zf_counters_alloc(size_t n) {
    if (zf_frozen) {
        return ZF_COUNTERS_FROZEN;
    }
    uint8_t *fresh = NULL;
    if (n > 0) {
        fresh = (uint8_t *) calloc(n, sizeof(uint8_t));
        if (fresh == NULL) {
            return ZF_COUNTERS_NOMEM;
        }
    }
    free(zf_region);
    zf_region = fresh;
    zf_region_n = n;
    return ZF_COUNTERS_OK;
}

const uint8_t *zf_counters_region(size_t *n) {
    *n = zf_region_n;
    return zf_region;
}

void zf_counters_reset(void) {
    if (zf_region != NULL) {
        memset(zf_region, 0, zf_region_n);
    }
    zf_afl_prev = 0;
}

int zf_map_size_ok(size_t n) {
    return n >= 2 && (n & (n - 1)) == 0;
}

void zf_sink_attach(int mode, uint8_t *map, size_t n) {
    if (mode == ZUFUZZ_SINK_AFL) {
        zf_afl_map = map;
        zf_afl_mask = n - 1;
    } else {
        zf_afl_map = NULL;
        zf_afl_mask = 0;
    }
    zf_sink = mode;
    zf_afl_prev = 0;
    /* Attaching freezes the plan: a site id handed out before the engine
     * started must still mean the same counter afterwards. */
    zf_frozen = 1;
}

int zf_sink_mode(void) {
    return zf_sink;
}

int zf_counters_frozen(void) {
    return zf_frozen;
}

uint32_t zf_sink_prev(void) {
    return zf_afl_prev;
}

void zf_counters_thaw(void) {
    zf_frozen = 0;
    zf_sink = ZUFUZZ_SINK_NONE;
    zf_afl_map = NULL;
    zf_afl_mask = 0;
    zf_afl_prev = 0;
}

void zf_counters_clear(void) {
    zf_counters_thaw();
    free(zf_region);
    zf_region = NULL;
    zf_region_n = 0;
    zf_cmp_hook = NULL;
}

/* The map protocol_afl.c is about to unmap: stop writing into it. */
void zufuzz_sink_forget(const uint8_t *map) {
    if (map != NULL && zf_afl_map == map) {
        zf_sink = ZUFUZZ_SINK_NONE;
        zf_afl_map = NULL;
        zf_afl_mask = 0;
        zf_afl_prev = 0;
    }
}

/* In each forked child, before it runs its input. */
void zufuzz_sink_child_reset(void) {
    zf_afl_prev = 0;
}

/* -- the cross-package C interface -------------------------------------- */

/* Registered with R_RegisterCCallable() in init.c.  The companion calls this
 * to learn where the region is, then hands (start, end) to
 * __sanitizer_cov_8bit_counters_init() on its own side of the boundary.
 * This is R's documented mechanism for C between packages, and it needs
 * neither RTLD_GLOBAL nor dynamic symbol lookup. */
void zufuzz_counter_region(uint8_t **start, uint8_t **end) {
    if (start != NULL) {
        *start = zf_region;
    }
    if (end != NULL) {
        *end = (zf_region == NULL) ? NULL : zf_region + zf_region_n;
    }
}

void zufuzz_set_cmp_hook(zufuzz_cmp_hook_fn fn) {
    zf_cmp_hook = fn;
}

/* Called by the comparison wrappers planted in Stage 9. Forwards only when a
 * companion is attached; otherwise the comparison is simply not traced. */
void zufuzz_trace_cmp(uintptr_t pc, const void *a, const void *b, size_t n,
                      int result) {
    if (zf_cmp_hook != NULL) {
        zf_cmp_hook(pc, a, b, n, result);
    }
}

/* -- the R entry points --------------------------------------------------- */

#ifndef ZUFUZZ_CORE_ONLY

#include "zufuzz.h"

#include <R_ext/Rdynload.h>

/* The raw vector an AFL map borrows in tests, preserved while it is the
 * sink. Shared memory needs no holder: the supervisor owns it. */
static SEXP zf_afl_holder = NULL;

static void zf_release_holder(void) {
    if (zf_afl_holder != NULL) {
        R_ReleaseObject(zf_afl_holder);
        zf_afl_holder = NULL;
    }
}

/* A site id out of range is a zufuzz bug, not user error, so it is an error
 * only in debug builds; zf_probe_hit() honours the bound regardless. */
SEXP zufuzz_probe(SEXP id_) {
    int id = Rf_asInteger(id_);
#ifndef NDEBUG
    size_t n = 0;
    const uint8_t *region = zf_counters_region(&n);
    if (id == NA_INTEGER || id < 0) {
        Rf_error("zufuzz: probe called with an invalid site id");
    }
    if (region != NULL && (size_t) id >= n) {
        Rf_error(
            "zufuzz: probe site id %d is outside the counter region (%d sites)",
            id, (int) n
        );
    }
#endif
    if (id != NA_INTEGER && id >= 0) {
        zf_probe_hit((uint32_t) id);
    }
    return R_NilValue;
}

SEXP zufuzz_region_alloc(SEXP n_) {
    double n = Rf_asReal(n_);

    if (!R_FINITE(n) || n < 0) {
        Rf_error("zufuzz: counter region size must be a non-negative number");
    }
    if (zf_counters_frozen()) {
        Rf_error(
            "zufuzz: the counter region is frozen; instrumentation must be "
            "complete before an engine attaches"
        );
    }
    /* 2^64 sites cannot be addressed, and converting a double past
     * SIZE_MAX to size_t is undefined: no allocation could succeed. */
    if (n >= 18446744073709551616.0) {
        zufuzz_abort_c(
            "zufuzz_alloc_error",
            "zufuzz: cannot allocate a counter region of that many sites"
        );
    }
    switch (zf_counters_alloc((size_t) n)) {
    case ZF_COUNTERS_NOMEM:
        zufuzz_abort_c(
            "zufuzz_alloc_error",
            "zufuzz: cannot allocate a counter region of that many sites"
        );
        break;
    default:
        break;
    }
    size_t size = 0;
    zf_counters_region(&size);
    return Rf_ScalarReal((double) size);
}

SEXP zufuzz_region_size(void) {
    size_t n = 0;
    zf_counters_region(&n);
    return Rf_ScalarReal((double) n);
}

/* A copy, so R can never hold a pointer into the live region. */
SEXP zufuzz_region_read(void) {
    size_t n = 0;
    zf_counters_region(&n);
    SEXP out = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t) n));
    /* Read again after the allocation: nothing can resize the region in
     * between, but the pointer is not held across an R call. */
    const uint8_t *region = zf_counters_region(&n);
    if (n > 0) {
        memcpy(RAW(out), region, n);
    }
    UNPROTECT(1);
    return out;
}

SEXP zufuzz_region_reset(void) {
    zf_counters_reset();
    return R_NilValue;
}

SEXP zufuzz_attach_sink(SEXP mode_, SEXP map_, SEXP size_) {
    int mode = Rf_asInteger(mode_);

    if (mode != ZUFUZZ_SINK_NONE && mode != ZUFUZZ_SINK_AFL &&
        mode != ZUFUZZ_SINK_LIBFUZZER) {
        Rf_error("zufuzz: unknown sink mode");
    }

    uint8_t *map = NULL;
    R_xlen_t n = 0;
    if (mode == ZUFUZZ_SINK_AFL) {
        /* Two shapes, because the map has two sources: a raw vector, which is
         * how a test supplies one, and an external pointer into shared
         * memory, which is what an attached supervisor gives us. Only the raw
         * vector can be preserved -- shm is owned by the supervisor and
         * outlives this process. */
        if (TYPEOF(map_) == RAWSXP) {
            map = RAW(map_);
            n = XLENGTH(map_);
        } else if (TYPEOF(map_) == EXTPTRSXP) {
            map = (uint8_t *) R_ExternalPtrAddr(map_);
            n = (R_xlen_t) Rf_asReal(size_);
            if (map == NULL) {
                Rf_error("zufuzz: the AFL coverage map pointer is NULL");
            }
        } else {
            Rf_error("zufuzz: the AFL sink needs a raw vector or a map pointer");
        }

        if (n < 2 || !zf_map_size_ok((size_t) n)) {
            Rf_error(
                "zufuzz: the AFL coverage map must be a power of two in size, "
                "not %.0f bytes", (double) n
            );
        }
    }

    zf_release_holder();
    if (mode == ZUFUZZ_SINK_AFL && TYPEOF(map_) == RAWSXP) {
        R_PreserveObject(map_);
        zf_afl_holder = map_;
    }
    zf_sink_attach(mode, map, (size_t) n);
    return Rf_ScalarInteger(zf_sink_mode());
}

/* Tests only: the AFL sink's previous-location state. */
SEXP zufuzz_sink_prev(void) {
    return Rf_ScalarInteger((int) zf_sink_prev());
}

/* From R_unload_zufuzz(): free the region and release the preserved map. */
void zufuzz_counters_unload(void) {
    zf_release_holder();
    zf_counters_clear();
}

SEXP zufuzz_sink_mode(void) {
    return Rf_ScalarInteger(zf_sink_mode());
}

SEXP zufuzz_is_frozen(void) {
    return Rf_ScalarLogical(zf_counters_frozen());
}

/* Test and development only: lets the suite exercise the freeze rule more
 * than once in a session. An engine never thaws a region. */
SEXP zufuzz_thaw(void) {
    zf_release_holder();
    zf_counters_thaw();
    return R_NilValue;
}

/* Proves the registration path the companion will use, without building a
 * second package inside R CMD check: resolve the accessor through
 * R_GetCCallable exactly as the companion does, and report the region it
 * reports. Returns the number of counters it can see. */
SEXP zufuzz_region_via_ccallable(void) {
    void (*accessor)(uint8_t **, uint8_t **) =
        (void (*)(uint8_t **, uint8_t **))
        R_GetCCallable("zufuzz", "zufuzz_counter_region");

    uint8_t *start = NULL;
    uint8_t *end = NULL;
    accessor(&start, &end);

    if (start == NULL || end == NULL) {
        return Rf_ScalarReal(0);
    }
    return Rf_ScalarReal((double) (end - start));
}

#endif /* ZUFUZZ_CORE_ONLY */
