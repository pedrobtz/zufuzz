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

/* Comparison forwarding (design section 5, Stage 9).  The companion
 * installs a hook here that forwards operand bytes to libFuzzer's
 * __sanitizer_weak_hook_* functions.  Under every other sink there is no
 * hook, and a comparison site only evaluates its call. */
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

int zufuzz_cmp_hooked(void) {
    return zf_cmp_hook != NULL;
}

/* Called for each hint a comparison site gives. Forwards only when a
 * companion is attached; otherwise the comparison is simply not traced. */
void zufuzz_trace_cmp(int kind, uint32_t site, const void *a, size_t an,
                      const void *b, size_t bn) {
    if (zf_cmp_hook != NULL) {
        zf_cmp_hook(kind, site, a, an, b, bn);
    }
}

/* -- the R entry points --------------------------------------------------- */

#ifndef ZUFUZZ_CORE_ONLY

#include "zufuzz.h"

#include <R_ext/Rdynload.h>

/* The raw vector an AFL map borrows in tests, preserved while it is the
 * sink. Shared memory needs no holder: the supervisor owns it. */
static SEXP zf_afl_holder = NULL;

/* The call to R's cmp_hint(), built once and preserved, the namespace it is
 * evaluated in (reachable through R's namespace registry, so not
 * preserved), and the hints the test hook has recorded (a pairlist with a
 * dummy head), or NULL. The call names cmp_hint by symbol, so the binding
 * is read on each hint: a test's mock of it is the function that runs. */
static SEXP zf_hint_call = NULL;
static SEXP zf_hint_env = NULL;
static SEXP zf_recorded = NULL;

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
    /* Site ids reach C as R integers, so no site past 2^31 can be
     * addressed, and a larger region is refused before calloc(), which
     * under ASan aborts on such a size rather than returning NULL. This
     * also keeps a double past SIZE_MAX from being converted to size_t. */
    if (n > 2147483648.0) {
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
    if (zf_hint_call != NULL) {
        R_ReleaseObject(zf_hint_call);
        zf_hint_call = NULL;
    }
    zf_hint_env = NULL;
    if (zf_recorded != NULL) {
        R_ReleaseObject(zf_recorded);
        zf_recorded = NULL;
    }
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

/* -- comparison sites (Stage 9) -------------------------------------------
 *
 * A comparison site in instrumented code is
 *   .Call(<C_zufuzz_cmp>, id, info, quote(<the original call>), environment())
 * Its call is evaluated here, in the caller's frame, exactly as written: a
 * .Call adds no frame to sys.calls(), so conditions, dispatch, substitute()
 * and the stack are what they are uninstrumented (design section 5,
 * 2026-12-10). Only when a hook is installed, and only after the call has
 * returned, are its operands read for a hint, by cmp_hint() in R, which
 * evaluates nothing and signals nothing. */

/* In zufuzz's namespace, whose parents reach base's before the global
 * environment, so `quote` below is base's whatever the user defines. */
static SEXP zf_hint_body(void *data) {
    return Rf_eval((SEXP) data, zf_hint_env);
}

static SEXP zf_hint_error(SEXP cond, void *data) {
    (void) cond;
    (void) data;
    return R_NilValue;
}

/* Set while a hint is evaluated. cmp_hint() runs base R, and base R can be
 * instrumented (instrument_all(include_base = TRUE)): a comparison site
 * reached from inside a hint only evaluates its call, or each hint would
 * start another until the C stack ran out, and nested sites would rewrite
 * the one shared zf_hint_call under the evaluation using it (#156). */
static int zf_in_hint = 0;

/* cmp_hint() catches its own conditions; R_tryCatchError() is the
 * backstop, so that a hint can never turn into an error in the target. */
static SEXP zf_hint_guarded(void *data) {
    return R_tryCatchError(zf_hint_body, data, zf_hint_error, NULL);
}

/* Run on a return and on a longjmp (an interrupt) alike, so a hint left
 * either way neither switches hints off nor keeps the caller's frame and
 * value reachable from the preserved call. */
static void zf_hint_done(void *data, Rboolean jump) {
    (void) jump;
    for (SEXP a = CDR((SEXP) data); a != R_NilValue; a = CDR(a)) {
        SETCAR(a, R_NilValue);
    }
    zf_in_hint = 0;
}

SEXP zufuzz_cmp(SEXP site, SEXP info, SEXP call, SEXP rho) {
    if (TYPEOF(rho) != ENVSXP) {
        Rf_error("zufuzz: a comparison site needs its caller's environment");
    }
    SEXP value = PROTECT(Rf_eval(call, rho));
    if (zf_cmp_hook != NULL && !zf_in_hint) {
        if (zf_hint_call == NULL) {
            SEXP name = PROTECT(Rf_mkString("zufuzz"));
            zf_hint_env = R_FindNamespace(name);
            SEXP hc = PROTECT(Rf_allocVector(LANGSXP, 6));
            SETCAR(hc, Rf_install("cmp_hint"));
            R_PreserveObject(hc);
            zf_hint_call = hc;
            UNPROTECT(2);
        }
        /* The call and the value are quoted: an argument of the call is
         * evaluated, and either can be language. */
        SEXP q_call = PROTECT(Rf_lang2(R_QuoteSymbol, call));
        SEXP q_value = PROTECT(Rf_lang2(R_QuoteSymbol, value));
        SEXP args = CDR(zf_hint_call);
        SETCAR(args, site);
        SETCADR(args, info);
        SETCADDR(args, q_call);
        SETCADDDR(args, rho);
        SETCAD4R(args, q_value);
        SEXP cont = PROTECT(R_MakeUnwindCont());
        zf_in_hint = 1;
        R_UnwindProtect(zf_hint_guarded, zf_hint_call, zf_hint_done,
                        zf_hint_call, cont);
        UNPROTECT(3);
    }
    UNPROTECT(1);
    return value;
}

/* One hint, from cmp_hint(): raw a and b for BYTES and MEMMEM, one double
 * each, a whole number, for INT. */
SEXP zufuzz_cmp_send(SEXP kind_, SEXP site_, SEXP a, SEXP b) {
    int kind = Rf_asInteger(kind_);
    int site = Rf_asInteger(site_);
    if (site == NA_INTEGER || site < 0) {
        Rf_error("zufuzz: invalid comparison site id");
    }
    if (kind == ZUFUZZ_CMP_INT) {
        if (TYPEOF(a) != REALSXP || TYPEOF(b) != REALSXP || XLENGTH(a) != 1 ||
            XLENGTH(b) != 1) {
            Rf_error("zufuzz: an integer hint is two single numbers");
        }
        double x = REAL(a)[0], y = REAL(b)[0];
        /* Whole numbers in int64_t's range only: the conversion of anything
         * else is undefined. */
        if (!(x >= -9223372036854775808.0 && x < 9223372036854775808.0) ||
            !(y >= -9223372036854775808.0 && y < 9223372036854775808.0)) {
            return R_NilValue;
        }
        int64_t ia = (int64_t) x, ib = (int64_t) y;
        zufuzz_trace_cmp(kind, (uint32_t) site, &ia, sizeof ia, &ib,
                         sizeof ib);
        return R_NilValue;
    }
    if (kind != ZUFUZZ_CMP_BYTES && kind != ZUFUZZ_CMP_MEMMEM) {
        Rf_error("zufuzz: unknown comparison hint kind");
    }
    if (TYPEOF(a) != RAWSXP || TYPEOF(b) != RAWSXP) {
        Rf_error("zufuzz: a byte hint is two raw vectors");
    }
    zufuzz_trace_cmp(kind, (uint32_t) site, RAW(a), (size_t) XLENGTH(a),
                     RAW(b), (size_t) XLENGTH(b));
    return R_NilValue;
}

/* Tests only: whether a hook is installed, and a hook that records what it
 * is given, so the suite can see the hints without the companion. */

static void zf_record_hook(int kind, uint32_t site, const void *a, size_t an,
                           const void *b, size_t bn) {
    if (zf_recorded == NULL) {
        return;
    }
    /* Kept as a pairlist built in C: no R evaluation inside a hook. */
    SEXP ra = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t) an));
    SEXP rb = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t) bn));
    if (an > 0) {
        memcpy(RAW(ra), a, an);
    }
    if (bn > 0) {
        memcpy(RAW(rb), b, bn);
    }
    SEXP entry = PROTECT(Rf_allocVector(VECSXP, 4));
    SET_VECTOR_ELT(entry, 0, Rf_ScalarInteger(kind));
    SET_VECTOR_ELT(entry, 1, Rf_ScalarInteger((int) site));
    SET_VECTOR_ELT(entry, 2, ra);
    SET_VECTOR_ELT(entry, 3, rb);
    SEXP cell = PROTECT(Rf_cons(entry, CDR(zf_recorded)));
    SETCDR(zf_recorded, cell);
    UNPROTECT(4);
}

SEXP zufuzz_cmp_record(SEXP on_) {
    int on = Rf_asLogical(on_);
    SEXP out = R_NilValue;
    if (zf_recorded != NULL) {
        /* Newest first in the pairlist; oldest first in the result. */
        R_xlen_t n = 0;
        for (SEXP c = CDR(zf_recorded); c != R_NilValue; c = CDR(c)) {
            n++;
        }
        out = PROTECT(Rf_allocVector(VECSXP, n));
        for (SEXP c = CDR(zf_recorded); c != R_NilValue; c = CDR(c)) {
            SET_VECTOR_ELT(out, --n, CAR(c));
        }
        R_ReleaseObject(zf_recorded);
        zf_recorded = NULL;
        UNPROTECT(1);
    }
    PROTECT(out);
    if (on == TRUE) {
        SEXP head = PROTECT(Rf_cons(R_NilValue, R_NilValue));
        R_PreserveObject(head);
        zf_recorded = head;
        UNPROTECT(1);
        zufuzz_set_cmp_hook(zf_record_hook);
    } else {
        zufuzz_set_cmp_hook(NULL);
    }
    UNPROTECT(1);
    return out;
}

SEXP zufuzz_cmp_is_hooked(void) {
    return Rf_ScalarLogical(zufuzz_cmp_hooked());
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
