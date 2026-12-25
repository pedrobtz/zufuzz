/* FuzzedDataProvider: the byte-to-value mapping.
 *
 * Written exactly once, here, because "same bytes, same object" is the
 * invariant the whole structured-input design rests on (design section 11).
 * `fuzzed_data_provider()` and `draw()` are two front doors onto this code; a
 * second implementation in R would drift, and the drift would be silent --
 * corpora would stop meaning what they meant and nobody would notice until a
 * minimized artifact rendered as a different object.
 *
 * Two rules the whole file obeys:
 *
 *   Nothing here can error on any byte sequence. Input is adversarial by
 *   definition; a provider that throws is a defect in the harness reported as
 *   a defect in the target.
 *
 *   Exhaustion is a value, not a failure. Past the end, every method returns
 *   a well-defined zero-ish result and the cursor stops moving.
 *
 * Layout follows LLVM's FuzzedDataProvider: bytes are taken from the front,
 * integers from the back. Corpora and intuitions then carry over from Atheris
 * and from C++ harnesses. tools/fdp/ diffs every method against LLVM's
 * header, and design section 11 lists where zufuzz differs on purpose.
 *
 * Two layers. The core (zf_*, declared in zufuzz_core.h) is the mapping and
 * uses no R header: tools/fdp/ compiles it alone, with ZUFUZZ_CORE_ONLY, to
 * diff it against LLVM and to mutation-test it, and r-actions' fuzz.yml
 * fuzzes it the same way. The R entry points after it check arguments, turn
 * a refusal into a classed condition, and convert. They depend on nothing
 * but R's own API -- no engine, no counters -- which is what makes the
 * provider work in a live session, with no engine installed, and on Windows.
 */

#include "zufuzz_core.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* -- the core ------------------------------------------------------------ */

zufuzz_fdp *zf_fdp_new(const uint8_t *data, size_t n) {
    zufuzz_fdp *fdp = (zufuzz_fdp *) calloc(1, sizeof(zufuzz_fdp));
    if (fdp == NULL) {
        return NULL;
    }
    /* Copied rather than borrowed: the raw vector the caller passed may be
     * garbage collected, reused, or modified, and a provider that silently
     * changed meaning underneath a harness would break reproduction. */
    if (n > 0) {
        fdp->data = (uint8_t *) malloc(n);
        if (fdp->data == NULL) {
            free(fdp);
            return NULL;
        }
        memcpy(fdp->data, data, n);
    }
    fdp->len = n;
    fdp->front = 0;
    fdp->back = n;
    return fdp;
}

void zf_fdp_free(zufuzz_fdp *fdp) {
    if (fdp == NULL) {
        return;
    }
    free(fdp->data);
    free(fdp);
}

size_t zf_fdp_remaining(const zufuzz_fdp *fdp) {
    return (fdp->back > fdp->front) ? (fdp->back - fdp->front) : 0;
}

void zf_fdp_reset(zufuzz_fdp *fdp) {
    fdp->front = 0;
    fdp->back = fdp->len;
}

/* -- bytes, from the front ---------------------------------------------- */

const uint8_t *zf_fdp_bytes(zufuzz_fdp *fdp, double requested, size_t *take) {
    size_t available = zf_fdp_remaining(fdp);
    size_t n;
    if (requested <= 0) {
        n = 0;
    } else if (requested >= (double) available) {
        n = available; /* never more than there is */
    } else {
        n = (size_t) requested;
    }
    /* An empty provider has no buffer, and an offset applied to a null
     * pointer is undefined even when it is zero. */
    const uint8_t *start = (fdp->data != NULL) ? fdp->data + fdp->front : NULL;
    fdp->front += n;
    *take = n;
    return start;
}

/* -- integers, from the back -------------------------------------------- */

/* Big-endian from the back, so that consuming an integer and then consuming
 * bytes never overlap. Fewer bytes than asked for is not an error: the value
 * is simply built from what was there. */
static uint64_t fdp_take_back(zufuzz_fdp *fdp, size_t bytes) {
    uint64_t value = 0;
    for (size_t i = 0; i < bytes; i++) {
        if (zf_fdp_remaining(fdp) == 0) {
            break;
        }
        fdp->back--;
        value = (value << 8) | (uint64_t) fdp->data[fdp->back];
    }
    return value;
}

int zf_fdp_bits_ok(int bits) {
    return bits >= 1 && bits <= 32;
}

/* An R integer is 32-bit signed with NA_INTEGER at INT_MIN, so that one value
 * is excluded: a provider that returned NA would make every harness handle a
 * case the fuzzer invented rather than the target's own domain. */
int32_t zf_fdp_int(zufuzz_fdp *fdp, int bits) {
    size_t bytes = (size_t) ((bits + 7) / 8);
    uint64_t raw = fdp_take_back(fdp, bytes);

    if (bits < 32) {
        raw &= (((uint64_t) 1 << bits) - 1);
    }
    int32_t value = (int32_t) (uint32_t) raw;
    if (value == INT32_MIN) {
        value = INT32_MIN + 1;
    }
    return value;
}

/* Inclusive on both ends, uniform over the width.
 *
 * The bounds are checked rather than trusted (#40): each must be a whole
 * number an R integer can hold, [-2^31 + 1, 2^31 - 1], because NA_integer_
 * takes -2^31 and converting a double outside int's range to int is
 * undefined behaviour in C. The width is then computed in 64 bits, where
 * 2^32 - 1 fits, and the result cannot leave [lo, hi]. A reversed range is
 * swapped, not refused: fuzzed code computes its own bounds. */
int zf_fdp_int_bound_ok(double x) {
    return isfinite(x) && x == floor(x) && x >= -INT32_MAX && x <= INT32_MAX;
}

int32_t zf_fdp_int_in_range(zufuzz_fdp *fdp, int64_t lo, int64_t hi) {
    if (lo > hi) {
        int64_t swap = lo;
        lo = hi;
        hi = swap;
    }
    if (lo == hi) {
        return (int32_t) lo;
    }

    uint64_t width = (uint64_t) (hi - lo) + 1;
    size_t bytes = 0;
    for (uint64_t w = width - 1; w > 0; w >>= 8) {
        bytes++;
    }
    uint64_t raw = fdp_take_back(fdp, bytes);
    return (int32_t) (lo + (int64_t) (raw % width));
}

/* -- doubles -------------------------------------------------------------- */

int zf_fdp_double_bounds_ok(double lo, double hi) {
    return isfinite(lo) && isfinite(hi);
}

/* 53 bits is what a double can hold exactly, so the fraction is uniform over
 * representable values rather than over a subset of them. */
static double fdp_fraction(uint64_t raw) {
    return (double) (raw >> 11) / (double) ((uint64_t) 1 << 53);
}

/* A double in [lo, hi]. When hi - lo overflows (it is Inf for
 * (-DBL_MAX, DBL_MAX)), the range is split in two halves and one byte picks
 * the half, as LLVM's ConsumeFloatingPointInRange does (#40); that byte is
 * taken only in that case, so every other range consumes what it always
 * did. */
double zf_fdp_double_in_range(zufuzz_fdp *fdp, double lo, double hi) {
    if (lo > hi) {
        double swap = lo;
        lo = hi;
        hi = swap;
    }
    double range;
    double result = lo;
    if (!isfinite(hi - lo)) {
        range = hi / 2.0 - lo / 2.0;
        if (fdp_take_back(fdp, 1) & 1) {
            result += range;
        }
    } else {
        range = hi - lo;
    }
    result += fdp_fraction(fdp_take_back(fdp, 8)) * range;
    /* Rounding can carry a sum one ulp past an end. */
    if (result > hi) {
        result = hi;
    }
    if (result < lo) {
        result = lo;
    }
    return result;
}

double zf_fdp_probability(zufuzz_fdp *fdp) {
    return fdp_fraction(fdp_take_back(fdp, 8));
}

/* Never NA: a logical that might be NA makes every `if` in a harness a
 * potential error, which is the harness's bug and not the target's. */
int zf_fdp_bool(zufuzz_fdp *fdp) {
    return (int) (fdp_take_back(fdp, 1) & 1);
}

/* The special values are where real defects live -- NaN and NA_real_ take
 * different paths through most numeric code -- so they are reachable, but
 * only through one byte of the input, which keeps them findable by a mutator
 * rather than constant. NaN and NA are R's own bit patterns, so they are
 * reported through *special for the R layer to fill in. */
double zf_fdp_double(zufuzz_fdp *fdp, int allow_special, int *special) {
    *special = ZF_FDP_VALUE;
    if (allow_special) {
        uint64_t selector = fdp_take_back(fdp, 1);
        switch (selector % 16) {
        case 0:
            *special = ZF_FDP_NAN;
            return 0.0;
        case 1:
            return INFINITY;
        case 2:
            return -INFINITY;
        case 3:
            *special = ZF_FDP_NA;
            return 0.0;
        case 4:
            return -0.0;
        case 5:
            return 0.0;
        default:
            break;
        }
    }

    uint64_t raw = fdp_take_back(fdp, 8);
    double value;
    memcpy(&value, &raw, sizeof(value));
    if (!isfinite(value)) {
        /* A bit pattern that happens to be NaN or Inf would make
         * allow_special = FALSE a lie, so it is folded back into a finite
         * value rather than passed through. */
        value = fdp_fraction(raw);
    }
    return value;
}

/* -- UTF-8 filtering ----------------------------------------------------- */

/* Keep only well-formed UTF-8 sequences, drop everything else.
 *
 * Done here, in C, rather than with iconv(), because iconv's behaviour on
 * malformed input varies between platforms and even between builds -- and
 * "same bytes, same object" has to hold on Linux, macOS and Windows alike, or
 * a corpus stops meaning the same thing when it moves between machines.
 *
 * Strict RFC 3629: no overlong encodings, no surrogates, nothing above
 * U+10FFFF. A lenient decoder would accept sequences that R itself later
 * rejects, which just moves the problem.
 */
static int zf_continuation(uint8_t b) {
    return (b & 0xC0) == 0x80;
}

size_t zf_utf8_filter(const uint8_t *in, size_t n, uint8_t *out) {
    size_t kept = 0;
    size_t i = 0;

    while (i < n) {
        uint8_t b = in[i];
        size_t len = 0;

        if (b == 0x00) {
            /* R strings cannot hold a NUL at all. */
            i++;
            continue;
        } else if (b < 0x80) {
            len = 1;
        } else if (b >= 0xC2 && b <= 0xDF) {
            if (i + 1 < n && zf_continuation(in[i + 1])) len = 2;
        } else if (b == 0xE0) {
            if (i + 2 < n && in[i + 1] >= 0xA0 && in[i + 1] <= 0xBF &&
                zf_continuation(in[i + 2])) len = 3;
        } else if (b >= 0xE1 && b <= 0xEC) {
            if (i + 2 < n && zf_continuation(in[i + 1]) &&
                zf_continuation(in[i + 2])) len = 3;
        } else if (b == 0xED) {
            /* Surrogates U+D800..U+DFFF are not valid UTF-8. */
            if (i + 2 < n && in[i + 1] >= 0x80 && in[i + 1] <= 0x9F &&
                zf_continuation(in[i + 2])) len = 3;
        } else if (b >= 0xEE && b <= 0xEF) {
            if (i + 2 < n && zf_continuation(in[i + 1]) &&
                zf_continuation(in[i + 2])) len = 3;
        } else if (b == 0xF0) {
            if (i + 3 < n && in[i + 1] >= 0x90 && in[i + 1] <= 0xBF &&
                zf_continuation(in[i + 2]) && zf_continuation(in[i + 3])) len = 4;
        } else if (b >= 0xF1 && b <= 0xF3) {
            if (i + 3 < n && zf_continuation(in[i + 1]) &&
                zf_continuation(in[i + 2]) && zf_continuation(in[i + 3])) len = 4;
        } else if (b == 0xF4) {
            if (i + 3 < n && in[i + 1] >= 0x80 && in[i + 1] <= 0x8F &&
                zf_continuation(in[i + 2]) && zf_continuation(in[i + 3])) len = 4;
        }

        if (len == 0) {
            i++; /* not the start of anything well-formed: drop it */
            continue;
        }
        for (size_t k = 0; k < len; k++) {
            out[kept++] = in[i + k];
        }
        i += len;
    }
    return kept;
}

/* -- the R entry points --------------------------------------------------- */

#ifndef ZUFUZZ_CORE_ONLY

#include "zufuzz.h"

static void fdp_finalize(SEXP ptr) {
    zufuzz_fdp *fdp = (zufuzz_fdp *) R_ExternalPtrAddr(ptr);
    if (fdp == NULL) {
        return;
    }
    zf_fdp_free(fdp);
    R_SetExternalPtrAddr(ptr, NULL);
}

static zufuzz_fdp *fdp_from(SEXP ptr) {
    zufuzz_fdp *fdp = (TYPEOF(ptr) == EXTPTRSXP)
        ? (zufuzz_fdp *) R_ExternalPtrAddr(ptr) : NULL;
    if (fdp == NULL) {
        /* An external pointer comes back from serialize() or saveRDS() as
         * NULL: the bytes it pointed at belonged to another process. */
        zufuzz_abort_c(
            "zufuzz_invalid_provider",
            "zufuzz: this data provider is no longer valid (it was saved and "
            "restored, or its session ended); create a new one"
        );
    }
    return fdp;
}

/* The mapping's version, for the R face to check its own against. */
SEXP zufuzz_fdp_version(void) {
    return Rf_ScalarInteger(ZUFUZZ_PROVIDER_VERSION);
}

SEXP zufuzz_fdp_create(SEXP data_) {
    if (TYPEOF(data_) != RAWSXP) {
        Rf_error("zufuzz: a data provider needs a raw vector");
    }
    /* The R objects first, while no native memory is held: either of these
     * allocations can fail with a longjmp, and the provider would leak if
     * it already existed. Its finalizer ignores the NULL address. */
    SEXP ptr = PROTECT(R_MakeExternalPtr(NULL, R_NilValue, R_NilValue));
    R_RegisterCFinalizerEx(ptr, fdp_finalize, TRUE);

    zufuzz_fdp *fdp = zf_fdp_new(RAW(data_), (size_t) XLENGTH(data_));
    if (fdp == NULL) {
        /* The core freed what it had allocated, so nothing is held. */
        zufuzz_abort_c(
            "zufuzz_alloc_error",
            "zufuzz: cannot allocate memory for a data provider"
        );
    }
    R_SetExternalPtrAddr(ptr, fdp);
    UNPROTECT(1);
    return ptr;
}

SEXP zufuzz_fdp_remaining(SEXP ptr) {
    return Rf_ScalarReal((double) zf_fdp_remaining(fdp_from(ptr)));
}

SEXP zufuzz_fdp_consumed(SEXP ptr) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    return Rf_ScalarReal((double) (fdp->len - zf_fdp_remaining(fdp)));
}

SEXP zufuzz_fdp_bytes(SEXP ptr, SEXP n_) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    /* No count at all (a harness computing one and getting integer(0)) is
     * zero, as clamp_count() treats it. NA is refused: it is not a number of
     * bytes, and reading it as "all of them" consumed the input (#40). A
     * negative count, -Inf included, takes nothing; Inf takes the rest. */
    double requested = (XLENGTH(n_) == 0) ? 0 : Rf_asReal(n_);
    if (ISNAN(requested)) {
        zufuzz_abort_c("zufuzz_bad_argument", "zufuzz: a byte count must not be NA");
    }
    /* Sized on a copy of the cursor, so that a failed allocation leaves the
     * provider where it was. */
    zufuzz_fdp peek = *fdp;
    size_t take = 0;
    zf_fdp_bytes(&peek, requested, &take);
    SEXP out = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t) take));
    const uint8_t *start = zf_fdp_bytes(fdp, requested, &take);
    if (take > 0) {
        memcpy(RAW(out), start, take);
    }
    UNPROTECT(1);
    return out;
}

SEXP zufuzz_fdp_int(SEXP ptr, SEXP bits_) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    int bits = Rf_asInteger(bits_);
    if (bits == NA_INTEGER || !zf_fdp_bits_ok(bits)) {
        zufuzz_abort_c(
            "zufuzz_bad_argument",
            "zufuzz: `bits` must be a whole number from 1 to 32"
        );
    }
    return Rf_ScalarInteger(zf_fdp_int(fdp, bits));
}

static double fdp_int_bound(SEXP x_) {
    double x = Rf_asReal(x_);
    if (!zf_fdp_int_bound_ok(x)) {
        zufuzz_abort_c(
            "zufuzz_bad_argument",
            "zufuzz: the bounds must be whole numbers an R integer can hold, "
            "from -2147483647 to 2147483647"
        );
    }
    return x;
}

SEXP zufuzz_fdp_int_in_range(SEXP ptr, SEXP min_, SEXP max_) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    int64_t lo = (int64_t) fdp_int_bound(min_);
    int64_t hi = (int64_t) fdp_int_bound(max_);
    return Rf_ScalarInteger(zf_fdp_int_in_range(fdp, lo, hi));
}

SEXP zufuzz_fdp_double_in_range(SEXP ptr, SEXP min_, SEXP max_) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    double lo = Rf_asReal(min_);
    double hi = Rf_asReal(max_);
    if (!zf_fdp_double_bounds_ok(lo, hi)) {
        zufuzz_abort_c("zufuzz_bad_argument", "zufuzz: the range must be finite");
    }
    return Rf_ScalarReal(zf_fdp_double_in_range(fdp, lo, hi));
}

SEXP zufuzz_fdp_probability(SEXP ptr) {
    return Rf_ScalarReal(zf_fdp_probability(fdp_from(ptr)));
}

SEXP zufuzz_fdp_bool(SEXP ptr) {
    return Rf_ScalarLogical(zf_fdp_bool(fdp_from(ptr)));
}

SEXP zufuzz_fdp_double(SEXP ptr, SEXP allow_special_) {
    zufuzz_fdp *fdp = fdp_from(ptr);
    int special = ZF_FDP_VALUE;
    double value = zf_fdp_double(
        fdp, Rf_asLogical(allow_special_) == TRUE, &special
    );
    if (special == ZF_FDP_NAN) {
        value = R_NaN;
    } else if (special == ZF_FDP_NA) {
        value = NA_REAL;
    }
    return Rf_ScalarReal(value);
}

SEXP zufuzz_fdp_reset(SEXP ptr) {
    zf_fdp_reset(fdp_from(ptr));
    return R_NilValue;
}

SEXP zufuzz_utf8_filter(SEXP bytes_) {
    if (TYPEOF(bytes_) != RAWSXP) {
        Rf_error("zufuzz: expected a raw vector");
    }
    R_xlen_t n = XLENGTH(bytes_);
    SEXP out = PROTECT(Rf_allocVector(RAWSXP, n));
    size_t kept = zf_utf8_filter(RAW(bytes_), (size_t) n, RAW(out));
    SEXP trimmed = PROTECT(Rf_allocVector(RAWSXP, (R_xlen_t) kept));
    if (kept > 0) {
        memcpy(RAW(trimmed), RAW(out), kept);
    }
    UNPROTECT(2);
    return trimmed;
}

#endif /* ZUFUZZ_CORE_ONLY */
