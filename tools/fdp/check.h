// zufuzz's FuzzedDataProvider against LLVM's, and the counters against a
// model (#62, #53, #54).
//
// One oracle, two drivers: driver.cpp feeds it random inputs, method by
// method, and harness.cpp lets libFuzzer feed it. Every check builds a
// zufuzz provider (src/fdp.c, compiled with ZUFUZZ_CORE_ONLY) and an LLVM
// one (FuzzedDataProvider.h, vendored from llvmorg-18.1.8, see PROVENANCE)
// over the same bytes, makes the same call on both, and compares the value
// and the bytes left. A difference that is not one of the deviations below
// aborts with the method, the arguments and the input.
//
// The deviations, each a decision recorded in design section 11:
//
//   D1 consume_int(bits) is LLVM's ConsumeIntegralInRange<uint32_t>(0,
//      2^bits - 1) read as an int32, except that INT32_MIN (R's NA) becomes
//      INT32_MIN + 1. It is not ConsumeIntegral<int32_t>(), which adds
//      INT32_MIN to the same bytes: the bit pattern is kept, so 0 bytes are 0.
//   D2 consume_probability() is the top 53 bits over 2^53, in [0, 1); LLVM
//      divides all 64 by 2^64 - 1 and can return 1. Same bytes consumed;
//      the values differ by at most 2^-52.
//   D3 consume_number_in_range() inherits D2, and clamps to [min, max].
//      It splits the range in two when max - min overflows; LLVM when
//      max > min + DBL_MAX, which rounds differently near DBL_MAX. Where
//      the two tests disagree the byte counts differ, and only the range is
//      checked.
//   D4 Reversed bounds are swapped (both range methods); LLVM aborts. The
//      check sorts them before calling LLVM.
//   D5 Integer bounds must be whole numbers from -INT32_MAX to INT32_MAX
//      (#40); LLVM takes any int32, and INT32_MIN would be R's NA.
//   D6 consume_double() is not ConsumeFloatingPoint<double>(): an optional
//      selector byte for NaN, NA, +-Inf and +-0, then the next 8 bytes as
//      the double's own bits, so that every finite double is reachable; a
//      non-finite pattern is folded into [0, 1). It is checked against that
//      specification, read through LLVM's own ConsumeIntegral calls.
//   D7 consume_string() is ConsumeBytes() then zufuzz's UTF-8 filter
//      (RFC 3629, NULs dropped); LLVM has no such filter. The filter is
//      checked against a second decoder written from RFC 3629's table.

#ifndef ZUFUZZ_FDP_CHECK_H
#define ZUFUZZ_FDP_CHECK_H

#include <cfloat>
#include <cinttypes>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "FuzzedDataProvider.h"
#include "zufuzz_core.h"

namespace zfcheck {

// What a check reports when it fails: the input, then abort(), which is
// what both libFuzzer and the driver read as a finding.
struct Input {
    const uint8_t *data;
    size_t size;
};

[[noreturn]] inline void fail(const Input &in, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    std::fprintf(stderr, "zufuzz fdp check: ");
    std::vfprintf(stderr, fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "\n  input (%zu bytes):", in.size);
    for (size_t i = 0; i < in.size && i < 256; i++) {
        std::fprintf(stderr, " %02x", in.data[i]);
    }
    std::fprintf(stderr, "\n");
    std::abort();
}

// Counts of the deviations met, so the driver can show each was reached.
struct Tally {
    unsigned long checks[16] = {0};
    unsigned long d1_na = 0;        // consume_int gave INT32_MIN + 1 for NA
    unsigned long d3_split = 0;     // the split tests disagreed
    unsigned long d4_swapped = 0;   // reversed bounds
    unsigned long d5_refused = 0;   // integer bounds refused
    unsigned long d6_special = 0;   // a special value selected
    unsigned long d7_dropped = 0;   // the filter dropped a byte
};

// One provider of each kind over the same bytes.
struct Pair {
    zufuzz_fdp *z;
    FuzzedDataProvider l;
    Input in;
    // Set when a listed deviation leaves the two cursors in different
    // places (D3), after which a sequence cannot go on comparing them.
    bool diverged = false;
    Pair(const uint8_t *data, size_t size)
        : z(zf_fdp_new(data, size)), l(data, size), in{data, size} {
        if (z == nullptr) {
            std::fprintf(stderr, "zufuzz fdp check: out of memory\n");
            std::abort();
        }
    }
    ~Pair() { zf_fdp_free(z); }
    Pair(const Pair &) = delete;
    Pair &operator=(const Pair &) = delete;

    void same_remaining(const char *what) {
        size_t a = zf_fdp_remaining(z), b = l.remaining_bytes();
        if (a != b) {
            fail(in, "%s: %zu bytes left, LLVM %zu", what, a, b);
        }
    }
};

// -- the methods ------------------------------------------------------------

enum Method {
    M_BYTES,
    M_INT_IN_RANGE,
    M_INT,
    M_BOOL,
    M_PROBABILITY,
    M_NUMBER_IN_RANGE,
    M_DOUBLE,
    M_STRING,
    M_REMAINING,
    M_RESET,
    M_COUNT
};

static const char *const method_name[M_COUNT] = {
    "consume_bytes",        "consume_int_in_range", "consume_int",
    "consume_bool",         "consume_probability",  "consume_number_in_range",
    "consume_double",       "consume_string",       "consume_remaining_bytes",
    "reset"};

// The arguments a call takes. A driver draws them at random; the harness
// reads them from its input.
struct Args {
    double n = 0;
    double lo = 0, hi = 0;
    int bits = 32;
    int allow_special = 1;
};

inline void bytes(Pair &p, double n, Tally &t) {
    if (std::isnan(n)) {
        return; // refused by the R layer before the core is reached
    }
    size_t take = 0;
    const uint8_t *got = zf_fdp_bytes(p.z, n, &take);
    std::vector<uint8_t> want;
    if (n == INFINITY) {
        want = p.l.ConsumeRemainingBytes<uint8_t>();
    } else {
        size_t k = (n <= 0) ? 0 : (n >= 1e18 ? SIZE_MAX : (size_t) n);
        want = p.l.ConsumeBytes<uint8_t>(k);
    }
    if (take != want.size() || (take && std::memcmp(got, want.data(), take))) {
        fail(p.in, "consume_bytes(%g): %zu bytes, LLVM %zu, or different", n,
             take, want.size());
    }
    p.same_remaining("consume_bytes");
    t.checks[M_BYTES]++;
}

inline void int_in_range(Pair &p, double lo, double hi, Tally &t) {
    if (!zf_fdp_int_bound_ok(lo) || !zf_fdp_int_bound_ok(hi)) {
        // D5. Bounds outside [-INT32_MAX, INT32_MAX], or not whole, are
        // refused; the refusal must not be for a bound an R integer holds.
        bool holds = std::isfinite(lo) && std::isfinite(hi) &&
                     lo == std::floor(lo) && hi == std::floor(hi) &&
                     lo >= -INT32_MAX && lo <= INT32_MAX &&
                     hi >= -INT32_MAX && hi <= INT32_MAX;
        if (holds) {
            fail(p.in, "consume_int_in_range(%.17g, %.17g) refused", lo, hi);
        }
        t.d5_refused++;
        return;
    }
    if (lo > hi) {
        t.d4_swapped++;
    }
    int32_t a = (int32_t) std::fmin(lo, hi), b = (int32_t) std::fmax(lo, hi);
    int32_t got = zf_fdp_int_in_range(p.z, (int64_t) lo, (int64_t) hi);
    int32_t want = p.l.ConsumeIntegralInRange<int32_t>(a, b);
    if (got == INT32_MIN) {
        fail(p.in, "consume_int_in_range(%d, %d) returned NA", a, b);
    }
    if (got < a || got > b) {
        fail(p.in, "consume_int_in_range(%d, %d) = %d, out of range", a, b, got);
    }
    if (got != want) {
        fail(p.in, "consume_int_in_range(%d, %d) = %d, LLVM %d", a, b, got, want);
    }
    p.same_remaining("consume_int_in_range");
    t.checks[M_INT_IN_RANGE]++;
}

inline void int_bits(Pair &p, int bits, Tally &t) {
    if (!zf_fdp_bits_ok(bits)) {
        if (bits >= 1 && bits <= 32) {
            fail(p.in, "consume_int(%d) refused", bits);
        }
        return;
    }
    uint32_t mask = bits == 32 ? UINT32_MAX : ((uint32_t) 1 << bits) - 1;
    int32_t got = zf_fdp_int(p.z, bits);
    int32_t want = (int32_t) p.l.ConsumeIntegralInRange<uint32_t>(0, mask);
    if (want == INT32_MIN) { // D1
        want = INT32_MIN + 1;
        t.d1_na++;
    }
    if (got != want) {
        fail(p.in, "consume_int(%d) = %d, LLVM %d", bits, got, want);
    }
    if (bits < 32 && (got < 0 || (uint32_t) got > mask)) {
        fail(p.in, "consume_int(%d) = %d, out of range", bits, got);
    }
    p.same_remaining("consume_int");
    t.checks[M_INT]++;
}

inline void boolean(Pair &p, Tally &t) {
    int got = zf_fdp_bool(p.z);
    int want = p.l.ConsumeBool() ? 1 : 0;
    if (got != want) {
        fail(p.in, "consume_bool() = %d, LLVM %d", got, want);
    }
    p.same_remaining("consume_bool");
    t.checks[M_BOOL]++;
}

inline void probability(Pair &p, Tally &t) {
    double got = zf_fdp_probability(p.z);
    double want = p.l.ConsumeProbability<double>();
    // D2.
    if (!(got >= 0 && got < 1)) {
        fail(p.in, "consume_probability() = %.17g, outside [0, 1)", got);
    }
    if (std::fabs(got - want) > 0x1p-52) {
        fail(p.in, "consume_probability() = %.17g, LLVM %.17g", got, want);
    }
    p.same_remaining("consume_probability");
    t.checks[M_PROBABILITY]++;
}

inline double ulp(double x) {
    x = std::fabs(x);
    return std::nextafter(x, INFINITY) - x;
}

inline void number_in_range(Pair &p, double lo, double hi, Tally &t) {
    if (!zf_fdp_double_bounds_ok(lo, hi)) {
        if (std::isfinite(lo) && std::isfinite(hi)) {
            fail(p.in, "consume_number_in_range(%.17g, %.17g) refused", lo, hi);
        }
        return;
    }
    if (lo > hi) {
        t.d4_swapped++;
    }
    double a = std::fmin(lo, hi), b = std::fmax(lo, hi);
    double got = zf_fdp_double_in_range(p.z, lo, hi);
    double want = p.l.ConsumeFloatingPointInRange<double>(a, b);
    if (!(got >= a && got <= b)) {
        fail(p.in, "consume_number_in_range(%.17g, %.17g) = %.17g, out of range",
             a, b, got);
    }
    bool z_split = !std::isfinite(b - a);
    bool l_split = b > 0 && a < 0 && b > a + DBL_MAX;
    if (z_split != l_split) { // D3: only the range is comparable
        t.d3_split++;
        p.diverged = zf_fdp_remaining(p.z) != p.l.remaining_bytes();
        t.checks[M_NUMBER_IN_RANGE]++;
        return;
    }
    // A split range is wider than DBL_MAX, so its tolerance is taken from
    // the half: doubling the half first made it Inf, and then any value in
    // [a, b] passed (a mutant that summed the halves survived, #133).
    double scaled = z_split ? (b / 2.0 - a / 2.0) * 0x1p-50 : (b - a) * 0x1p-51;
    double tol = scaled + 4 * ulp(std::fmax(std::fabs(a), std::fabs(b)));
    if (!(std::fabs(got - want) <= tol)) {
        fail(p.in, "consume_number_in_range(%.17g, %.17g) = %.17g, LLVM %.17g",
             a, b, got, want);
    }
    p.same_remaining("consume_number_in_range");
    t.checks[M_NUMBER_IN_RANGE]++;
}

inline void dbl(Pair &p, int allow_special, Tally &t) {
    int special = ZF_FDP_VALUE;
    double got = zf_fdp_double(p.z, allow_special, &special);
    // D6: the specification, with the bytes read by LLVM's own calls.
    int want_special = ZF_FDP_VALUE;
    double want = 0;
    bool decided = false;
    if (allow_special) {
        switch (p.l.ConsumeIntegral<uint8_t>() % 16) {
        case 0: want_special = ZF_FDP_NAN; decided = true; break;
        case 1: want = INFINITY; decided = true; break;
        case 2: want = -INFINITY; decided = true; break;
        case 3: want_special = ZF_FDP_NA; decided = true; break;
        case 4: want = -0.0; decided = true; break;
        case 5: want = 0.0; decided = true; break;
        default: break;
        }
    }
    if (decided) {
        t.d6_special++;
    } else {
        uint64_t raw = p.l.ConsumeIntegral<uint64_t>();
        std::memcpy(&want, &raw, sizeof want);
        if (!std::isfinite(want)) {
            want = (double) (raw >> 11) / 9007199254740992.0;
        }
    }
    if (special != want_special ||
        (special == ZF_FDP_VALUE && std::memcmp(&got, &want, sizeof got))) {
        fail(p.in, "consume_double(%d) = %.17g (special %d), expected %.17g (%d)",
             allow_special, got, special, want, want_special);
    }
    if (!allow_special && (special != ZF_FDP_VALUE || !std::isfinite(got))) {
        fail(p.in, "consume_double(FALSE) = %.17g, not finite", got);
    }
    p.same_remaining("consume_double");
    t.checks[M_DOUBLE]++;
}

// RFC 3629's table, written as a decoder rather than as zufuzz's byte
// ranges: decode a code point, then refuse overlong forms, surrogates and
// values past U+10FFFF. Returns the length of the well-formed sequence at
// `s`, or 0.
inline size_t utf8_sequence(const uint8_t *s, size_t n) {
    uint8_t b = s[0];
    size_t len;
    uint32_t cp, min;
    if (b < 0x80) {
        return b == 0 ? 0 : 1;
    } else if ((b & 0xE0) == 0xC0) {
        len = 2; cp = b & 0x1F; min = 0x80;
    } else if ((b & 0xF0) == 0xE0) {
        len = 3; cp = b & 0x0F; min = 0x800;
    } else if ((b & 0xF8) == 0xF0) {
        len = 4; cp = b & 0x07; min = 0x10000;
    } else {
        return 0;
    }
    if (n < len) {
        return 0;
    }
    for (size_t k = 1; k < len; k++) {
        if ((s[k] & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (s[k] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return 0;
    }
    return len;
}

inline std::vector<uint8_t> utf8_reference(const uint8_t *s, size_t n) {
    std::vector<uint8_t> out;
    size_t i = 0;
    while (i < n) {
        size_t len = utf8_sequence(s + i, n - i);
        if (len == 0) {
            i++;
            continue;
        }
        out.insert(out.end(), s + i, s + i + len);
        i += len;
    }
    return out;
}

inline void utf8(const Input &in, const uint8_t *s, size_t n, Tally &t) {
    // The input is followed by bytes a filter that reads past its end would
    // keep, so the read shows even in a build without ASan (mutation
    // testing): continuation bytes for a sequence that reads its tail past
    // the end, and an ASCII byte for a loop that reads one lead byte past it
    // (#134), which drops a stray continuation byte.
    std::vector<uint8_t> want = utf8_reference(s, n);
    const uint8_t pads[] = {0xbf, 'A'};
    for (uint8_t pad : pads) {
        std::vector<uint8_t> padded(s, s + n);
        padded.insert(padded.end(), 4, pad);
        std::vector<uint8_t> got(n + 5);
        size_t kept = zf_utf8_filter(padded.data(), n, got.data());
        if (kept != want.size() ||
            (kept && std::memcmp(got.data(), want.data(), kept))) {
            fail(in,
                 "the UTF-8 filter kept %zu bytes, the RFC 3629 decoder %zu "
                 "(input followed by 0x%02x)",
                 kept, want.size(), pad);
        }
    }
    t.d7_dropped += n - want.size();
}

inline void string(Pair &p, double n, Tally &t) {
    if (std::isnan(n)) {
        return;
    }
    size_t take = 0;
    const uint8_t *got = zf_fdp_bytes(p.z, n, &take);
    std::vector<uint8_t> raw = n == INFINITY
        ? p.l.ConsumeRemainingBytes<uint8_t>()
        : p.l.ConsumeBytes<uint8_t>(n <= 0 ? 0 : (n >= 1e18 ? SIZE_MAX : (size_t) n));
    if (take != raw.size() || (take && std::memcmp(got, raw.data(), take))) {
        fail(p.in, "consume_string(%g) took %zu bytes, LLVM %zu", n, take,
             raw.size());
    }
    utf8(p.in, got, take, t);
    p.same_remaining("consume_string");
    t.checks[M_STRING]++;
}

inline void remaining(Pair &p, Tally &t) {
    size_t take = 0;
    const uint8_t *got = zf_fdp_bytes(p.z, INFINITY, &take);
    std::vector<uint8_t> want = p.l.ConsumeRemainingBytes<uint8_t>();
    if (take != want.size() || (take && std::memcmp(got, want.data(), take))) {
        fail(p.in, "consume_remaining_bytes() took %zu, LLVM %zu", take,
             want.size());
    }
    p.same_remaining("consume_remaining_bytes");
    t.checks[M_REMAINING]++;
}

// One call of `m` on the pair, with its arguments.
inline void call(Pair &p, int m, const Args &a, Tally &t) {
    switch (m) {
    case M_BYTES: bytes(p, a.n, t); break;
    case M_INT_IN_RANGE: int_in_range(p, a.lo, a.hi, t); break;
    case M_INT: int_bits(p, a.bits, t); break;
    case M_BOOL: boolean(p, t); break;
    case M_PROBABILITY: probability(p, t); break;
    case M_NUMBER_IN_RANGE: number_in_range(p, a.lo, a.hi, t); break;
    case M_DOUBLE: dbl(p, a.allow_special, t); break;
    case M_STRING: string(p, a.n, t); break;
    case M_REMAINING: remaining(p, t); break;
    default: break;
    }
}

// reset(): consuming again after it gives what a fresh provider gives.
inline void reset(const uint8_t *data, size_t size, int m, const Args &a,
                  Tally &t) {
    Pair once(data, size);
    call(once, m, a, t);
    size_t left = zf_fdp_remaining(once.z);
    zf_fdp_reset(once.z);
    if (zf_fdp_remaining(once.z) != size) {
        fail(once.in, "reset() left %zu of %zu bytes", zf_fdp_remaining(once.z),
             size);
    }
    // The reset provider against a fresh LLVM one: swap it into a new pair.
    Pair again(data, size);
    zufuzz_fdp *swap = again.z;
    again.z = once.z;
    once.z = swap;
    call(again, m, a, t);
    if (zf_fdp_remaining(again.z) != left) {
        fail(again.in, "%s after reset() left %zu bytes, before it %zu",
             method_name[m], zf_fdp_remaining(again.z), left);
    }
    t.checks[M_RESET]++;
}

// -- the counters against a model ------------------------------------------

// The documented behaviour of counters.c (its header comment's table),
// written again: a second implementation to compare the real one with.
struct CounterModel {
    std::vector<uint8_t> region;
    bool has_region = false;
    bool frozen = false;
    int sink = ZUFUZZ_SINK_NONE;
    uint8_t *map = nullptr; // the real map; the model keeps its own copy
    std::vector<uint8_t> map_model;
    uint32_t prev = 0;
};

enum CounterOp {
    C_ALLOC, C_PROBE, C_RESET, C_ATTACH_NONE, C_ATTACH_AFL, C_ATTACH_LIBFUZZER,
    C_THAW, C_FORGET, C_FORGET_OTHER, C_CHILD_RESET, C_HOOK, C_CLEAR, C_OPS
};

// How often the comparison hook ran (a function, not an inline variable,
// so the header builds as C++14 too).
inline int &hook_calls() {
    static int n = 0;
    return n;
}
// What the hook was last given, to check it arrives unchanged.
struct HookSeen {
    int kind;
    uint32_t site;
    const void *a, *b;
    size_t an, bn;
};
inline HookSeen &hook_seen() {
    static HookSeen h = {0, 0, nullptr, nullptr, 0, 0};
    return h;
}
inline void hook(int kind, uint32_t site, const void *a, size_t an,
                 const void *b, size_t bn) {
    hook_calls()++;
    hook_seen() = {kind, site, a, b, an, bn};
}

// Applies one operation to the real counters and to the model, then
// compares everything observable. `maps` holds the AFL maps the operations
// may attach; `arg` is the operation's number (a size, an id, a map index).
inline void counter_op(CounterModel &m, int op, uint32_t arg,
                       std::vector<std::vector<uint8_t>> &maps,
                       const Input &in) {
    switch (op) {
    case C_ALLOC: {
        size_t n = arg % 300;
        int rc = zf_counters_alloc(n);
        int want = m.frozen ? ZF_COUNTERS_FROZEN : ZF_COUNTERS_OK;
        if (rc != want) {
            fail(in, "counters: alloc(%zu) returned %d, model %d", n, rc, want);
        }
        if (!m.frozen) {
            m.region.assign(n, 0);
            m.has_region = n > 0;
        }
        break;
    }
    case C_PROBE: {
        uint32_t id = arg;
        zf_probe_hit(id);
        if (m.sink == ZUFUZZ_SINK_AFL) {
            if (m.map != nullptr) {
                size_t mask = m.map_model.size() - 1;
                m.map_model[(id ^ m.prev) & mask]++;
                m.prev = id >> 1;
            }
        } else if (m.has_region && id < m.region.size()) {
            if (m.sink == ZUFUZZ_SINK_NONE) {
                if (m.region[id] != 255) m.region[id]++;
            } else {
                m.region[id]++;
            }
        }
        break;
    }
    case C_RESET:
        zf_counters_reset();
        std::fill(m.region.begin(), m.region.end(), 0);
        m.prev = 0;
        break;
    case C_ATTACH_NONE:
    case C_ATTACH_LIBFUZZER:
        zf_sink_attach(op == C_ATTACH_NONE ? ZUFUZZ_SINK_NONE
                                           : ZUFUZZ_SINK_LIBFUZZER,
                       nullptr, 0);
        m.sink = op == C_ATTACH_NONE ? ZUFUZZ_SINK_NONE : ZUFUZZ_SINK_LIBFUZZER;
        m.map = nullptr;
        m.map_model.clear();
        m.prev = 0;
        m.frozen = true;
        break;
    case C_ATTACH_AFL: {
        std::vector<uint8_t> &map = maps[arg % maps.size()];
        if (!zf_map_size_ok(map.size())) {
            fail(in, "counters: a map of %zu bytes refused", map.size());
        }
        zf_sink_attach(ZUFUZZ_SINK_AFL, map.data(), map.size());
        m.sink = ZUFUZZ_SINK_AFL;
        m.map = map.data();
        m.map_model = map;
        m.prev = 0;
        m.frozen = true;
        break;
    }
    case C_THAW:
        zf_counters_thaw();
        m.frozen = false;
        m.sink = ZUFUZZ_SINK_NONE;
        m.map = nullptr;
        m.map_model.clear();
        m.prev = 0;
        break;
    case C_FORGET:
    case C_FORGET_OTHER: {
        const uint8_t *which = op == C_FORGET ? m.map : maps[arg % maps.size()].data() + 1;
        zufuzz_sink_forget(which);
        if (which != nullptr && which == m.map) {
            m.sink = ZUFUZZ_SINK_NONE;
            m.map = nullptr;
            m.map_model.clear();
            m.prev = 0;
        }
        break;
    }
    case C_CHILD_RESET:
        zufuzz_sink_child_reset();
        m.prev = 0;
        break;
    case C_HOOK: {
        int before = hook_calls();
        bool on = arg & 1;
        static const char lhs[] = "abc", rhs[] = "zufuzz";
        int kind = 1 + (int) ((arg >> 1) % 3);
        uint32_t site = (uint32_t) (arg >> 3);
        zufuzz_set_cmp_hook(on ? hook : nullptr);
        if (zufuzz_cmp_hooked() != (int) on) {
            fail(in, "counters: zufuzz_cmp_hooked() says %d, not %d",
                 zufuzz_cmp_hooked(), (int) on);
        }
        zufuzz_trace_cmp(kind, site, lhs, 3, rhs, 6);
        if (hook_calls() != before + (on ? 1 : 0)) {
            fail(in, "counters: the comparison hook ran %d times, not %d",
                 hook_calls() - before, on ? 1 : 0);
        }
        const HookSeen &h = hook_seen();
        if (on && (h.kind != kind || h.site != site || h.a != lhs ||
                   h.an != 3 || h.b != rhs || h.bn != 6)) {
            fail(in, "counters: the comparison hook was not given its "
                 "arguments unchanged");
        }
        break;
    }
    case C_CLEAR:
        zf_counters_clear();
        m = CounterModel();
        if (zufuzz_cmp_hooked()) {
            fail(in, "counters: clearing left the comparison hook installed");
        }
        break;
    default:
        break;
    }

    // Everything observable.
    size_t n = 0;
    const uint8_t *region = zf_counters_region(&n);
    if (n != m.region.size() || (region == nullptr) != !m.has_region ||
        (n && std::memcmp(region, m.region.data(), n))) {
        fail(in, "counters: after op %d the region differs from the model "
             "(%zu sites, model %zu)", op, n, m.region.size());
    }
    uint8_t *start = nullptr, *end = nullptr;
    zufuzz_counter_region(&start, &end);
    if (start != region || (start && (size_t) (end - start) != n) ||
        (!start && end)) {
        fail(in, "counters: the companion's accessor disagrees with the region");
    }
    if (zf_sink_mode() != m.sink || zf_counters_frozen() != (int) m.frozen ||
        zf_sink_prev() != m.prev) {
        fail(in, "counters: after op %d sink %d frozen %d prev %u, model %d %d %u",
             op, zf_sink_mode(), zf_counters_frozen(), zf_sink_prev(), m.sink,
             (int) m.frozen, m.prev);
    }
    if (m.map != nullptr &&
        std::memcmp(m.map, m.map_model.data(), m.map_model.size())) {
        fail(in, "counters: after op %d the AFL map differs from the model", op);
    }
}

} // namespace zfcheck

#endif // ZUFUZZ_FDP_CHECK_H
