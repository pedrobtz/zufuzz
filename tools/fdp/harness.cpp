// libFuzzer target for r-actions' fuzz.yml (fuzz.yaml, #54): the provider
// against LLVM's FuzzedDataProvider.h and the counters against a model,
// with the oracle of check.h -- every result in range, never NA, and equal
// to LLVM's outside the listed deviations. Built from src/fdp.c and
// src/counters.c with ZUFUZZ_CORE_ONLY, so without R.
//
// An input is a header, then the provider's bytes:
//
//   byte 0       the target: one of check.h's methods, a sequence of
//                calls, or the counters
//   bytes 1-24   the call's arguments (count, bounds, bits, allow_special)
//   the rest     the provider's input, or the counters' operations

#include "check.h"

using namespace zfcheck;

namespace {

// Reads the header from the front; zero once it runs out.
struct Reader {
    const uint8_t *p;
    size_t n;
    uint64_t take(size_t k) {
        uint64_t v = 0;
        for (size_t i = 0; i < k; i++) {
            v = (v << 8) | (n ? (n--, *p++) : 0);
        }
        return v;
    }
};

double as_double(uint64_t raw) {
    double x;
    std::memcpy(&x, &raw, sizeof x);
    return x;
}

// An integer bound: the int32 the bytes spell, or one of the values where
// the refusal and the range's ends lie.
double int_bound(uint8_t sel, uint64_t raw) {
    switch (sel % 8) {
    case 0: return (double) (int32_t) raw;
    case 1: return INT32_MIN;
    case 2: return INT32_MAX;
    case 3: return -INT32_MAX;
    case 4: return (double) (int32_t) raw + 0.5;
    case 5: return (double) (int64_t) raw;
    case 6: return (double) (raw % 300);
    default: return as_double(raw);
    }
}

double double_bound(uint8_t sel, uint64_t raw) {
    switch (sel % 8) {
    case 0: return as_double(raw);
    case 1: return DBL_MAX;
    case 2: return -DBL_MAX;
    case 3: return (raw & 1) ? DBL_MAX / 2 : -DBL_MAX / 2;
    case 4: return (double) (int32_t) raw;
    case 5: return 0;
    case 6: return std::nextafter(as_double(raw), (raw & 1) ? INFINITY : -INFINITY);
    default: return (double) (int64_t) raw / 65536.0;
    }
}

double count(uint8_t sel, uint32_t raw) {
    switch (sel % 6) {
    case 0: return -INFINITY;
    case 1: return INFINITY;
    case 2: return NAN;
    case 3: return (double) raw + 0.5;
    case 4: return -(double) raw;
    default: return (double) (raw % 64);
    }
}

Args read_args(Reader &r, bool integer) {
    Args a;
    uint8_t nsel = (uint8_t) r.take(1);
    a.n = count(nsel, (uint32_t) r.take(4));
    uint8_t lsel = (uint8_t) r.take(1);
    uint64_t lraw = r.take(8);
    uint8_t hsel = (uint8_t) r.take(1);
    uint64_t hraw = r.take(8);
    a.lo = integer ? int_bound(lsel, lraw) : double_bound(lsel, lraw);
    a.hi = integer ? int_bound(hsel, hraw) : double_bound(hsel, hraw);
    a.bits = (int) (r.take(1) % 36) - 1;
    a.allow_special = (int) (r.take(1) & 1);
    return a;
}

constexpr int T_SEQUENCE = M_COUNT;
constexpr int T_COUNTERS = M_COUNT + 1;
constexpr int T_UTF8 = M_COUNT + 2;
constexpr int T_COUNT = M_COUNT + 3;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Tally t;
    Reader r{data, size};
    int target = (int) (r.take(1) % T_COUNT);

    if (target == T_COUNTERS) {
        static std::vector<std::vector<uint8_t>> maps;
        if (maps.empty()) {
            for (size_t s : {2, 8, 64, 1024}) maps.emplace_back(s, 0);
        }
        for (auto &m : maps) std::fill(m.begin(), m.end(), 0);
        zf_counters_clear();
        CounterModel model;
        Input in{data, size};
        while (r.n >= 3) {
            int op = (int) (r.take(1) % C_OPS);
            uint32_t arg = (uint32_t) r.take(2);
            counter_op(model, op, arg, maps, in);
        }
        zf_counters_clear();
        return 0;
    }

    if (target == T_UTF8) {
        utf8(Input{data, size}, r.p, r.n, t);
        return 0;
    }

    if (target == T_SEQUENCE) {
        int calls = (int) (r.take(1) % 13);
        uint8_t methods[12];
        for (int k = 0; k < calls; k++) {
            methods[k] = (uint8_t) (r.take(1) % M_RESET);
        }
        // One set of integer bounds serves both range methods here.
        Args a = read_args(r, true);
        Pair p(r.p, r.n);
        for (int k = 0; k < calls && !p.diverged; k++) {
            call(p, methods[k], a, t);
        }
        return 0;
    }

    Args a = read_args(r, target == M_INT_IN_RANGE);
    if (target == M_RESET) {
        int m = (int) ((uint64_t) a.bits + 1) % M_RESET;
        reset(r.p, r.n, m, a, t);
        return 0;
    }
    Pair p(r.p, r.n);
    call(p, target, a, t);
    return 0;
}
