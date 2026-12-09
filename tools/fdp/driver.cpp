// The provider against LLVM's, method by method, on random inputs; the
// UTF-8 filter against an RFC 3629 decoder; every allocation of the core
// failed in turn; and the counters against a model (#62, #63, #52, #53).
//
//   make -C tools/fdp driver && tools/fdp/driver
//
// ZUFUZZ_FDP_RUNS sets the inputs per method (default 1,000,000, or the
// RUNS the Makefile was given) and ZUFUZZ_FDP_SEED the seed. It exits 0
// when every check holds, and aborts on the first difference that check.h
// does not list as a deviation. It is also the test mutation.yaml runs
// against each mutant of src/fdp.c and src/counters.c.

#include "check.h"

#ifndef ZF_FDP_RUNS
#define ZF_FDP_RUNS 1000000
#endif

extern "C" {
extern long zf_test_live, zf_test_count, zf_test_fail_at;
}

using namespace zfcheck;

namespace {

uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

uint64_t next() { // splitmix64
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

uint32_t below(uint32_t n) { return (uint32_t) (next() % n); }

// Bytes biased towards the values that end ranges and sequences.
uint8_t byte() {
    switch (below(8)) {
    case 0: return 0x00;
    case 1: return 0xff;
    case 2: return (uint8_t) (0x80 | below(0x40)); // a continuation byte
    case 3: return (uint8_t) (0xc0 | below(0x40)); // a lead byte
    default: return (uint8_t) next();
    }
}

std::vector<uint8_t> input() {
    size_t n = below(4) == 0 ? below(65) : below(25);
    std::vector<uint8_t> v(n);
    for (auto &b : v) b = byte();
    // Sometimes end in 0x80000000 read from the back: R's NA as an int32.
    if (below(16) == 0) {
        v.insert(v.end(), {0x00, 0x00, 0x00, 0x80});
    }
    return v;
}

double int_bound() {
    switch (below(14)) {
    case 0: return INT32_MIN;
    case 1: return -INT32_MAX;
    case 2: return INT32_MAX;
    case 3: return 0;
    case 4: return 1;
    case 5: return -1;
    case 6: return (double) (int32_t) next() + 0.5;
    case 7: return below(2) ? 3e9 : -3e9;
    case 8: return below(2) ? NAN : INFINITY;
    case 9: return (double) below(300);
    case 10: return (double) (int32_t) (next() >> 40);
    default: return (double) (int32_t) next();
    }
}

double double_bound() {
    double x;
    switch (below(14)) {
    case 0: return DBL_MAX;
    case 1: return -DBL_MAX;
    case 2: return DBL_MAX / 2 * (below(2) ? 1 : -1);
    case 3: return std::nextafter(DBL_MAX / 2, 0) * (below(2) ? 1 : -1);
    case 4: return 0;
    case 5: return below(2) ? 1 : -1;
    case 6: return DBL_MIN * (below(2) ? 1 : -1);
    case 7: return below(2) ? NAN : -INFINITY;
    case 8: return ((double) next() / 18446744073709551616.0 - 0.5) * 2e6;
    case 9: return 1e308 * (below(2) ? 1 : -1);
    default: {
        uint64_t raw = next();
        std::memcpy(&x, &raw, sizeof x);
        return x;
    }
    }
}

double count(size_t size) {
    switch (below(10)) {
    case 0: return -INFINITY;
    case 1: return -1;
    case 2: return 0;
    case 3: return INFINITY;
    case 4: return NAN;
    case 5: return 1e30;
    case 6: return (double) size;
    case 7: return below(10) + 0.5;
    default: return (double) below((uint32_t) size + 4);
    }
}

Args args(size_t size) {
    Args a;
    a.n = count(size);
    if (below(2)) {
        a.lo = int_bound();
        a.hi = below(3) == 0 ? a.lo + below(300) : int_bound();
    } else {
        a.lo = double_bound();
        a.hi = double_bound();
    }
    // Integer-range calls want integer bounds most of the time.
    a.bits = (int) below(35) - 1;
    a.allow_special = (int) below(2);
    return a;
}

Args int_args(size_t size) {
    Args a = args(size);
    a.lo = int_bound();
    a.hi = below(3) == 0 ? a.lo + below(300) : int_bound();
    return a;
}

void methods(unsigned long runs, Tally &t) {
    for (int m = 0; m < M_COUNT; m++) {
        for (unsigned long i = 0; i < runs; i++) {
            std::vector<uint8_t> d = input();
            Args a = m == M_INT_IN_RANGE ? int_args(d.size()) : args(d.size());
            if (m == M_RESET) {
                reset(d.data(), d.size(), (int) below(M_RESET), a, t);
            } else {
                Pair p(d.data(), d.size());
                call(p, m, a, t);
            }
        }
        std::printf("  %-24s %lu checks\n", method_name[m], t.checks[m]);
    }
}

// Calls in sequence on one provider, so each starts where the last ended.
void sequences(unsigned long runs, Tally &t) {
    for (unsigned long i = 0; i < runs; i++) {
        std::vector<uint8_t> d = input();
        Pair p(d.data(), d.size());
        int calls = (int) below(13);
        for (int k = 0; k < calls && !p.diverged; k++) {
            int m = (int) below(M_RESET);
            call(p, m, m == M_INT_IN_RANGE ? int_args(d.size()) : args(d.size()), t);
        }
    }
    std::printf("  %-24s %lu sequences\n", "sequences", runs);
}

void utf8_filter(unsigned long runs, Tally &t) {
    uint8_t s[4];
    Input in{s, 0};
    // Every sequence of one, two and three bytes; with fewer runs (under
    // mutation testing), the three-byte ones only after the lead bytes
    // where RFC 3629's table changes.
    static const uint8_t leads[] = {0x00, 0x7f, 0x80, 0xc1, 0xc2, 0xdf, 0xe0,
                                    0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1,
                                    0xf3, 0xf4, 0xf5, 0xff};
    bool every = runs >= 1000000;
    for (unsigned v = 0; v < (1u << 24); v++) {
        if (!every && v >= (1u << 16) &&
            !std::memchr(leads, (int) (v >> 16), sizeof leads)) {
            continue;
        }
        s[0] = (uint8_t) (v >> 16);
        s[1] = (uint8_t) (v >> 8);
        s[2] = (uint8_t) v;
        in.size = 3;
        utf8(in, s, 3, t);
        if (v < (1u << 16)) {
            utf8(in, s + 1, 2, t);
        }
    }
    // Four-byte leads with every second byte, and random tails.
    for (unsigned lead = 0xf0; lead <= 0xf7; lead++) {
        for (unsigned b1 = 0; b1 < 256; b1++) {
            for (int k = 0; k < 64; k++) {
                s[0] = (uint8_t) lead;
                s[1] = (uint8_t) b1;
                s[2] = byte();
                s[3] = byte();
                in.size = 4;
                utf8(in, s, 4, t);
            }
        }
    }
    for (unsigned long i = 0; i < runs; i++) {
        std::vector<uint8_t> d = input();
        Input r{d.data(), d.size()};
        utf8(r, d.data(), d.size(), t);
    }
    std::printf("  %-24s %s 1-3 byte input, 4-byte leads, %lu random\n",
                "utf8 filter", every ? "every" : "every 1-2 and edge 3", runs);
}

// Every allocation zf_fdp_new() and zf_counters_alloc() make, failed in
// turn: the constructor reports it and nothing stays allocated.
void allocation_failures() {
    const uint8_t data[16] = {1, 2, 3};
    int swept = 0;
    for (size_t n : {(size_t) 0, (size_t) 1, (size_t) 16}) {
        for (long k = 1;; k++) {
            long live = zf_test_live;
            zf_test_count = 0;
            zf_test_fail_at = k;
            zufuzz_fdp *p = zf_fdp_new(data, n);
            long attempts = zf_test_count;
            zf_test_fail_at = 0;
            if (p != nullptr) {
                zf_fdp_free(p);
                if (zf_test_live != live) {
                    std::fprintf(stderr, "zf_fdp_new(%zu) leaked\n", n);
                    std::abort();
                }
                if (k > attempts) break; // every allocation was failed once
                std::fprintf(stderr, "zf_fdp_new(%zu) ignored failed allocation %ld\n", n, k);
                std::abort();
            }
            if (zf_test_live != live) {
                std::fprintf(stderr,
                             "zf_fdp_new(%zu) leaked %ld block(s) when allocation %ld failed\n",
                             n, zf_test_live - live, k);
                std::abort();
            }
            swept++;
        }
    }
    // The counter region: a failed resize keeps the old region.
    zf_counters_clear();
    if (zf_counters_alloc(5) != ZF_COUNTERS_OK) std::abort();
    zf_probe_hit(2);
    size_t n0 = 0;
    const uint8_t *before = zf_counters_region(&n0);
    long live = zf_test_live;
    zf_test_count = 0;
    zf_test_fail_at = 1;
    int rc = zf_counters_alloc(7);
    zf_test_fail_at = 0;
    size_t n1 = 0;
    const uint8_t *after = zf_counters_region(&n1);
    if (rc != ZF_COUNTERS_NOMEM || after != before || n1 != n0 || after[2] != 1 ||
        zf_test_live != live) {
        std::fprintf(stderr, "zf_counters_alloc() did not survive a failed allocation\n");
        std::abort();
    }
    swept++;
    zf_counters_clear();
    if (zf_test_live != 0) {
        std::fprintf(stderr, "%ld block(s) still live after the sweep\n", zf_test_live);
        std::abort();
    }
    std::printf("  %-24s %d failed allocations, none leaked\n", "allocation failure",
                swept);
}

void counters(unsigned long runs) {
    std::vector<std::vector<uint8_t>> maps;
    for (size_t size : {2, 8, 64, 1024}) maps.emplace_back(size, 0);
    uint8_t none = 0;
    Input in{&none, 0};
    for (unsigned long i = 0; i < runs; i++) {
        zf_counters_clear();
        for (auto &m : maps) std::fill(m.begin(), m.end(), 0);
        CounterModel model;
        int ops = (int) below(60);
        for (int k = 0; k < ops; k++) {
            int op = (int) below(C_OPS);
            // Probes dominate, as they do in a campaign; ids straddle the region.
            if (below(2)) op = C_PROBE;
            uint32_t arg = below(4) == 0 ? (uint32_t) next() : below(320);
            // Now and then one site hit past 255, where `none` saturates
            // and libFuzzer wraps.
            int reps = (op == C_PROBE && below(16) == 0) ? 300 : 1;
            for (int r = 0; r < reps; r++) counter_op(model, op, arg, maps, in);
        }
    }
    zf_counters_clear();
    std::printf("  %-24s %lu sequences of operations\n", "counters", runs);
}

} // namespace

int main() {
    unsigned long runs = ZF_FDP_RUNS;
    if (const char *r = std::getenv("ZUFUZZ_FDP_RUNS")) runs = std::strtoul(r, nullptr, 10);
    if (const char *s = std::getenv("ZUFUZZ_FDP_SEED")) rng_state = std::strtoull(s, nullptr, 10);

    std::printf("zufuzz provider against LLVM FuzzedDataProvider.h, %lu inputs per method\n",
                runs);
    Tally t;
    methods(runs, t);
    sequences(runs / 10 + 1, t);
    utf8_filter(runs, t);
    allocation_failures();
    counters(runs / 10 + 1);
    std::printf("deviations met: D1 %lu, D3 %lu, D4 %lu, D5 %lu, D6 %lu, D7 %lu bytes\n",
                t.d1_na, t.d3_split, t.d4_swapped, t.d5_refused, t.d6_special,
                t.d7_dropped);
    std::printf("ok: no difference outside the listed deviations\n");
    return 0;
}
