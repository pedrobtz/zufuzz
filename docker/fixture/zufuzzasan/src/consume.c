#include <R.h>
#include <Rinternals.h>
#include <string.h>
#include <stdlib.h>

/* One defect, behind a four-byte magic prefix, so that reaching it is a
   coverage problem rather than a lottery. Everything else is a normal,
   correct path. */
SEXP C_consume(SEXP data) {
    R_xlen_t n = XLENGTH(data);
    const unsigned char *p = (const unsigned char *) RAW(data);

    if (n < 4) return ScalarInteger(0);
    if (!(p[0] == 'Z' && p[1] == 'U' && p[2] == 'F' && p[3] == 'Z'))
        return ScalarInteger(1);

    /* Reached only with the prefix: copy the remainder into a fixed 8-byte
       buffer without checking that it fits. */
    char *buf = (char *) malloc(8);
    if (buf == NULL) return ScalarInteger(-1);
    memcpy(buf, p + 4, (size_t)(n - 4));
    int out = (int) buf[0];
    free(buf);
    return ScalarInteger(out);
}

/* The undefined-behaviour twin, for UBSan: a signed addition that overflows,
   behind its own prefix. `volatile` keeps -O1 from folding it away. */
SEXP C_overflow(SEXP data) {
    R_xlen_t n = XLENGTH(data);
    const unsigned char *p = (const unsigned char *) RAW(data);

    if (n < 5) return ScalarInteger(0);
    if (!(p[0] == 'Z' && p[1] == 'U' && p[2] == 'U' && p[3] == 'B'))
        return ScalarInteger(1);

    volatile int big = 2147483647;
    int out = big + (int) p[4];
    return ScalarInteger(out);
}

/* The stack-overflow twin, for the use_sigaltstack question (design section
   10): behind its own prefix, recursion that ends only at the stack's end.
   Each frame keeps a buffer alive across the call, so the call is not a
   tail call and the frame is not optimized away. */
static int deepen(volatile char *prev, int depth) {
    volatile char frame[256];
    if (depth == 2147483647) return 0;
    frame[0] = (char) depth;
    frame[255] = prev != NULL ? prev[0] : 0;
    return deepen(frame, depth + 1) + frame[255];
}

SEXP C_recurse(SEXP data) {
    R_xlen_t n = XLENGTH(data);
    const unsigned char *p = (const unsigned char *) RAW(data);

    if (n < 4) return ScalarInteger(0);
    if (!(p[0] == 'Z' && p[1] == 'U' && p[2] == 'S' && p[3] == 'O'))
        return ScalarInteger(1);

    return ScalarInteger(deepen(NULL, 0));
}
