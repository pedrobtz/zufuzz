/* Allocation hooks for the driver's failure sweep (#52), with guard bytes.
 *
 * The Makefile compiles src/fdp.c and src/counters.c with malloc, calloc and
 * free renamed to these, and this file without, so the driver can fail any
 * one allocation the core makes and count the blocks still live afterwards:
 * a failed constructor must return NULL and hold nothing.
 *
 * Each block also carries guard bytes past its end, checked when it is
 * freed, so a write one past a region (a counter id equal to its size) is
 * caught in builds without ASan, as under mutation testing. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZF_HEAD 16
#define ZF_GUARD 16
#define ZF_GUARD_BYTE 0xa5

static void *zf_wrap(unsigned char *raw, size_t n) {
    if (raw == NULL) {
        return NULL;
    }
    memcpy(raw, &n, sizeof n);
    memset(raw + ZF_HEAD + n, ZF_GUARD_BYTE, ZF_GUARD);
    return raw + ZF_HEAD;
}

long zf_test_live = 0;     /* blocks allocated and not yet freed */
long zf_test_count = 0;    /* allocations attempted */
long zf_test_fail_at = 0;  /* the attempt to fail, counting from 1; 0 = none */

void *zf_test_malloc(size_t n) {
    if (++zf_test_count == zf_test_fail_at) {
        return NULL;
    }
    void *p = zf_wrap(malloc(ZF_HEAD + n + ZF_GUARD), n);
    if (p != NULL) {
        zf_test_live++;
    }
    return p;
}

void *zf_test_calloc(size_t n, size_t size) {
    if (++zf_test_count == zf_test_fail_at) {
        return NULL;
    }
    if (size != 0 && n > ((size_t) -1 - ZF_HEAD - ZF_GUARD) / size) {
        return NULL;
    }
    void *p = zf_wrap(calloc(1, ZF_HEAD + n * size + ZF_GUARD), n * size);
    if (p != NULL) {
        zf_test_live++;
    }
    return p;
}

void zf_test_free(void *p) {
    if (p == NULL) {
        return;
    }
    unsigned char *raw = (unsigned char *) p - ZF_HEAD;
    size_t n;
    memcpy(&n, raw, sizeof n);
    for (size_t k = 0; k < ZF_GUARD; k++) {
        if (raw[ZF_HEAD + n + k] != ZF_GUARD_BYTE) {
            fprintf(stderr, "FAIL: a %zu-byte block was written past its end\n", n);
            abort();
        }
    }
    zf_test_live--;
    free(raw);
}
