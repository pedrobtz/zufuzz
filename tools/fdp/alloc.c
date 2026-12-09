/* Allocation hooks for the driver's failure sweep (#52).
 *
 * The Makefile compiles src/fdp.c and src/counters.c with malloc, calloc and
 * free renamed to these, and this file without, so the driver can fail any
 * one allocation the core makes and count the blocks still live afterwards:
 * a failed constructor must return NULL and hold nothing. */

#include <stddef.h>
#include <stdlib.h>

long zf_test_live = 0;     /* blocks allocated and not yet freed */
long zf_test_count = 0;    /* allocations attempted */
long zf_test_fail_at = 0;  /* the attempt to fail, counting from 1; 0 = none */

void *zf_test_malloc(size_t n) {
    if (++zf_test_count == zf_test_fail_at) {
        return NULL;
    }
    void *p = malloc(n);
    if (p != NULL) {
        zf_test_live++;
    }
    return p;
}

void *zf_test_calloc(size_t n, size_t size) {
    if (++zf_test_count == zf_test_fail_at) {
        return NULL;
    }
    void *p = calloc(n, size);
    if (p != NULL) {
        zf_test_live++;
    }
    return p;
}

void zf_test_free(void *p) {
    if (p != NULL) {
        zf_test_live--;
    }
    free(p);
}
