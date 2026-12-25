/* Native routine registration.
 *
 * Two interfaces leave this package, and they are deliberately different
 * kinds of thing:
 *
 *   - .Call entry points, registered below and reached from R.
 *   - A small C API for the zufuzz.libfuzzer companion, registered with
 *     R_RegisterCCallable() and reached with R_GetCCallable().  That is R's
 *     documented mechanism for C between packages; it needs neither
 *     RTLD_GLOBAL nor dynamic symbol lookup, which is why this package does
 *     not load its DLL with library.dynam(local = FALSE).
 */

#include "zufuzz.h"

#include <R_ext/Rdynload.h>
#include <R_ext/Visibility.h>

static const R_CallMethodDef call_methods[] = {
    {"zufuzz_probe", (DL_FUNC) &zufuzz_probe, 1},
    {"zufuzz_region_alloc", (DL_FUNC) &zufuzz_region_alloc, 1},
    {"zufuzz_region_size", (DL_FUNC) &zufuzz_region_size, 0},
    {"zufuzz_region_read", (DL_FUNC) &zufuzz_region_read, 0},
    {"zufuzz_region_reset", (DL_FUNC) &zufuzz_region_reset, 0},
    {"zufuzz_attach_sink", (DL_FUNC) &zufuzz_attach_sink, 3},
    {"zufuzz_sink_mode", (DL_FUNC) &zufuzz_sink_mode, 0},
    {"zufuzz_is_frozen", (DL_FUNC) &zufuzz_is_frozen, 0},
    {"zufuzz_thaw", (DL_FUNC) &zufuzz_thaw, 0},
    {"zufuzz_region_via_ccallable", (DL_FUNC) &zufuzz_region_via_ccallable, 0},
    {"zufuzz_fdp_version", (DL_FUNC) &zufuzz_fdp_version, 0},
    {"zufuzz_fdp_create", (DL_FUNC) &zufuzz_fdp_create, 1},
    {"zufuzz_fdp_remaining", (DL_FUNC) &zufuzz_fdp_remaining, 1},
    {"zufuzz_fdp_consumed", (DL_FUNC) &zufuzz_fdp_consumed, 1},
    {"zufuzz_fdp_bytes", (DL_FUNC) &zufuzz_fdp_bytes, 2},
    {"zufuzz_fdp_int", (DL_FUNC) &zufuzz_fdp_int, 2},
    {"zufuzz_fdp_int_in_range", (DL_FUNC) &zufuzz_fdp_int_in_range, 3},
    {"zufuzz_fdp_double_in_range", (DL_FUNC) &zufuzz_fdp_double_in_range, 3},
    {"zufuzz_fdp_probability", (DL_FUNC) &zufuzz_fdp_probability, 1},
    {"zufuzz_fdp_bool", (DL_FUNC) &zufuzz_fdp_bool, 1},
    {"zufuzz_fdp_double", (DL_FUNC) &zufuzz_fdp_double, 2},
    {"zufuzz_fdp_reset", (DL_FUNC) &zufuzz_fdp_reset, 1},
    {"zufuzz_utf8_filter", (DL_FUNC) &zufuzz_utf8_filter, 1},
    {"zufuzz_afl_supported", (DL_FUNC) &zufuzz_afl_supported, 0},
    {"zufuzz_afl_attach", (DL_FUNC) &zufuzz_afl_attach, 2},
    {"zufuzz_afl_map_ptr", (DL_FUNC) &zufuzz_afl_map_ptr, 0},
    {"zufuzz_afl_map_size", (DL_FUNC) &zufuzz_afl_map_size, 0},
    {"zufuzz_afl_forkserver", (DL_FUNC) &zufuzz_afl_forkserver, 0},
    {"zufuzz_afl_child_done", (DL_FUNC) &zufuzz_afl_child_done, 0},
    {"zufuzz_afl_detach", (DL_FUNC) &zufuzz_afl_detach, 0},
    {"zufuzz_sink_prev", (DL_FUNC) &zufuzz_sink_prev, 0},
    {"zufuzz_cmp", (DL_FUNC) &zufuzz_cmp, 4},
    {"zufuzz_cmp_send", (DL_FUNC) &zufuzz_cmp_send, 4},
    {"zufuzz_cmp_record", (DL_FUNC) &zufuzz_cmp_record, 1},
    {"zufuzz_cmp_is_hooked", (DL_FUNC) &zufuzz_cmp_is_hooked, 0},
    {NULL, NULL, 0}
};

attribute_visible void R_init_zufuzz(DllInfo *dll) {
    R_registerRoutines(dll, NULL, call_methods, NULL, NULL);
    /* Registered symbols only: .Call() by character name is refused, so a
     * probe planted in instrumented code cannot be redirected by anything
     * a user can shadow. */
    R_useDynamicSymbols(dll, FALSE);
    R_forceSymbols(dll, TRUE);

    /* The companion's half of the seam. It reads the region and registers it
     * with libFuzzer on its own side; it installs the comparison hook that
     * Stage 9's comparison sites forward through (zufuzz_core.h). Neither symbol is a sanitizer
     * symbol, which is the point. */
    R_RegisterCCallable("zufuzz", "zufuzz_counter_region",
                        (DL_FUNC) &zufuzz_counter_region);
    R_RegisterCCallable("zufuzz", "zufuzz_set_cmp_hook",
                        (DL_FUNC) &zufuzz_set_cmp_hook);
}

/* Called by library.dynam.unload(), from .onUnload() (#51). The R side has
 * already restored every instrumented binding; this releases what the DLL
 * holds, so a reloaded copy starts from nothing and no preserved object or
 * mapping outlives the code that owned it. */
attribute_visible void R_unload_zufuzz(DllInfo *dll) {
    (void) dll;
    zufuzz_afl_detach_map();
    zufuzz_counters_unload();
}

/* A refusal, raised as zufuzz's classed condition through zufuzz_abort()
 * in R/conditions.R. Error paths only: the hot paths never reach R, and
 * the caller holds nothing native when it calls this, so the longjmp leaks
 * nothing. */
void zufuzz_abort_c(const char *cls, const char *msg) {
    SEXP name = PROTECT(Rf_mkString("zufuzz"));
    SEXP ns = PROTECT(R_FindNamespace(name));
    SEXP msg_ = PROTECT(Rf_mkString(msg));
    SEXP cls_ = PROTECT(Rf_mkString(cls));
    SEXP call = PROTECT(Rf_lang3(Rf_install("zufuzz_abort"), msg_, cls_));
    Rf_eval(call, ns);
    UNPROTECT(5);
    Rf_error("%s", msg); /* not reached: zufuzz_abort() always signals */
}
