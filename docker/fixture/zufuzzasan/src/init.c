#include <R.h>
#include <Rinternals.h>
#include <R_ext/Rdynload.h>

extern SEXP C_consume(SEXP);
extern SEXP C_overflow(SEXP);
extern SEXP C_recurse(SEXP);

static const R_CallMethodDef CallEntries[] = {
    {"C_consume", (DL_FUNC) &C_consume, 1},
    {"C_overflow", (DL_FUNC) &C_overflow, 1},
    {"C_recurse", (DL_FUNC) &C_recurse, 1},
    {NULL, NULL, 0}
};

void R_init_zufuzzasan(DllInfo *dll) {
    R_registerRoutines(dll, NULL, CallEntries, NULL, NULL);
    R_useDynamicSymbols(dll, FALSE);
}
