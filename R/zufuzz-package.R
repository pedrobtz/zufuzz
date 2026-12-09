#' @keywords internal
"_PACKAGE"

## usethis namespace: start
#' @useDynLib zufuzz, .registration = TRUE, .fixes = "C_"
## usethis namespace: end
NULL

# Unloading zufuzz (unloadNamespace(), or pkgload when a developer reloads
# it) must not leave probes in other namespaces calling into a DLL that is
# about to go, nor a region, a preserved map or a mapping behind (#51). The
# bindings are restored first, while the DLL can still be called; then the
# DLL is unloaded, and R_unload_zufuzz() frees what it held.
.onUnload <- function(libpath) {
  try(uninstrument(), silent = TRUE)
  library.dynam.unload("zufuzz", libpath)
}
