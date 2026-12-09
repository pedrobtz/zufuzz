# Shared by the self harnesses in this directory (#54, design 14).
#
# zufuzz never instruments itself (R/select.R): in a user's campaign the
# provider and the worker loop run once per input, and their coverage would
# drown the target's. Here zufuzz *is* the target, so each harness copies
# the functions it fuzzes into an environment of its own, whose parent is
# zufuzz's namespace, and instruments the copies there. The namespace is
# untouched, and the copies call each other, so the engine sees their
# branches.
self_copy <- function(names) {
  ns <- asNamespace("zufuzz")
  env <- new.env(parent = ns)
  for (nm in names) {
    f <- get(nm, envir = ns, inherits = FALSE)
    environment(f) <- env
    assign(nm, f, envir = env)
  }
  for (nm in names) {
    eval(call("instrument", nm), env)
  }
  env
}

# An oracle that does not hold is a finding: an R error the engine records,
# with the expected and the actual value in its message.
check <- function(ok, ...) {
  if (!isTRUE(ok)) {
    stop("zufuzz self-fuzz: ", ..., call. = FALSE)
  }
}
