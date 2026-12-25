# Comparison tracing (design section 5, Stage 9).
#
# A comparison site is rewritten to
#
#   .Call(<C_zufuzz_cmp>, id, info, quote(<the original call>), environment())
#
# and C evaluates the original call in the caller's frame, as written. A
# .Call adds no frame to sys.calls(), so conditions, S3 and S4 dispatch,
# substitute() and the stack are those of the uninstrumented code
# (decided 2026-12-10, design section 5). Only when the companion has
# installed its hook, and only after the call has returned normally, does
# cmp_hint() read the operands for a hint to the engine.
#
# A hint never evaluates anything. Operands are read only when they are
# literals, a c() of literals, or symbols the comparison has already
# forced; a call operand such as substr(x, 1, 4) gives no hint. When any
# check is uncertain, nothing is sent.

# The most table entries (an %in% table, a switch's arms) a site forwards.
# A bigger table is not forwarded at all: one hint per entry per input is
# the cost, and a table that large is rarely a magic value.
comparison_table_max <- 64L

# Calls a comparison site may sit under inside a condition, and so the only
# calls the planner and the transformer descend through to find one. All
# are base primitives that evaluate their arguments as values, so rewriting
# inside them changes nothing a method's substitute() could see -- unlike
# an ordinary closure (isTRUE(), any() and the like), whose arguments are
# never rewritten (decided 2026-12-10).
comparison_connectives <- c(
  "!",
  "&&",
  "||",
  "&",
  "|",
  "(",
  "<",
  ">",
  "<=",
  ">=",
  "==",
  "!="
)

# The constant a site carries: its kind and, for switch, the arm names.
cmp_info <- function(kind, expr) {
  arms <- character(0)
  if (identical(kind, "switch")) {
    nms <- names(expr)
    arms <- if (is.null(nms)) character(0) else nms[-(1:2)]
    arms <- unique(arms[nzchar(arms)])
  }
  list(kind = kind, arms = arms)
}

# `.Call`, the routine, `quote` and `environment` are embedded as objects,
# as in probe_call(), so none of them is looked up at run time.
cmp_call <- function(id, kind, expr, target = expr) {
  as.call(list(
    .Call,
    C_zufuzz_cmp,
    as.integer(id),
    cmp_info(kind, expr),
    as.call(list(quote, target)),
    as.call(list(environment))
  ))
}

is_cmp_site <- function(x) {
  is.call(x) &&
    length(x) == 6L &&
    identical(x[[1L]], .Call) &&
    identical(x[[2L]], C_zufuzz_cmp)
}

is_probe <- function(x) {
  is.call(x) &&
    length(x) == 3L &&
    identical(x[[1L]], .Call) &&
    identical(x[[2L]], C_zufuzz_probe)
}

# -- hints ---------------------------------------------------------------

# Called from C (zufuzz_cmp) after the site's call returned, only while a
# hook is installed. Never signals: a hint is advisory, and the C caller
# catches errors as a backstop.
cmp_hint <- function(site, info, call, rho, value) {
  tryCatch(
    cmp_hint_send(site, info, call, rho, value),
    error = function(e) NULL,
    warning = function(w) NULL
  )
  invisible(NULL)
}

cmp_hint_send <- function(site, info, call, rho, value) {
  kind <- info$kind
  if (identical(kind, "switch")) {
    # The site's call is switch's EXPR, and `value` is what it evaluated
    # to: the hint is exact. A number selects by position, not by name.
    if (is_string1(value)) {
      hint_table(site, value, info$arms)
    }
    return(invisible(NULL))
  }
  if (!is.call(call) || !is.name(call[[1L]])) {
    return(invisible(NULL))
  }
  # Only the base function forces its operands, which is what makes a
  # symbol safe to read again.
  if (!resolves_to_base(as.character(call[[1L]]), rho)) {
    return(invisible(NULL))
  }
  ops <- cmp_operands(call, kind)
  if (is.null(ops)) {
    return(invisible(NULL))
  }
  vals <- lapply(ops, hint_value, rho = rho)
  if (any(vapply(vals, is.null, logical(1)))) {
    return(invisible(NULL))
  }
  vals <- lapply(vals, `[[`, 1L)
  a <- vals[[1L]]
  b <- vals[[2L]]
  switch(
    kind,
    "==" = ,
    "!=" = hint_pair(site, a, b, raw = FALSE),
    identical = hint_pair(site, a, b, raw = TRUE),
    "%in%" = hint_table(site, a, b),
    startsWith = hint_affix(site, a, b, end = FALSE),
    endsWith = hint_affix(site, a, b, end = TRUE),
    grepl = ,
    regexpr = if (is_string1(a) && is_string1(b)) {
      # memmem(haystack = x, needle = pattern).
      send_hint(cmp_kinds[["memmem"]], site, charToRaw(b), charToRaw(a))
    }
  )
  invisible(NULL)
}

# Kept in step with the ZUFUZZ_CMP_* macros in src/zufuzz_core.h.
cmp_kinds <- c(bytes = 1L, memmem = 2L, int = 3L)

send_hint <- function(kind, site, a, b) {
  .Call(C_zufuzz_cmp_send, kind, site, a, b)
}

# The operand expressions, in the role order the hint wants: the two sides
# of ==, x and table, x and the prefix, pattern and x. NULL when the call
# cannot be matched without evaluating anything (a `...` among its
# arguments).
cmp_operands <- function(call, kind) {
  args <- as.list(call)[-1L]
  if (any(vapply(args, identical, logical(1), quote(...)))) {
    return(NULL)
  }
  if (kind %in% c("==", "!=")) {
    if (length(args) != 2L) {
      return(NULL)
    }
    return(unname(args))
  }
  fn <- switch(
    kind,
    identical = base::identical,
    "%in%" = base::`%in%`,
    startsWith = base::startsWith,
    endsWith = base::endsWith,
    grepl = base::grepl,
    regexpr = base::regexpr
  )
  roles <- switch(
    kind,
    identical = c("x", "y"),
    "%in%" = c("x", "table"),
    startsWith = c("x", "prefix"),
    endsWith = c("x", "suffix"),
    grepl = c("pattern", "x"),
    regexpr = c("pattern", "text")
  )
  if (is.null(fn)) {
    return(NULL)
  }
  matched <- tryCatch(match.call(fn, call), error = function(e) NULL)
  if (is.null(matched)) {
    return(NULL)
  }
  m <- as.list(matched)[-1L]
  if (!all(roles %in% names(m))) {
    return(NULL)
  }
  unname(m[roles])
}

# An operand's value, wrapped in a list, or NULL when it cannot be read
# without evaluating something.
hint_value <- function(expr, rho) {
  if (is.atomic(expr) && length(expr) == 1L) {
    return(list(expr))
  }
  if (is.name(expr)) {
    return(forced_value(as.character(expr), rho))
  }
  if (!is.call(expr) || !is.name(expr[[1L]])) {
    return(NULL)
  }
  head <- as.character(expr[[1L]])
  parts <- as.list(expr)[-1L]
  literal <- all(vapply(
    parts,
    function(p) is.atomic(p) && length(p) == 1L,
    logical(1)
  ))
  if (!literal || !is.null(names(parts))) {
    return(NULL)
  }
  if (identical(head, "c") && resolves_to_base("c", rho)) {
    return(list(do.call(base::c, parts)))
  }
  if (
    identical(head, "-") &&
      length(parts) == 1L &&
      is.numeric(parts[[1L]]) &&
      resolves_to_base("-", rho)
  ) {
    return(list(-parts[[1L]]))
  }
  NULL
}

# The value bound to `name` as seen from `rho`, when reading it evaluates
# nothing: not `...` or `..n`, not an active binding. Called only after a
# base comparison forced its operands, so a promise there holds its value.
forced_value <- function(name, rho) {
  if (!nzchar(name) || name == "..." || grepl("^\\.\\.[0-9]+$", name)) {
    return(NULL)
  }
  env <- rho
  while (!identical(env, emptyenv())) {
    if (exists(name, envir = env, inherits = FALSE)) {
      if (bindingIsActive(name, env)) {
        return(NULL)
      }
      return(list(get(name, envir = env, inherits = FALSE)))
    }
    env <- parent.env(env)
  }
  NULL
}

# Whether `name`, looked up from `rho`, finds base's own binding: nothing
# between rho and base defines it.
resolves_to_base <- function(name, rho) {
  env <- rho
  while (!identical(env, emptyenv())) {
    if (identical(env, baseenv()) || identical(env, .BaseNamespaceEnv)) {
      return(TRUE)
    }
    if (exists(name, envir = env, inherits = FALSE)) {
      return(FALSE)
    }
    env <- parent.env(env)
  }
  FALSE
}

is_string1 <- function(x) {
  is.character(x) && length(x) == 1L && !is.na(x) && !is.object(x)
}

is_whole1 <- function(x) {
  (is.integer(x) || is.double(x)) &&
    length(x) == 1L &&
    !is.object(x) &&
    is.finite(x) &&
    x == trunc(x) &&
    # int64_t's range, as the C side checks it: -2^63 is its first value,
    # and 2^63 is past its last (#164).
    x >= -2^63 &&
    x < 2^63
}

hint_pair <- function(site, a, b, raw) {
  if (is_string1(a) && is_string1(b)) {
    send_hint(cmp_kinds[["bytes"]], site, charToRaw(a), charToRaw(b))
  } else if (raw && is.raw(a) && is.raw(b) && !is.object(a) && !is.object(b)) {
    send_hint(cmp_kinds[["bytes"]], site, as.vector(a), as.vector(b))
  } else if (is_whole1(a) && is_whole1(b)) {
    send_hint(cmp_kinds[["int"]], site, as.double(a), as.double(b))
  }
  invisible(NULL)
}

# One hint per table entry, the table bounded. Vectorised operands are not
# forwarded.
hint_table <- function(site, x, table) {
  if (is.object(table) || length(table) > comparison_table_max) {
    return(invisible(NULL))
  }
  if (is_string1(x) && is.character(table)) {
    xb <- charToRaw(x)
    for (t in table[!is.na(table)]) {
      send_hint(cmp_kinds[["bytes"]], site, xb, charToRaw(t))
    }
  } else if (is_whole1(x) && (is.integer(table) || is.double(table))) {
    for (t in table) {
      if (is_whole1(t)) {
        send_hint(cmp_kinds[["int"]], site, as.double(x), as.double(t))
      }
    }
  }
  invisible(NULL)
}

# startsWith() and endsWith(): the bytes of x where the affix would be,
# against the affix.
hint_affix <- function(site, x, affix, end) {
  if (!is_string1(x) || !is_string1(affix)) {
    return(invisible(NULL))
  }
  xb <- charToRaw(x)
  ab <- charToRaw(affix)
  n <- min(length(xb), length(ab))
  part <- if (end) utils::tail(xb, n) else utils::head(xb, n)
  send_hint(cmp_kinds[["bytes"]], site, part, ab)
  invisible(NULL)
}

# -- undoing the rewrite -------------------------------------------------

# The code as written, from code as instrumented: every comparison site
# back to its call, every probe removed, and the braces and the `else`
# that only instrumentation added taken away. A condition's call holds the
# rewritten code when the error is raised by `if`, `while` or `switch`
# itself (a condition of length zero, an NA), and a fingerprint or a site
# built from it would otherwise differ between an instrumented run and
# replay(). Probe kinds come from the current plan; with none, only the
# comparison sites are undone.
unrewrite <- function(x, kinds = probe_kinds()) {
  if (!is.call(x)) {
    return(x)
  }
  if (is_cmp_site(x)) {
    original <- x[[5L]][[2L]]
    return(unrewrite(original, kinds))
  }
  head <- x[[1L]]
  if (identical(head, as.name("{")) && !is.null(kinds)) {
    parts <- as.list(x)[-1L]
    probes <- vapply(parts, is_probe, logical(1))
    if (
      length(parts) == 2L &&
        probes[[1L]] &&
        probe_kind(parts[[1L]], kinds) %in% braced_kinds
    ) {
      return(unrewrite(parts[[2L]], kinds))
    }
    if (any(probes)) {
      kept <- lapply(parts[!probes], unrewrite, kinds = kinds)
      return(as.call(c(list(head), kept)))
    }
  }
  if (identical(head, as.name("if")) && length(x) == 4L && !is.null(kinds)) {
    no <- x[[4L]]
    if (
      is.call(no) &&
        identical(no[[1L]], as.name("{")) &&
        length(no) == 3L &&
        is_probe(no[[2L]]) &&
        identical(probe_kind(no[[2L]], kinds), "if_false_absent")
    ) {
      x <- as.call(as.list(x)[1:3])
    }
  }
  for (i in seq_along(x)[-1L]) {
    el <- x[[i]]
    if (!missing(el) && is.call(el)) {
      x[[i]] <- unrewrite(el, kinds)
    }
  }
  x
}

# The probes transform.R wraps around a single expression with braced().
braced_kinds <- c(
  "entry",
  "if_true",
  "if_false",
  "if_false_absent",
  "loop_body"
)

probe_kind <- function(probe, kinds) {
  id <- probe[[3L]]
  kind <- kinds[as.character(id)]
  if (is.na(kind)) "" else unname(kind)
}

# Site kinds by id, from the plan instrumentation committed; NULL when
# nothing is instrumented.
probe_kinds <- function() {
  plan <- state$plan
  if (is.null(plan) || !length(plan$functions)) {
    return(NULL)
  }
  ids <- unlist(lapply(plan$functions, function(f) f$sites$id))
  kinds <- unlist(lapply(plan$functions, function(f) f$sites$kind))
  names(kinds) <- ids
  kinds
}
