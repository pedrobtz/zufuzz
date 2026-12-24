consume <- function(data) .Call(C_consume, data)
overflow <- function(data) .Call(C_overflow, data)
recurse <- function(data) .Call(C_recurse, data)
