# bench/lib.R is a script library, not a package: source it into the
# environment the tests run in.
source(file.path("..", "lib.R"), local = TRUE)

fixture <- function(name) {
  file.path("fixtures", name)
}

read_fixture <- function(name) {
  readLines(fixture(name), warn = FALSE)
}
