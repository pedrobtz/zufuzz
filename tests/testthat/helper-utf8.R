# An independent UTF-8 filter for test-fdp.R (#63), written from RFC 3629
# and R's own validUTF8() rather than from src/fdp.c: at each byte, the lead
# says how long the sequence must be; the sequence is kept whole if R calls
# it valid UTF-8 (which rejects overlongs, surrogates and anything past
# U+10FFFF), and otherwise the lead byte alone is dropped. NUL is dropped
# because an R string cannot hold it.
utf8_reference_filter <- function(bytes) {
  x <- as.integer(bytes)
  n <- length(x)
  keep <- logical(n)
  i <- 1L
  while (i <= n) {
    b <- x[[i]]
    len <- if (b == 0L) {
      0L
    } else if (b < 0x80) {
      1L
    } else if (b >= 0xC0 && b <= 0xDF) {
      2L
    } else if (b >= 0xE0 && b <= 0xEF) {
      3L
    } else if (b >= 0xF0 && b <= 0xF7) {
      4L
    } else {
      0L
    }
    end <- i + len - 1L
    if (len > 0L && end <= n && !any(x[i:end] == 0L)) {
      if (isTRUE(validUTF8(rawToChar(bytes[i:end])))) {
        keep[i:end] <- TRUE
        i <- end + 1L
        next
      }
    }
    i <- i + 1L
  }
  bytes[keep]
}

utf8_filter <- function(bytes) .Call(C_zufuzz_utf8_filter, bytes)
