# syntax=docker/dockerfile:1
#
# zufuzz's sanitizer image (roadmap Stage 10, design section 10): the place
# where both sanitized configurations are shown working end to end.
#
#   RD, RDscript   R-devel built by clang with ASan and UBSan, the runtime
#                  linked into bin/exec/R (Configuration A, the worker path)
#   R, Rscript     Debian's stock R, unsanitized (Configuration B, with the
#                  companion's preload object ahead of clang's ASan runtime)
#   afl-fuzz       AFL++ from Debian
#
# Each R has a library of its own, because the two cannot share compiled
# packages, and Debian's site library is RD's R_HOME/site-library too:
#
#   /opt/zufuzz/lib/san          RD's: zufuzz, the companion, the fixture
#                                built by RD (so with ASan and UBSan)
#   /opt/zufuzz/lib/stock        stock R's: the same, and the fixture plain
#   /opt/zufuzz/lib/asan-target  the fixture built by clang with
#                                -fsanitize=address,fuzzer-no-link, for
#                                Configuration B; ahead of lib/stock
#
# The scripts that use it are not in the image: sanitizer.yaml mounts the
# checkout and runs docker/verify-image.sh, so changing them rebuilds nothing.
#
#   docker build -f docker/Dockerfile -t zufuzz-san .
#   docker run --rm -v "$PWD:/work" -w /work zufuzz-san docker/verify-image.sh
#
# The base is amd64 only. Updating it: take the digest of
# rocker/r-devel-ubsan-clang:latest from Docker Hub and replace the one below;
# the companion: replace COMPANION_REF with the head of its main.

# rocker/r-devel-ubsan-clang:latest on 2026-12-22.
FROM rocker/r-devel-ubsan-clang@sha256:a2a06654fffcc1de4d79a3ff895facee4088231162917e28a04ff7f3b8be4842

# pedrobtz/zufuzz.libfuzzer main on 2026-12-23. Its preload object comes from
# main, never a branch (roadmap Stage 10, 2026-12-10).
ARG COMPANION_REF=8ce9d1d1f9d3c6c12acea4b35ef5da7d314dfcbd

ENV ZUFUZZ_LIB_SAN=/opt/zufuzz/lib/san \
    ZUFUZZ_LIB_STOCK=/opt/zufuzz/lib/stock \
    ZUFUZZ_LIB_TARGET=/opt/zufuzz/lib/asan-target \
    MAKEFLAGS=-j4

# AFL++, and llvm-symbolizer (the base installs llvm, which may name it by
# version only).
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends afl++ \
    && rm -rf /var/lib/apt/lists/* \
    && afl-fuzz -h 2>&1 | head -1 || true \
    && if ! command -v llvm-symbolizer >/dev/null; then \
         s=$(ls /usr/bin/llvm-symbolizer-* 2>/dev/null | sort -V | tail -1); \
         test -n "$s" && ln -s "$s" /usr/local/bin/llvm-symbolizer; \
       fi \
    && command -v llvm-symbolizer

# CRAN dependencies, into each R's own library. RD has no recommended
# packages, so codetools too; leak detection is off while R builds things,
# as it is in the base image's own build.
RUN mkdir -p "$ZUFUZZ_LIB_SAN" "$ZUFUZZ_LIB_STOCK" "$ZUFUZZ_LIB_TARGET" \
    && ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       RDscript -e 'install.packages(c("codetools", "digest", "jsonlite", "processx"), lib = Sys.getenv("ZUFUZZ_LIB_SAN"), repos = "https://cloud.r-project.org")' \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       Rscript -e 'install.packages(c("codetools", "digest", "jsonlite", "processx"), lib = Sys.getenv("ZUFUZZ_LIB_STOCK"), repos = "https://cloud.r-project.org")' \
    && for p in codetools digest jsonlite processx; do \
         test -d "$ZUFUZZ_LIB_SAN/$p" && test -d "$ZUFUZZ_LIB_STOCK/$p"; \
       done

RUN git clone --quiet https://github.com/pedrobtz/zufuzz.libfuzzer /opt/src/zufuzz.libfuzzer \
    && git -C /opt/src/zufuzz.libfuzzer checkout --quiet "$COMPANION_REF" \
    && git -C /opt/src/zufuzz.libfuzzer merge-base --is-ancestor "$COMPANION_REF" origin/main

# zufuzz from this checkout: only what R CMD INSTALL reads, so that a change
# to tests or documentation keeps the layers below.
COPY DESCRIPTION NAMESPACE LICENSE /opt/src/zufuzz/
COPY R /opt/src/zufuzz/R
COPY src /opt/src/zufuzz/src
COPY inst /opt/src/zufuzz/inst
COPY man /opt/src/zufuzz/man

RUN ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       RD CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_SAN" /opt/src/zufuzz \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       R CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_STOCK" /opt/src/zufuzz \
    && ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       RD CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_SAN" /opt/src/zufuzz.libfuzzer \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       R CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_STOCK" /opt/src/zufuzz.libfuzzer

# The native fixture three ways. Configuration B's is built the way the
# companion's own tests build theirs, by clang with
# -fsanitize=address,fuzzer-no-link, and is not test-loaded: a stock R can
# load it only with the runtime preloaded.
COPY docker/fixture /opt/src/fixture
RUN ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       RD CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_SAN" /opt/src/fixture/zufuzzasan \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       R CMD INSTALL --no-docs --library="$ZUFUZZ_LIB_STOCK" /opt/src/fixture/zufuzzasan \
    && printf '%s\n' \
         'CC = clang' \
         'CFLAGS = -g -O1 -fno-omit-frame-pointer -fsanitize=address,fuzzer-no-link' \
         'LDFLAGS = -fsanitize=address,fuzzer-no-link' \
         > /opt/zufuzz/asan-target.mk \
    && R_MAKEVARS_USER=/opt/zufuzz/asan-target.mk R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       R CMD INSTALL --no-docs --no-test-load --library="$ZUFUZZ_LIB_TARGET" /opt/src/fixture/zufuzzasan

# What went in, for the job's log and anyone reading a finding from here.
RUN { \
      echo "base: rocker/r-devel-ubsan-clang (digest in docker/Dockerfile)"; \
      echo "RD: $(RD --version | head -1)"; \
      echo "R: $(R --version | head -1)"; \
      echo "clang: $(clang --version | head -1)"; \
      echo "afl-fuzz: $(afl-fuzz -h 2>&1 | grep -m1 -o 'afl-fuzz++[^ ]*' || echo unknown)"; \
      echo "llvm-symbolizer: $(command -v llvm-symbolizer)"; \
      echo "asan runtime: $(clang -print-file-name=libclang_rt.asan-x86_64.so)"; \
      echo "zufuzz.libfuzzer: $COMPANION_REF"; \
    } > /opt/zufuzz/PROVENANCE \
    && cat /opt/zufuzz/PROVENANCE

CMD ["bash"]
