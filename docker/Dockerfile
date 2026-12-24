# syntax=docker/dockerfile:1
#
# zufuzz's sanitizer image (roadmap Stage 10, design section 10): the place
# where both sanitized configurations are shown working end to end.
#
#   RD, RDscript   R-devel built by clang with ASan and UBSan, the runtime
#                  linked into bin/exec/R (Configuration A, the worker path)
#   R, Rscript     Debian's stock R, unsanitized (Configuration B, with the
#                  companion's preload object ahead of clang's ASan runtime)
#   afl-fuzz       AFL++, built from its release tag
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
# the companion: replace COMPANION_REF with the head of its main; AFL++:
# AFL_REF and the commit its tag names.

# rocker/r-devel-ubsan-clang:latest on 2026-12-22.
FROM rocker/r-devel-ubsan-clang@sha256:a2a06654fffcc1de4d79a3ff895facee4088231162917e28a04ff7f3b8be4842

# pedrobtz/zufuzz.libfuzzer main on 2026-12-23. Its preload object comes from
# main, never a branch (roadmap Stage 10, 2026-12-10). fuzz-smoke.yaml builds
# the companion at the same commit: move both together.
ARG COMPANION_REF=8ce9d1d1f9d3c6c12acea4b35ef5da7d314dfcbd

# AFL++'s release of 2026-09-02, and the commit its tag names.
ARG AFL_REF=v5.03c
ARG AFL_COMMIT=dbaf11913c1b2702dee5b4d3dcfffd52f1defe50

ENV ZUFUZZ_LIB_SAN=/opt/zufuzz/lib/san \
    ZUFUZZ_LIB_STOCK=/opt/zufuzz/lib/stock \
    ZUFUZZ_LIB_TARGET=/opt/zufuzz/lib/asan-target \
    MAKEFLAGS=-j4

# AFL++ v5.03c from source, the three programs zufuzz runs. Debian's afl++
# package is the same release, but it depends on a libpython that the
# base's mix of testing and unstable cannot always install, and an apt
# failure here must not leave an image without afl-fuzz.
RUN git clone --quiet --depth 1 --branch "$AFL_REF" https://github.com/AFLplusplus/AFLplusplus /tmp/aflpp \
    && test "$(git -C /tmp/aflpp rev-parse HEAD)" = "$AFL_COMMIT" \
    && make -C /tmp/aflpp NO_PYTHON=1 NO_NYX=1 afl-fuzz afl-showmap afl-tmin >/dev/null \
    && install -m 0755 /tmp/aflpp/afl-fuzz /tmp/aflpp/afl-showmap /tmp/aflpp/afl-tmin /usr/local/bin/ \
    && rm -rf /tmp/aflpp \
    && command -v afl-fuzz afl-showmap afl-tmin

# llvm-symbolizer, which the base's llvm may name by version only.
RUN if ! command -v llvm-symbolizer >/dev/null; then \
      s=$(ls /usr/bin/llvm-symbolizer-* 2>/dev/null | sort -V | tail -1); \
      test -n "$s" && ln -s "$s" /usr/local/bin/llvm-symbolizer; \
    fi \
    && command -v llvm-symbolizer

# Installs a package from a fresh copy of its source, so that neither R
# reuses the other's objects: R CMD INSTALL builds in the source directory,
# and finding RD's ASan objects there, stock R would link them as they are.
RUN printf '%s\n' \
      '#!/bin/sh' \
      'set -e' \
      'r=$1; lib=$2; src=$3; shift 3' \
      'tmp=$(mktemp -d)' \
      'cp -a "$src" "$tmp/"' \
      '"$r" CMD INSTALL --no-docs --library="$lib" "$@" "$tmp/$(basename "$src")"' \
      'rm -rf "$tmp"' \
      > /usr/local/bin/zufuzz-install \
    && chmod +x /usr/local/bin/zufuzz-install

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

# The companion for RD with ASan but not UBSan: built with RD's flags, its
# vendored libFuzzer trips UBSan on the first input of every campaign
# (pedrobtz/zufuzz.libfuzzer#34), and compiler-rt builds libFuzzer with no
# sanitizer at all.
RUN ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       zufuzz-install RD "$ZUFUZZ_LIB_SAN" /opt/src/zufuzz \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       zufuzz-install R "$ZUFUZZ_LIB_STOCK" /opt/src/zufuzz \
    && printf '%s\n' \
         'CXX = clang++ -fsanitize=address -fno-omit-frame-pointer -frtti' \
         'CXX17 = clang++ -fsanitize=address -fno-omit-frame-pointer -frtti' \
         > /opt/zufuzz/companion-rd.mk \
    && R_MAKEVARS_USER=/opt/zufuzz/companion-rd.mk ASAN_OPTIONS=detect_leaks=0 \
       R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       zufuzz-install RD "$ZUFUZZ_LIB_SAN" /opt/src/zufuzz.libfuzzer \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       zufuzz-install R "$ZUFUZZ_LIB_STOCK" /opt/src/zufuzz.libfuzzer

# The native fixture three ways. Configuration B's is built the way the
# companion's own tests build theirs, by clang with
# -fsanitize=address,fuzzer-no-link, and is not test-loaded: a stock R can
# load it only with the runtime preloaded.
COPY docker/fixture /opt/src/fixture
RUN ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
       zufuzz-install RD "$ZUFUZZ_LIB_SAN" /opt/src/fixture/zufuzzasan \
    && R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       zufuzz-install R "$ZUFUZZ_LIB_STOCK" /opt/src/fixture/zufuzzasan \
    && printf '%s\n' \
         'CC = clang' \
         'CFLAGS = -g -O1 -fno-omit-frame-pointer -fsanitize=address,fuzzer-no-link' \
         'LDFLAGS = -fsanitize=address,fuzzer-no-link' \
         > /opt/zufuzz/asan-target.mk \
    && R_MAKEVARS_USER=/opt/zufuzz/asan-target.mk R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
       zufuzz-install R "$ZUFUZZ_LIB_TARGET" /opt/src/fixture/zufuzzasan --no-test-load

# What went in, for the job's log and anyone reading a finding from here.
RUN { \
      echo "base: rocker/r-devel-ubsan-clang (digest in docker/Dockerfile)"; \
      echo "RD: $(RD --version | head -1)"; \
      echo "R: $(R --version | head -1)"; \
      echo "clang: $(clang --version | head -1)"; \
      echo "afl-fuzz: $AFL_REF ($AFL_COMMIT)"; \
      echo "llvm-symbolizer: $(command -v llvm-symbolizer)"; \
      echo "asan runtime: $(clang -print-file-name=libclang_rt.asan-x86_64.so)"; \
      echo "zufuzz.libfuzzer: $COMPANION_REF"; \
    } > /opt/zufuzz/PROVENANCE \
    && cat /opt/zufuzz/PROVENANCE

CMD ["bash"]
