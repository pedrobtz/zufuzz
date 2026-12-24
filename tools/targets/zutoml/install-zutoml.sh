#!/usr/bin/env bash
# Installs a zutoml checkout built with ASan and UBSan into a library of its
# own (targets.yaml), optionally with one planted defect applied first:
#
#   tools/targets/zutoml/install-zutoml.sh <zutoml-src> <lib> [<patch>]
#
# As sanitizer.yaml's sanitized worker path does it: the package is compiled
# with -fsanitize=address,undefined, and the ASan runtime is preloaded into
# the R that loads it, since ASan must be in a process before its first
# allocation. Prints the runtime's path last, for ZUTOML_ASAN_RUNTIME.
#
# ZUTOML_SANITIZE=none builds it plain instead and prints an empty line:
# the build the companion runs (roadmap Stage 17; run.R --engine=libfuzzer).
set -euo pipefail
src=$1
lib=$2
patch=${3:-}

if [ "${ZUTOML_SANITIZE:-}" = "none" ]; then
  work=$(mktemp -d)
  cp -R "$src"/. "$work"
  rm -f "$work"/src/*.o "$work"/src/*.so
  if [ -n "$patch" ]; then
    git -C "$work" apply --verbose "$patch"
  fi
  mkdir -p "$lib"
  R CMD INSTALL --no-docs --library="$lib" "$work" >&2
  # The plain build must not carry the sanitized one's instrumentation.
  so=$(ls "$lib"/zutoml/libs/zutoml.so)
  if nm "$so" 2>/dev/null | grep -q "__asan_report"; then
    echo "install-zutoml.sh: $so is ASan-instrumented" >&2
    exit 1
  fi
  rm -rf "$work"
  echo ""
  exit 0
fi

runtime=$(gcc -print-file-name=libasan.so)
if [ ! -e "$runtime" ]; then
  echo "install-zutoml.sh: gcc has no ASan runtime (install libasan8)" >&2
  exit 1
fi

work=$(mktemp -d)
cp -R "$src"/. "$work"
rm -f "$work"/src/*.o "$work"/src/*.so
if [ -n "$patch" ]; then
  git -C "$work" apply --verbose "$patch"
fi

makevars=$(mktemp)
cat >"$makevars" <<'EOF'
CFLAGS = -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined
LDFLAGS = -fsanitize=address,undefined
EOF

mkdir -p "$lib"
LD_PRELOAD=$runtime \
  ASAN_OPTIONS=detect_leaks=0:alloc_dealloc_mismatch=0 \
  R_MAKEVARS_USER=$makevars \
  R CMD INSTALL --no-docs --library="$lib" "$work" >&2

# A build that only looks sanitized is the failure to guard against.
so="$lib/zutoml/libs/zutoml.so"
if ! nm -D "$so" | grep -q "__asan_report"; then
  echo "install-zutoml.sh: $so has no ASan instrumentation" >&2
  exit 1
fi
if ! nm -D "$so" | grep -q "__ubsan_handle"; then
  echo "install-zutoml.sh: $so has no UBSan instrumentation" >&2
  exit 1
fi
rm -rf "$work" "$makevars"
echo "$runtime"
