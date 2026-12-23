#!/usr/bin/env bash
# Runs docker/verify-image.R in docker/Dockerfile's image, each part under
# the R it needs, with that R's library only. Every part runs; the exit
# status is 1 if any check failed. Logs, artifacts and sidecars go to $1.
#
#   docker run --rm -v "$PWD:/work" -w /work zufuzz-san docker/verify-image.sh /work/verify-out
set -uo pipefail
out=${1:-verify-out}
mkdir -p "$out"
cat /opt/zufuzz/PROVENANCE | tee "$out/PROVENANCE"
status=0

# RD: the runtime is in bin/exec/R. Leak detection stays off in the parent
# as it does in every child (design section 10).
ASAN_OPTIONS=detect_leaks=0 R_LIBS="$ZUFUZZ_LIB_SAN" R_LIBS_SITE="$ZUFUZZ_LIB_SAN" \
  RDscript docker/verify-image.R --out="$out/rd" status worker config-a sigaltstack \
  || status=1

R_LIBS="$ZUFUZZ_LIB_STOCK" R_LIBS_SITE="$ZUFUZZ_LIB_STOCK" \
  Rscript docker/verify-image.R --out="$out/stock" config-b stock \
  || status=1

exit "$status"
