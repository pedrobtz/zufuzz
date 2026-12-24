#!/usr/bin/env bash
# r-cmd-check.yml's pre-install for the afl-engine job (R-CMD-check.yaml):
# AFL++ from apt (install-afl.sh), and a second afl-showmap built from the
# same AFL++ release with POSIX shared memory (USEMMAP, the macOS default),
# so the edge-map test runs against both kinds of segment (#56). Installed
# as /usr/local/bin/afl-showmap-posix, which the job names in
# ZUFUZZ_AFL_SHOWMAP_POSIX.
set -euo pipefail
"$(dirname "$0")/install-afl.sh"

# The apt package's version, 4.33c-1.1ubuntu1, is AFL++'s tag v4.33c.
version=$(dpkg-query -W -f='${Version}' afl++)
tag="v${version%%-*}"
src=$(mktemp -d)
git clone --quiet --depth 1 --branch "$tag" \
  https://github.com/AFLplusplus/AFLplusplus "$src"
# TEST_MMAP is the makefile's switch for USEMMAP on a system that has
# System V shared memory.
make -C "$src" afl-showmap TEST_MMAP=1 NO_PYTHON=1 AFL_NO_X86=1 >/dev/null
sudo install -m 0755 "$src/afl-showmap" /usr/local/bin/afl-showmap-posix
afl-showmap-posix -h 2>&1 | head -1 || true
