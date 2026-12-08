#!/usr/bin/env bash
# r-cmd-check.yml's pre-install for the afl-engine job (R-CMD-check.yaml):
# AFL++ from apt, so the engine-dependent tests run instead of skipping.
set -euo pipefail
sudo apt-get update
sudo apt-get install -y afl++
afl-fuzz -h 2>&1 | head -3 || true
# AFL detects a crash from how the child died. If core_pattern pipes cores to
# a handler, the signal is consumed before AFL sees it and every finding is
# silently lost.
echo core | sudo tee /proc/sys/kernel/core_pattern
