#!/bin/sh
# ReTrap artifact — install perf for instruction counts and profiles (E2, E7).
#
# Debian calls the package linux-perf, Ubuntu ships it as linux-tools. When
# neither is available the build continues without perf; the scripts then
# report CPU time instead of instructions.
set -e

apt-get -y install --no-install-recommends linux-perf \
    || apt-get -y install --no-install-recommends linux-tools-common linux-tools-generic \
    || { echo "WARNING: no perf package is available; instruction counts and profiles are disabled"; exit 0; }

# Ubuntu's perf wrapper looks for a toolchain that matches the running kernel;
# point /usr/local/bin/perf at the real binary instead.
if ls /usr/lib/linux-tools/*/perf >/dev/null 2>&1; then
    ln -sf "$(ls /usr/lib/linux-tools/*/perf | head -1)" /usr/local/bin/perf
fi
