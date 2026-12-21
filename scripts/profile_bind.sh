#!/usr/bin/env bash
# ReTrap artifact — CPU profiles of BIND 9.20.2 and 9.20.22 (E4).
#
# Thin wrapper, like setup.sh and probe_vectors.sh: the experiment itself is
# scripts/profile_bind.py (Python 3.8+, standard library), so both entry points
# run the same code.
set -eu
exec python3 "$(dirname "$0")/profile_bind.py" "$@"
