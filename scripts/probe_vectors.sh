#!/usr/bin/env bash
# ReTrap artifact — attack-vector engineering (E1).
#
# Thin wrapper, like setup.sh: the probe itself is scripts/probe_vectors.py
# (Python 3.8+, standard library), so both entry points run the same code.
set -eu
exec python3 "$(dirname "$0")/probe_vectors.py" "$@"
