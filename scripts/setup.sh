#!/usr/bin/env bash
# Both entry points run the same client-side DNS checks.
set -eu
exec python3 "$(dirname "$0")/setup.py" "$@"
