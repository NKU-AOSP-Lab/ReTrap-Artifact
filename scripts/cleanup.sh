#!/usr/bin/env bash
#
# Stop the testbed. Containers and images are removed; result data under
# data/ is kept unless --all is given.

set -euo pipefail
cd "$(dirname "$0")/.."

docker compose --profile root down --remove-orphans

if [ "${1:-}" = "--all" ]; then
    echo "Removing result data under data/ ..."
    find data -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +
fi
