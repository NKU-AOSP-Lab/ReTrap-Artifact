#!/usr/bin/env bash
#
# ReTrap artifact — load the prebuilt x86-64 images from images/.
#
# images/retrap-amd64.tar.gz holds the tools image and the five resolver
# images as built from the Dockerfiles in containers/ for linux/amd64, the
# architecture of the evaluation machine. Loading them takes a few minutes.
#
# RETRAP_ALLOW_EMULATION=1 loads them on a host of another architecture, where
# they run under emulation (slow; for testing the archive only).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/common.sh
source "${SCRIPT_DIR}/common.sh"

IMAGES_DIR="${SCRIPT_DIR}/../images"
ARCHIVE="${IMAGES_DIR}/retrap-amd64.tar.gz"
IMAGES=(retrap-tools retrap-bind retrap-unbound retrap-knot retrap-pdns retrap-technitium)

if [ ! -f "$ARCHIVE" ]; then
    err "No ${ARCHIVE}: this copy of the artifact does not contain prebuilt images."
    err "The DNS setup check can build its own images without the archive."
    exit 1
fi

arch=$(docker info --format '{{.Architecture}}' 2>/dev/null || echo unknown)
case "$arch" in
    amd64|x86_64) ;;
    *)  if [ "${RETRAP_ALLOW_EMULATION:-}" != "1" ]; then
            err "The prebuilt images are for x86-64; this Docker environment is '$arch'."
            err "The DNS setup check can build its own images without the archive."
            err "RETRAP_ALLOW_EMULATION=1 allows x86-64 images under emulation."
            exit 1
        fi
        log "Warning: this Docker environment is '$arch'; the x86-64 images will run under emulation." ;;
esac

log "Loading $(du -h "$ARCHIVE" | cut -f1)..."
docker load -i "$ARCHIVE" >/dev/null
for name in "${IMAGES[@]}"; do
    docker tag "${name}:amd64" "${name}:latest"
done

log "Images loaded:"
docker images --format '{{.Repository}}:{{.Tag}}  {{.Size}}' | grep -E '^retrap-(tools|bind|unbound|knot|pdns|technitium):latest' | sed 's/^/  /'
log "Next: ./scripts/setup.sh --no-build"
