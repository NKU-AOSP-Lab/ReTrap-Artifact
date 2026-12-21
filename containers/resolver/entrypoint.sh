#!/bin/sh
# ReTrap artifact — starts the resolver selected by RESOLVER.
#
#   RESOLVER       bind (default), unbound, knot, pdns, technitium
#   BIND_VERSION   9.20.12 (default), 9.20.2, 9.20.22   (RESOLVER=bind only)
#   BIND_FLAGS     extra flags for named, e.g. "-n 4"    (RESOLVER=bind only)
#
# The resolver runs in the foreground as the container's main process. Its
# version is written to /run/retrap-version, where the measurement scripts
# read it. Configuration files are in /usr/local/etc/retrap/.

set -e

# The measurement relies on unanswered queries timing out rather than on a
# fast ICMP destination-unreachable from the resolver.
iptables -A OUTPUT -p icmp --icmp-type 3 -j DROP 2>/dev/null || true

case "${RESOLVER:-bind}" in
bind)
    v="${BIND_VERSION:-9.20.12}"
    LD_LIBRARY_PATH="/opt/bind-$v/lib"
    export LD_LIBRARY_PATH
    named="/opt/bind-$v/sbin/named"
    "$named" -v 2>/dev/null | sed -n 's/.*BIND \([0-9][0-9.]*\).*/\1/p' | head -1 > /run/retrap-version
    mkdir -p /run/named
    # shellcheck disable=SC2086
    exec "$named" -g -4 -c /usr/local/etc/retrap/named.conf ${BIND_FLAGS:-}
    ;;
unbound)
    unbound -V 2>/dev/null | sed -n 's/.*Version \([0-9][0-9.]*\).*/\1/p' | head -1 > /run/retrap-version
    exec unbound -d -c /usr/local/etc/retrap/unbound.conf
    ;;
knot)
    kresd --version 2>/dev/null | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p' | head -1 > /run/retrap-version
    cd /var/cache/knot-resolver
    exec kresd -c /usr/local/etc/retrap/kresd.conf -n
    ;;
pdns)
    # 5.1 writes the version line to stderr, 5.3 to stdout.
    pdns_recursor --version 2>&1 | sed -n 's/.*Recursor \([0-9][0-9.]*\).*/\1/p' | head -1 > /run/retrap-version
    exec pdns_recursor --config-dir=/usr/local/etc/retrap/ --disable-syslog
    ;;
technitium)
    cp /etc/retrap-version /run/retrap-version
    exec /usr/local/technitium/start.sh
    ;;
*)
    echo "retrap-resolver: unknown RESOLVER '${RESOLVER}' (bind, unbound, knot, pdns, technitium)" >&2
    exit 1
    ;;
esac
