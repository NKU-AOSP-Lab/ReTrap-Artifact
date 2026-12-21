#!/bin/sh
# ReTrap artifact — headless configuration of the Technitium DNS Server.
#
# The server keeps its state in /etc/dns (binary config files, zones, cache).
# The first time the container starts, /etc/dns is empty: the server is started
# once in the background so that it writes its default configuration, the few
# settings the testbed contract requires are applied over the HTTP API on
# loopback, and the server is then restarted in the foreground as the
# container's main process. On later starts the configuration is already there
# and the script only starts the server.
#
# Everything below runs inside the container; nothing is downloaded (the
# testbed network is internal).

set -e

CONFIG_DIR=/etc/dns
APP_DIR=/usr/local/technitium/dns
APP="$APP_DIR/DnsServerApp.dll"
API="http://127.0.0.1:5380"

# The web console / HTTP API must never be reachable from the testbed network.
# These variables are only read when the config files do not exist yet, which
# is exactly the first start below.
export DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES=127.0.0.1
export DNS_SERVER_RECURSION=UseSpecifiedNetworkACL
export DNS_SERVER_RECURSION_NETWORK_ACL=10.10.0.0/16

mkdir -p "$CONFIG_DIR"

api() { # api <path> [curl args...]
    path="$1"
    shift
    curl -sS -G -H "Authorization: Bearer $TOKEN" "$API$path" "$@"
}

if [ ! -f "$CONFIG_DIR/dns.config" ]; then
    echo "[technitium] first start: generating configuration"
    dotnet "$APP" "$CONFIG_DIR" >/tmp/technitium-first-start.log 2>&1 &
    FIRST_PID=$!

    i=0
    while [ "$i" -lt 60 ]; do
        if curl -sS -o /dev/null "$API/api/user/login?user=admin&pass=admin" 2>/dev/null; then
            break
        fi
        i=$((i + 1))
        sleep 1
    done

    TOKEN=$(curl -sS "$API/api/user/login?user=admin&pass=admin" \
        | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    if [ -z "$TOKEN" ]; then
        echo "[technitium] ERROR: could not log in to the local API" >&2
        cat /tmp/technitium-first-start.log >&2
        kill "$FIRST_PID" 2>/dev/null || true
        exit 1
    fi

    # Settings: only what the contract requires (listen addresses, ACL,
    # validation on, no forwarders) plus two changes that keep the container
    # from touching anything outside of it.
    api /api/settings/set \
        --data-urlencode "dnsServerLocalEndPoints=10.10.2.3:53,127.0.0.1:53" \
        --data-urlencode "webServiceLocalAddresses=127.0.0.1" \
        --data-urlencode "recursion=UseSpecifiedNetworkACL" \
        --data-urlencode "recursionNetworkACL=10.10.0.0/16" \
        --data-urlencode "dnssecValidation=true" \
        --data-urlencode "dnsAppsEnableAutomaticUpdate=false" \
        --data-urlencode "saveCache=false" >/dev/null

    # No zone is configured as a forwarder zone: `test`, `txt`, `benign` and
    # `nodnssec` are reached through the testbed's signed root zone, which
    # delegates them (with the DS records of the two signed zones). Technitium
    # validates the chain from the root trust anchor in root-anchors.xml,
    # which is how a validating resolver reaches a signed zone in normal
    # operation.

    # The server creates a forwarder zone for ntp.org (pointing at itself) when
    # it generates a fresh configuration; the testbed has no use for it, so
    # remove it if it exists.
    api /api/zones/delete --data-urlencode "zone=ntp.org" >/dev/null 2>&1 || true

    kill "$FIRST_PID" 2>/dev/null || true
    wait "$FIRST_PID" 2>/dev/null || true
    echo "[technitium] configuration written to $CONFIG_DIR"
fi

exec dotnet "$APP" "$CONFIG_DIR"
