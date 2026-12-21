# Shared helpers for the ReTrap artifact scripts.
#
# Sourced by run_poc.sh, measure_instructions.sh and load_images.sh. It is not meant
# to be executed on its own. The calling script sets its own options
# (RESOLVER, RESOLVER_CPUS, ...) before sourcing this file.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

# Attack-vector table. Empty means the output of E1 for the selected resolver
# (see load_vectors); run_poc.sh and measure_instructions.sh set it with --vector-table.
CONFIG_FILE="${CONFIG_FILE:-}"

# How long the correct name server of a referral waits before it answers.
GOODNS_DELAY="${GOODNS_DELAY:-1s}"

# Addresses on the testbed network (see docker-compose.yml).
CLIENT_IP="10.10.0.2"
ATTACKER_IP="10.10.0.3"
MAL_AUTH_IP="10.10.1.4"
NS_BAD_IP="10.10.3.3"
NS_GOOD_IP="10.10.3.2"             # the correct name server of a referral
REFERRAL_WRONG_BASE="10.10.3.100"  # the wrong ones: this address and the ones after it
BENIGN_IP="10.10.4.2"
RESOLVER_IP="10.10.2.3"
ROOT_AUTH_IP="10.10.5.2"     # signed root zone, only used for Technitium

BASELINE_RATE=100
START_DELAY=10
RECOVERY_TIME=10
# How xeval issues the queries of one second: the authors' evaluator sent a
# whole batch at once ("burst"); "steady" spaces them evenly.
XEVAL_SCHEDULE="burst"

# Resolver -> display name.
declare -A RESOLVER_NAME=(
    [bind]="BIND"
    [unbound]="Unbound"
    [knot]="Knot Resolver"
    [pdns]="PowerDNS Recursor"
    [technitium]="Technitium"
)
# Main resolver process inside the container (used to attach perf).
declare -A RESOLVER_PROC=(
    [bind]=named
    [unbound]=unbound
    [knot]=kresd
    [pdns]=pdns_recursor
    [technitium]=dotnet
)

# Transport of the attack responses. "udp" sends every answer whole, which is
# the default in the paper's runs; "tcp" makes the malicious authority truncate
# answers above 1200 bytes, so that the resolver retries over TCP. PowerDNS
# drops UDP answers larger than its EDNS payload size, so it uses TCP.
declare -A RESOLVER_PROTOCOLS=(
    [bind]="udp"
    [unbound]="udp"
    [knot]="udp"
    [pdns]="tcp"
    [technitium]="udp"
)
PROTOCOL="${PROTOCOL:-}"

RESOLVER="${RESOLVER:-bind}"

# CPU model (see README, "CPU model"). The resolver container is limited by a
# CPU quota and is not pinned: it sees every CPU of the Docker environment and
# sizes its thread pools accordingly, as in the authors' environment (a
# 16-thread host with a one-CPU quota; Knot Resolver had no limit there).
#   RESOLVER_CPUS   above 0 pins the resolver to that many CPUs (cpuset 0..N-1)
#   RESOLVER_QUOTA  quota in cores; empty: 1, or 0 (no limit) for Knot
#                   Resolver; defaults to RESOLVER_CPUS when the resolver is pinned
RESOLVER_CPUS="${RESOLVER_CPUS:-0}"
RESOLVER_QUOTA="${RESOLVER_QUOTA:-}"
AUTHORITY_CPUS="${AUTHORITY_CPUS:-8}"                      # malicious authority
NSBAD_CPUS="${NSBAD_CPUS:-8}"                              # second malicious server
BIND_FLAGS="${BIND_FLAGS:-}"
BIND_VERSION="${BIND_VERSION:-9.20.12}"

SRC_DIR="/usr/local/retrap"          # key material, mounted read-only
DATA_DIR="/usr/local/data"           # results, mounted read-write
LOCAL_DATA_DIR="data"                # on the host

RESOLVER_CONTAINER="poc-resolver"
RESOLVER_VERSION="unknown"

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------

log() { echo "[$(date '+%H:%M:%S')] $*"; }
err() { echo "[$(date '+%H:%M:%S')] ERROR: $*" >&2; }

# -----------------------------------------------------------------------------
# Testbed control
# -----------------------------------------------------------------------------

# The root authority is only started for Knot Resolver and Technitium, which
# reach every zone through it (compose profile `root`).
compose() {
    case "$RESOLVER" in
        knot|technitium) docker compose --profile root "$@" ;;
        *)               docker compose "$@" ;;
    esac
}

# Knot Resolver and Technitium reach every zone through the testbed's root
# zone (Technitium cannot be configured with a trust anchor below the root;
# the authors' Knot configuration resolved through a root server as well). The
# other three resolvers have the zones configured directly.
resolver_needs_root() {
    [ "$RESOLVER" = "knot" ] || [ "$RESOLVER" = "technitium" ]
}

# images_present reports whether the tools image and the image of the selected
# resolver exist locally (built, or loaded from images/ by load_images.sh).
images_present() {
    docker image inspect retrap-tools:latest "retrap-${RESOLVER}:latest" >/dev/null 2>&1
}

# Build the images. Images that are already present are used as they are, so
# that prebuilt images are not rebuilt; FORCE_BUILD=true (--build) rebuilds
# them from source.
#
# The build downloads packages from the distribution archive and rustup, so a
# failed name lookup or a dropped connection does not mean that the build is
# broken. A build that fails on one of these network errors is retried (three
# attempts in total); layers that are already built are kept, so a retry
# resumes at the step that failed. Any other failure is returned right away.
NETWORK_ERROR_RE="Name or service not known|Temporary failure in name resolution|Temporary failure resolving|Could not resolve '[^']+'|Could not resolve host: |Failed to establish a new connection|NewConnectionError|ConnectTimeoutError|ReadTimeoutError|Connection timed out|Connection reset by peer|[Nn]etwork is unreachable|curl: \([0-9]+\) (Failed to connect|Operation timed out|Recv failure|SSL connection timeout|Empty reply from server)|50[234] (Bad Gateway|Service Unavailable|Gateway Time-out)|429 Too Many Requests"
BUILD_RETRY_DELAY="${BUILD_RETRY_DELAY:-30}"

build_images() {
    local log_file rc attempt
    if [ "${FORCE_BUILD:-false}" != true ] && images_present; then
        log "Using the images that are already present (pass --build to rebuild them from source)."
        return 0
    fi
    log "Building the tools image and the ${RESOLVER_NAME[$RESOLVER]} image (a few minutes on eight cores)..."
    log_file="$(mktemp "${TMPDIR:-/tmp}/retrap-build.XXXXXX")"
    for attempt in 1 2 3; do
        compose build 2>&1 | tee "$log_file"
        rc=${PIPESTATUS[0]}
        if [ "$rc" -eq 0 ]; then
            rm -f "$log_file"
            return 0
        fi
        if ! grep -Eq "$NETWORK_ERROR_RE" "$log_file"; then
            rm -f "$log_file"
            return "$rc"
        fi
        if [ "$attempt" -lt 3 ]; then
            err "The image build failed on a network error (attempt $attempt of 3); retrying in ${BUILD_RETRY_DELAY} seconds. The layers built so far are kept."
            sleep "$BUILD_RETRY_DELAY"
        fi
    done
    rm -f "$log_file"
    err "The image build failed on a network error three times."
    return 1
}

# The protocols a resolver is evaluated with: the ones the paper's runs used,
# or the one selected with --protocol.
resolver_protocols() {
    case "${PROTOCOL:-}" in
        "")      echo "${RESOLVER_PROTOCOLS[$RESOLVER]}" ;;
        both)    echo "udp tcp" ;;
        udp|tcp) echo "$PROTOCOL" ;;
        *)       err "Unknown protocol: $PROTOCOL (udp, tcp or both)"; return 1 ;;
    esac
}

# Validate $RESOLVER.
select_resolver() {
    if [ -z "${RESOLVER_NAME[$RESOLVER]:-}" ]; then
        err "Unknown resolver: $RESOLVER (known: ${!RESOLVER_NAME[*]})"
        exit 1
    fi
}

# Parse a rate preset such as "32:512:32" into "32,64,...,512".
expand_rates() {
    local spec="$1" start end step r out=""
    IFS=':' read -r start end step <<< "$spec"
    for (( r = start; r <= end; r += step )); do
        out="${out:+$out,}$r"
    done
    echo "$out"
}

# Load the vectors for the selected resolver from the config file.
load_vectors() {
    local table="${CONFIG_FILE:-$ROOT_DIR/$LOCAL_DATA_DIR/$RESOLVER/attack-vectors.tsv}"
    if [ ! -f "$table" ]; then
        if [ -n "$CONFIG_FILE" ]; then
            err "Attack-vector table not found: $table"
        else
            err "No attack-vector table at $table. Run ./scripts/probe_vectors.sh first (E1), or pass --vector-table PATH (config/attack-vectors.tsv holds the archived vectors)."
        fi
        exit 1
    fi
    VECTOR_ORDER=()
    declare -gA VEC_DOMAIN=() VEC_QTYPE=() VEC_DEPTH=() VEC_NSBAD=()
    local resolver vector domain qtype depth nsbad
    while IFS=$'\t' read -r resolver vector domain qtype depth nsbad || [ -n "${resolver:-}" ]; do
        [[ -z "${resolver:-}" || "$resolver" == \#* ]] && continue
        [ "$resolver" = "$RESOLVER" ] || continue
        VECTOR_ORDER+=("$vector")
        VEC_DOMAIN[$vector]="$domain"
        VEC_QTYPE[$vector]="$qtype"
        VEC_DEPTH[$vector]="$depth"
        VEC_NSBAD[$vector]="$nsbad"
    done < "$table"
    if [ ${#VECTOR_ORDER[@]} -eq 0 ]; then
        err "No vectors configured for resolver '$RESOLVER' in $table"
        exit 1
    fi
}

# Build (unless NO_BUILD=true) and start the testbed with the selected resolver.
start_testbed() {
    # The resolver container is pinned to RESOLVER_CPUS cores with a cpuset, so
    # that it sees exactly that many CPUs and sizes its worker threads as it
    # would on a machine with that many cores. CPU 0..N-1 are used.
    local host_cpus
    host_cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null || echo 1)
    if [ "$RESOLVER_CPUS" -gt "$host_cpus" ]; then
        err "--resolver-cpus $RESOLVER_CPUS exceeds the $host_cpus CPUs available to Docker."
        exit 1
    fi
    if [ "$RESOLVER_CPUS" -gt 0 ]; then
        if [ "$RESOLVER_CPUS" -eq 1 ]; then
            RESOLVER_CPUSET="0"
        else
            RESOLVER_CPUSET="0-$((RESOLVER_CPUS - 1))"
        fi
        [ -z "$RESOLVER_QUOTA" ] && RESOLVER_QUOTA="$RESOLVER_CPUS"
    else
        RESOLVER_CPUSET=""
        [ -z "$RESOLVER_QUOTA" ] && RESOLVER_QUOTA=1
    fi
    VISIBLE_CPUS="$host_cpus"

    local cpu_model
    if [ -n "$RESOLVER_CPUSET" ]; then
        cpu_model="pinned to CPUs $RESOLVER_CPUSET, quota $RESOLVER_QUOTA"
    elif [ "$RESOLVER_QUOTA" = "0" ]; then
        cpu_model="all $host_cpus CPUs, no quota"
    else
        cpu_model="all $host_cpus CPUs, quota $RESOLVER_QUOTA"
    fi
    log "Starting testbed (resolver=$RESOLVER: $cpu_model; authority cpus=$AUTHORITY_CPUS, ns_bad cpus=$NSBAD_CPUS)"
    export RESOLVER BIND_VERSION BIND_FLAGS RESOLVER_CPUSET RESOLVER_QUOTA VISIBLE_CPUS
    export AUTHORITY_CPUS NSBAD_CPUS
    [ -n "${AUTHORITY_CPUSET:-}" ] && export AUTHORITY_CPUSET
    if [ "${NO_BUILD:-false}" = false ]; then
        build_images || exit 1
    fi
    # The client container mounts ./data. If the directory does not exist,
    # Docker creates it as root, and the scripts, which run as the user,
    # cannot write their results into it.
    mkdir -p "$ROOT_DIR/data"
    compose up -d
}

wait_for_resolver() {
    log "Waiting for ${RESOLVER_NAME[$RESOLVER]} at $RESOLVER_IP ..."
    # Technitium writes its configuration on the first start, which can take
    # a minute or more on a slow machine.
    for _ in $(seq 1 90); do
        if [ "$(docker exec poc-client dig "@$RESOLVER_IP" www.nodnssec A +short +time=2 +tries=1 2>/dev/null)" = "$BENIGN_IP" ]; then
            log "${RESOLVER_NAME[$RESOLVER]} is ready."
            return 0
        fi
        sleep 2
    done
    err "${RESOLVER_NAME[$RESOLVER]} did not answer within 3 minutes."
    docker logs --tail 20 "$RESOLVER_CONTAINER" >&2 || true
    return 1
}

restart_resolver() {
    log "Restarting ${RESOLVER_NAME[$RESOLVER]} (clean cache and validation state)..."
    docker restart "$RESOLVER_CONTAINER" >/dev/null
    wait_for_resolver
}

# CPU time consumed by the resolver container so far, in microseconds
# (cgroup v2 cpu.stat, or cgroup v1 cpuacct).
cpu_usage_usec() {
    docker exec "$RESOLVER_CONTAINER" sh -c '
        if [ -f /sys/fs/cgroup/cpu.stat ]; then
            awk "/^usage_usec/ {print \$2}" /sys/fs/cgroup/cpu.stat
        elif [ -f /sys/fs/cgroup/cpuacct/cpuacct.usage ]; then
            awk "{printf \"%d\", \$1 / 1000}" /sys/fs/cgroup/cpuacct/cpuacct.usage
        else
            echo 0
        fi'
}

# The entrypoint of the resolver container writes its version at start-up.
detect_version() {
    local version
    version=$(docker exec "$RESOLVER_CONTAINER" cat /run/retrap-version 2>/dev/null | tr -d '\r\n')
    RESOLVER_VERSION="${version:-unknown}"
    echo "$RESOLVER_VERSION"
}

start_malicious_authority() {
    local role="${1:-parent}"
    local container="${2:-poc-malicious-authority}"
    local ip="${3:-$MAL_AUTH_IP}"
    local protocol="${4:-}"

    if [ -z "$protocol" ]; then
        protocol=$(resolver_protocols | cut -d' ' -f1)
    fi
    local enable_tcp=false
    case "$protocol" in
        tcp) enable_tcp=true ;;
        udp) ;;
        *)   err "Unknown protocol: $protocol (udp or tcp)"; return 1 ;;
    esac

    log "Starting malicious authority ($container, role=$role, ip=$ip, protocol=$protocol)..."
    docker restart "$container" >/dev/null 2>&1
    sleep 2

    docker exec -d "$container" autotraps \
        --server-ip "$ip" \
        --hosted-domain test,trap,txt \
        --role "$role" \
        --enable-tcp="$enable_tcp" \
        --key-directory "$SRC_DIR/autotraps/keys" \
        > /dev/null

    for _ in $(seq 1 30); do
        if docker exec poc-client dig "@$ip" healthcheck.test A +time=2 +tries=1 +short >/dev/null 2>&1; then
            log "$container is ready."
            return 0
        fi
        sleep 1
    done
    err "$container did not start within 30 seconds."
    return 1
}

# The number of name servers a ReferralTrap vector asks for (ns<N>-...-referraltrap.<zone>).
referral_ns_count() {
    local n
    n=$(printf '%s' "${1%%-*}" | sed -n 's/^ns\([0-9][0-9]*\)$/\1/p')
    printf '%s\n' "${n:-2}"
}

# The name servers of a ReferralTrap referral (see src/autotraps/referraltrap.go):
# num_ns-1 wrong ones, each on its own address (REFERRAL_WRONG_BASE and the
# addresses after it), and one correct one (NS_GOOD_IP) that answers after
# GOODNS_DELAY. The addresses are added to the privileged ns_bad container
# with `ip addr add`. The server framework listens on every address of its
# container and answers from the container's primary address, so one wrong
# server answers for all of them: queries to a wrong address are redirected
# to the primary address, and conntrack rewrites the source of the replies
# back to the address that was queried.
start_referral_servers() {
    local num_ns="${1:-2}" protocol="${2:-}" delay="${3:-$GOODNS_DELAY}"
    local enable_tcp=false prefix last i addr ip ready
    if [ -z "$protocol" ]; then
        protocol=$(resolver_protocols | cut -d' ' -f1)
    fi
    case "$protocol" in
        tcp) enable_tcp=true ;;
        udp) ;;
        *)   err "Unknown protocol: $protocol (udp or tcp)"; return 1 ;;
    esac
    prefix="${REFERRAL_WRONG_BASE%.*}"
    last="${REFERRAL_WRONG_BASE##*.}"

    log "Starting the referral's name servers ($((num_ns - 1)) wrong at ${REFERRAL_WRONG_BASE}+, 1 correct at $NS_GOOD_IP, delay $delay, protocol=$protocol)..."
    docker restart poc-ns-bad poc-ns-good >/dev/null 2>&1
    sleep 2
    for (( i = 0; i < num_ns - 1; i++ )); do
        addr="${prefix}.$(( last + i ))"
        docker exec poc-ns-bad ip addr add "$addr/24" dev eth0 2>/dev/null || true
        docker exec poc-ns-bad iptables -t nat -A PREROUTING -d "$addr/32" \
            -p udp --dport 53 -j DNAT --to-destination "$NS_BAD_IP:53"
    done
    if [ "$num_ns" -gt 1 ]; then
        # The log of the wrong server is kept in its container as well.
        docker exec -d poc-ns-bad sh -c "exec autotraps \
            --server-ip '$REFERRAL_WRONG_BASE' \
            --hosted-domain test,trap,txt \
            --role badns \
            --enable-tcp='$enable_tcp' \
            --key-directory '$SRC_DIR/autotraps/keys' \
            > /tmp/wrong.log 2>&1"
    fi
    # The log of the correct server is kept in its container: it shows which
    # names the resolver asked it for.
    docker exec -d poc-ns-good sh -c "exec autotraps \
        --server-ip '$NS_GOOD_IP' \
        --hosted-domain test,trap,txt \
        --role goodns \
        --enable-tcp='$enable_tcp' \
        --key-directory '$SRC_DIR/autotraps/keys' \
        --reply-delay '$delay' \
        > /tmp/goodns.log 2>&1"

    for ip in "$NS_GOOD_IP" "$REFERRAL_WRONG_BASE"; do
        ready=false
        for _ in $(seq 1 30); do
            if docker exec poc-client dig "@$ip" healthcheck.test A +time=5 +tries=1 +short >/dev/null 2>&1; then
                ready=true
                break
            fi
            sleep 1
        done
        if [ "$ready" != true ]; then
            err "The name server at $ip did not start within 30 seconds."
            return 1
        fi
    done
    log "The referral's name servers are ready."
}

stop_malicious_authority() {
    docker exec poc-malicious-authority sh -c "pkill -f autotraps 2>/dev/null" || true
    docker exec poc-ns-bad sh -c "pkill -f autotraps 2>/dev/null" || true
    docker exec poc-ns-good sh -c "pkill -f autotraps 2>/dev/null" 2>/dev/null || true
    docker exec poc-root-authority sh -c "pkill -f autotraps 2>/dev/null" 2>/dev/null || true
}

# Signed root zone that delegates the testbed's zones. Only Knot Resolver and
# Technitium need it (see resolver_needs_root). The `benign` program serves it
# (--role root).
start_root_authority() {
    log "Starting root authority (poc-root-authority, ip=$ROOT_AUTH_IP)..."
    docker restart poc-root-authority >/dev/null 2>&1
    sleep 2

    docker exec -d poc-root-authority benign \
        --role root \
        --ip "$ROOT_AUTH_IP" \
        --root-key-directory "$SRC_DIR/benign/keys_root" \
        --benign-key-directory "$SRC_DIR/benign/keys" \
        --test-key "$SRC_DIR/trust-anchor/test.key" \
        > /dev/null

    for _ in $(seq 1 30); do
        if docker exec poc-client dig "@$ROOT_AUTH_IP" . NS +time=2 +tries=1 +short >/dev/null 2>&1; then
            log "poc-root-authority is ready."
            return 0
        fi
        sleep 1
    done
    err "poc-root-authority did not start within 30 seconds."
    return 1
}

# Start the malicious authority (and ns_bad when the vector needs it) for one
# vector, plus the root authority when the resolver is Technitium.
start_authorities_for() {
    local vector="$1"
    local protocol="${2:-}"
    if resolver_needs_root; then
        start_root_authority
    fi
    start_malicious_authority "parent" "poc-malicious-authority" "$MAL_AUTH_IP" "$protocol"
    if [ "${VEC_NSBAD[$vector]:-no}" = "yes" ]; then
        start_referral_servers "$(referral_ns_count "${VEC_DOMAIN[$vector]}")" "$protocol"
    fi
}

# =============================================================================
# Self-checks: is DNSSEC validation really on, and is the testbed wired right?
# =============================================================================

selfcheck() {
    local failures=0

    check() {
        local name="$1" expected="$2"; shift 2
        local out
        out=$(docker exec poc-client "$@" 2>&1 || true)
        if echo "$out" | grep -qE "$expected"; then
            log "  self-check OK   : $name"
        else
            err "  self-check FAIL : $name (expected /$expected/)"
            echo "$out" | head -8 | sed 's/^/      /' >&2
            failures=$((failures + 1))
        fi
    }

    # Knot Resolver refuses the reserved name `test` (policy.special_names), so
    # its attack vectors and the two signed-name checks use the `trap` zone.
    local signed_zone="test"
    [ "$RESOLVER" = "knot" ] && signed_zone="trap"

    log "Self-checks against ${RESOLVER_NAME[$RESOLVER]} ($RESOLVER_IP):"
    check "unsigned zone resolves" "^${BENIGN_IP}$" \
        dig "@$RESOLVER_IP" www.nodnssec A +short +time=5 +tries=1
    check "signed benign zone resolves" "^${BENIGN_IP}$" \
        dig "@$RESOLVER_IP" www.benign A +short +time=5 +tries=1
    check "validly signed answer is accepted" "status: NOERROR" \
        dig "@$RESOLVER_IP" "w1.dnssec.${signed_zone}" A +dnssec +time=5 +tries=1
    check "bogus signature is rejected (SERVFAIL)" "status: SERVFAIL" \
        dig "@$RESOLVER_IP" "w1.bogus-ksk0zsk0ds0sig0tk1-bogus.${signed_zone}" A +dnssec +time=5 +tries=1
    check "names outside the testbed do not resolve" "(SERVFAIL|REFUSED|status: NXDOMAIN|timed out|no servers could be reached)" \
        dig "@$RESOLVER_IP" example.com A +time=3 +tries=1
    # The resolvers that are given a trust anchor for `benign` must mark its
    # answers as validated. Unbound and PowerDNS are not (see the resolver
    # image's README), as in the authors' configuration.
    case "$RESOLVER" in
        bind|knot|technitium)
            check "signed benign zone is validated (AD flag)" "flags:.* ad[ ;]" \
                dig "@$RESOLVER_IP" www.benign A +dnssec +time=5 +tries=1 ;;
    esac

    if [ "$failures" -ne 0 ]; then
        err "$failures self-check(s) failed. The resolver is not configured as the experiment requires."
        return 1
    fi
    log "All self-checks passed."
}
