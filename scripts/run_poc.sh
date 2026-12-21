#!/usr/bin/env bash
#
# ReTrap artifact — measurement experiment.
#
# A benign client sends 100 QPS while the attacker ramps the attack rate
# through a list of steps. Per-second loss, delay and CPU are written to
# data/<resolver>/<vector>_<timestamp>/.
#
# See README.md for the claims this reproduces and how to run them.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/common.sh
source "${SCRIPT_DIR}/common.sh"

# =============================================================================
# Options
# =============================================================================

RATES=""
STEP_DURATION=10
CLIENT_DNSSEC="false"
CLIENT_CACHED="false"
RUN_TAG=""
BIND_VERSIONS=""
PROFILE_RUN="false"
PROFILE_DURATION=60
PROFILE_RATE=""
PROFILE_FREQUENCY=99
PROFILE_CALLGRAPH="true"
PLOT_CPU_AXIS_MODE="auto"
PLOT_CPU_MAX=""
BUILD_ONLY=false
NO_BUILD=false
SELFCHECK_ONLY=false
SKIP_SELFCHECK=false

usage() {
    cat <<'USAGE'
Usage: ./scripts/run_poc.sh [options] [vector ...]

Runs the measurement experiment against one resolver. With no vector given,
every vector of that resolver in data/<resolver>/attack-vectors.tsv (written
by scripts/probe_vectors.sh) is run.

Resolver
  --resolver NAME        bind (default), unbound, knot, pdns, technitium
  --resolver-cpus N      pin the resolver container to N CPUs (default: not pinned,
                         it sees every CPU and is limited by the quota only)
  --resolver-quota N     CPU quota of the resolver container in cores (default: 1;
                         0 = no limit, the default for Knot Resolver)
  --authority-cpus N     CPU limit of the malicious authority (default 8)
  --nsbad-cpus N         CPU limit of the second malicious server (default 8)
  --goodns-delay D       how long the correct name server of a referral waits
                         before it answers (default 1s)
  --protocol P           udp (default), tcp or both: how the malicious authority
                         sends its answers. udp sends every answer whole, as in
                         the paper's runs; tcp truncates answers above 1200
                         bytes, so that the resolver retries over TCP
  --bind-flags "..."     extra flags for named, e.g. "-n 4" (BIND only)
  --bind-version X       9.20.12 (default), 9.20.2, 9.20.22
  --bind-versions "..."  run everything once per BIND version, e.g. "9.20.2 9.20.22"

Methodology
  --paper                the paper's method, which is also the default: 32..512 QPS in
                         32-QPS steps, 10 s each
  --paper-unbound        the paper's Unbound method: 8..128 QPS in 8-QPS steps, 60 s each
  --rates "R1,R2,..."    explicit rate list (overrides the presets)
  --step-duration N      seconds per rate step (default 10)
  --dnssec               benign client queries the signed `benign` zone
                         (default: the unsigned `nodnssec` zone)
  --cached               warm the resolver cache with a first run of the same
                         names, then measure
  --run-tag LABEL        appended to the result directory name

Other
  --build                rebuild the images from source, even if they are present
  --no-build             use the images that are already present
  --build-only           rebuild the images, start the testbed, run nothing
  --selfcheck            run the validation self-checks and exit
  --vector-table PATH    attack-vector table (default: data/<resolver>/attack-vectors.tsv,
                         written by scripts/probe_vectors.sh)
  --skip-selfcheck       do not run the self-checks before the experiments
  --profile              run a perf profile experiment instead of the measurement
  --profile-duration N   seconds to profile (default 60)
  --profile-rate N       attack QPS during the profile (default: highest rate)
  --profile-frequency N  perf sampling frequency in Hz (default 99)
  --profile-callgraph T  true|false, collect call graphs (default true)
  --plot-cpu-axis-mode M auto|on|off for the auto-saved plots
  --plot-cpu-max N       fixed CPU axis maximum for the auto-saved plots
  -h, --help             this text
USAGE
}

# =============================================================================
# CPU monitoring (docker stats --no-stream in a loop)
# =============================================================================

monitor_cpu() {
    local container="$1"
    local output_csv="$2"
    local pid_file="$3"

    mkdir -p "$(dirname "$output_csv")"
    echo "TimeStamp,CpuUsage" > "$output_csv"

    (
        while true; do
            local cpu_pct
            cpu_pct=$(docker stats --no-stream --format "{{.CPUPerc}}" "$container" 2>/dev/null | tr -d '%')
            if [ -n "$cpu_pct" ]; then
                local ts
                ts=$(date +%s.%N 2>/dev/null || date +%s)
                echo "${ts},${cpu_pct}" >> "$output_csv"
            fi
            sleep 1
        done
    ) &
    echo $! > "$pid_file"
}

stop_cpu_monitor() {
    local pid_file="$1"
    if [ -f "$pid_file" ]; then
        local pid
        pid=$(cat "$pid_file")
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        rm -f "$pid_file"
    fi
}

render_result_plots() {
    local output_host="$1"
    local pdf_path="${output_host}/plot.pdf"
    local svg_path="${output_host}/plot.svg"
    local mpl_cache="${output_host}/.mplconfig"
    local plot_args=(--cpu-axis-mode "$PLOT_CPU_AXIS_MODE")

    if [ ! -f "${SCRIPT_DIR}/visualize.py" ]; then
        return 0
    fi
    mkdir -p "$mpl_cache"
    if [ -n "$PLOT_CPU_MAX" ]; then
        plot_args+=(--cpu-max "$PLOT_CPU_MAX")
    fi

    log "Rendering result plots..."
    if MPLBACKEND=Agg MPLCONFIGDIR="$mpl_cache" XDG_CACHE_HOME="$mpl_cache" \
        python3 "${SCRIPT_DIR}/visualize.py" "$output_host" --save "$pdf_path" "${plot_args[@]}" >/dev/null 2>&1; then
        log "Result plot saved to ${pdf_path}"
    else
        err "Failed to render the PDF plot (plots need pandas, matplotlib and numpy; the CSV files are complete without them)"
    fi
    MPLBACKEND=Agg MPLCONFIGDIR="$mpl_cache" XDG_CACHE_HOME="$mpl_cache" \
        python3 "${SCRIPT_DIR}/visualize.py" "$output_host" --save "$svg_path" "${plot_args[@]}" >/dev/null 2>&1 || true
    rm -rf "$mpl_cache"
}

# =============================================================================
# Metadata
# =============================================================================

generate_metadata() {
    local output_dir="$1"
    local vector="$2"
    local domain="$3"
    local depth="$4"
    local step_duration="$5"
    local client_domain="$6"
    local client_zone="$7"
    local qtype="$8"
    local protocol="$9"
    shift 9
    local rates=("$@")

    local num_steps=${#rates[@]}
    local max_rate=${rates[$((num_steps - 1))]}
    local attack_duration=$((step_duration * num_steps))
    local total_duration=$((START_DELAY + attack_duration + RECOVERY_TIME))

    local rate_json="["
    for i in "${!rates[@]}"; do
        [ "$i" -gt 0 ] && rate_json+=", "
        rate_json+="${rates[$i]}"
    done
    rate_json+="]"

    local pinned=false
    [ "$RESOLVER_CPUS" -gt 0 ] && pinned=true

    mkdir -p "$output_dir"
    cat > "${output_dir}/metadata.json" <<METAEOF
{
    "EvaluatedResolver": "${RESOLVER_NAME[$RESOLVER]}",
    "ResolverVersion": "${RESOLVER_VERSION}",
    "ResolverCPUFile": "resolver_cpu.csv",
    "MaliciousAthCPUFile": "malicious_cpu.csv",
    "QueryFile": "client_query.csv",
    "AttackFile": "attacker_query.csv",
    "Vector": "${vector}",
    "VectorTable": "${CONFIG_FILE:-${LOCAL_DATA_DIR}/${RESOLVER}/attack-vectors.tsv}",
    "Protocol": "${protocol}",
    "QueryRate": ${BASELINE_RATE},
    "QuerySchedule": "${XEVAL_SCHEDULE}",
    "QueryDuration": ${total_duration},
    "QueryDomain": "${client_domain}",
    "QueryZone": "${client_zone}",
    "QueryDNSSEC": ${CLIENT_DNSSEC},
    "QueryCached": ${CLIENT_CACHED},
    "AttackDomain": "${domain}",
    "AttackQType": "${qtype}",
    "AttackStartTime": ${START_DELAY},
    "AttackRate": ${max_rate},
    "AttackSchedule": "${XEVAL_SCHEDULE}",
    "AttackDuration": ${attack_duration},
    "AttackDepth": ${depth},
    "BenignServerType": "xserver",
    "BindFlags": "${BIND_FLAGS}",
    "ResolverPinned": ${pinned},
    "ResolverCPUs": ${RESOLVER_CPUS},
    "ResolverVisibleCPUs": ${VISIBLE_CPUS},
    "ResolverCPUQuota": ${RESOLVER_QUOTA},
    "AuthorityCPUs": ${AUTHORITY_CPUS},
    "GoodNSDelay": "${GOODNS_DELAY}",
    "NsBadCPUs": ${NSBAD_CPUS},
    "IsProgressiveAttack": true,
    "ProgressiveStepDuration": ${step_duration},
    "ProgressiveRateList": ${rate_json},
    "ProgressiveMaximumRate": ${max_rate},
    "ProgressiveRecoveryTime": ${RECOVERY_TIME}
}
METAEOF
}

# =============================================================================
# Measurement experiment
# =============================================================================

# The benign client queries w.<index>-<run>retrap.<zone>: the unsigned
# `nodnssec` zone by default, the signed `benign` zone with --dnssec. The run
# number keeps the names of one run apart from those of an earlier run.
next_client_domain() {
    local zone="nodnssec"
    [ "$CLIENT_DNSSEC" = "true" ] && zone="benign"
    echo "$((RANDOM % 1000 + 1))retrap.${zone}"
}

run_vector() {
    local vector="$1"
    local step_duration="$2"
    local rates_csv="$3"
    local protocol="$4"
    local tag="$5"

    local domain="${VEC_DOMAIN[$vector]}"
    local qtype="${VEC_QTYPE[$vector]}"
    local depth="${VEC_DEPTH[$vector]}"
    local ip="$RESOLVER_IP"

    local client_zone="nodnssec"
    [ "$CLIENT_DNSSEC" = "true" ] && client_zone="benign"
    local client_domain
    client_domain=$(next_client_domain)

    local rates
    IFS=',' read -ra rates <<< "$rates_csv"
    local num_steps=${#rates[@]}
    local total_duration=$((START_DELAY + step_duration * num_steps + RECOVERY_TIME))
    local run_ts
    run_ts=$(date +%Y%m%d_%H%M%S)
    local run_name="${vector}_${tag:+${tag}_}${run_ts}"
    local output_container="${DATA_DIR}/${RESOLVER}/${run_name}"
    local output_host="${LOCAL_DATA_DIR}/${RESOLVER}/${run_name}"

    log "========================================="
    log "  ${RESOLVER_NAME[$RESOLVER]} / ${vector}"
    log "========================================="
    log "  Attack domain: $domain ($qtype, depth $depth, protocol $protocol)"
    log "  Client domain: $client_domain (DNSSEC=$CLIENT_DNSSEC, cached=$CLIENT_CACHED)"
    log "  Rates: ${rates_csv} QPS (${step_duration}s each, ${num_steps} steps)"
    log "  Total duration: ${total_duration}s"
    log "  Output: ${output_host}"
    echo ""

    # 1. Clean resolver and fresh signatures on the malicious authority.
    restart_resolver
    start_authorities_for "$vector" "$protocol"

    # 2. Output directories and metadata. The directory is created on the
    # host: the container runs as root, and a directory it creates in the
    # bind mount cannot be written to by the scripts on a Linux host.
    mkdir -p "$output_host"
    generate_metadata "$output_host" "$vector" "$domain" "$depth" \
        "$step_duration" "$client_domain" "$client_zone" "$qtype" "$protocol" "${rates[@]}"

    # 3. Cached scenario: a first run of the same names fills the resolver
    #    cache, so that every query of the measured run is a cache hit.
    if [ "$CLIENT_CACHED" = "true" ]; then
        log "Warming the resolver cache with the names of this run..."
        docker exec poc-client xeval \
            --domain="$client_domain" \
            --ip="$ip" \
            --type=A \
            --rate="$BASELINE_RATE" \
            --duration="$total_duration" \
            --depth=0 \
            --subdomain=w \
            --schedule="$XEVAL_SCHEDULE" \
            --parse \
            --record_location="$output_container" \
            --record_filename=warmup_client_query.csv 2>&1 | sed 's/^/[Warmup] /' || true
    fi

    # 4. CPU monitors (background, on the host).
    local cpu_resolver_pid="/tmp/poc_cpu_resolver_$$.pid"
    local cpu_mal_pid="/tmp/poc_cpu_mal_$$.pid"
    monitor_cpu "$RESOLVER_CONTAINER" "${output_host}/resolver_cpu.csv" "$cpu_resolver_pid"
    monitor_cpu "poc-malicious-authority" "${output_host}/malicious_cpu.csv" "$cpu_mal_pid"

    # 5. Attack steps (background): baseline delay, then one xeval run per rate.
    (
        set +euo pipefail
        sleep "$START_DELAY"

        local is_first=true
        for rate in "${rates[@]}"; do
            log "Attack step: ${rate} QPS (subdomain=w${rate})"

            local append_flag="--append=true"
            if [ "$is_first" = true ]; then
                append_flag="--append=false"
                is_first=false
            fi

            docker exec poc-attacker xeval \
                --domain="$domain" \
                --ip="$ip" \
                --type="$qtype" \
                --rate="$rate" \
                --duration="$step_duration" \
                --depth="$depth" \
                --subdomain="w${rate}" \
                --schedule="$XEVAL_SCHEDULE" \
                --parse \
                --record_location="$output_container" \
                --record_filename=attacker_query.csv \
                "$append_flag" 2>&1 | sed 's/^/[Attacker] /' || true
            log "Finished attack step: ${rate} QPS"
        done
    ) &
    local attack_pid=$!

    # 6. Benign client (foreground).
    log "Starting client (${BASELINE_RATE} QPS for ${total_duration}s, domain=$client_domain)..."
    docker exec poc-client xeval \
        --domain="$client_domain" \
        --ip="$ip" \
        --type=A \
        --rate="$BASELINE_RATE" \
        --duration="$total_duration" \
        --depth=0 \
        --subdomain=w \
        --schedule="$XEVAL_SCHEDULE" \
        --parse \
        --record_location="$output_container" \
        --record_filename=client_query.csv 2>&1 | sed 's/^/[Client] /' || true

    # 7. Wait for the attack, then the recovery window.
    wait "$attack_pid" 2>/dev/null || true
    log "Recovery period (${RECOVERY_TIME}s)..."
    sleep "$RECOVERY_TIME"

    # 8. Stop monitors, render plots, stop the malicious authority.
    stop_cpu_monitor "$cpu_resolver_pid"
    stop_cpu_monitor "$cpu_mal_pid"
    render_result_plots "$output_host"
    stop_malicious_authority

    log "Result saved to: ${output_host}"
    echo ""
}

# =============================================================================
# Profile experiment
# =============================================================================

run_profile_vector() {
    local vector="$1"
    local profile_rate="$2"
    local profile_duration="$3"
    local protocol="$4"
    local tag="$5"

    local domain="${VEC_DOMAIN[$vector]}"
    local qtype="${VEC_QTYPE[$vector]}"
    local depth="${VEC_DEPTH[$vector]}"

    local run_ts
    run_ts=$(date +%Y%m%d_%H%M%S)
    local run_name="${vector}_profile_${tag:+${tag}_}${run_ts}"
    local output_host="${LOCAL_DATA_DIR}/${RESOLVER}/${run_name}"
    local output_container="${DATA_DIR}/${RESOLVER}/${run_name}"

    log "========================================="
    log "  ${RESOLVER_NAME[$RESOLVER]} / ${vector} PROFILE"
    log "========================================="
    log "  Attack domain: $domain (protocol $protocol)"
    log "  Attack rate: ${profile_rate} QPS for ${profile_duration}s"
    log "  perf: event=cpu-clock, frequency=${PROFILE_FREQUENCY}Hz, callgraph=${PROFILE_CALLGRAPH}"
    echo ""

    if ! docker exec "$RESOLVER_CONTAINER" sh -c "command -v perf >/dev/null 2>&1"; then
        err "perf is not installed in the resolver image."
        return 1
    fi

    restart_resolver
    start_authorities_for "$vector" "$protocol"

    mkdir -p "$output_host"

    local pinned=false
    [ "$RESOLVER_CPUS" -gt 0 ] && pinned=true

    cat > "${output_host}/metadata.json" <<METAEOF
{
    "ExperimentType": "profile",
    "EvaluatedResolver": "${RESOLVER_NAME[$RESOLVER]}",
    "ResolverVersion": "${RESOLVER_VERSION}",
    "Vector": "${vector}",
    "VectorTable": "${CONFIG_FILE:-${LOCAL_DATA_DIR}/${RESOLVER}/attack-vectors.tsv}",
    "Protocol": "${protocol}",
    "AttackDomain": "${domain}",
    "AttackRate": ${profile_rate},
    "AttackSchedule": "${XEVAL_SCHEDULE}",
    "AttackDuration": ${profile_duration},
    "AttackDepth": ${depth},
    "BindFlags": "${BIND_FLAGS}",
    "ResolverPinned": ${pinned},
    "ResolverCPUs": ${RESOLVER_CPUS},
    "ResolverVisibleCPUs": ${VISIBLE_CPUS},
    "ResolverCPUQuota": ${RESOLVER_QUOTA},
    "AuthorityCPUs": ${AUTHORITY_CPUS},
    "GoodNSDelay": "${GOODNS_DELAY}",
    "PerfEvent": "cpu-clock",
    "PerfFrequency": ${PROFILE_FREQUENCY},
    "PerfCallGraph": ${PROFILE_CALLGRAPH},
    "PerfStacks": "perf.stacks",
    "FlameGraph": "flamegraph.svg"
}
METAEOF

    local proc_pid
    proc_pid=$(docker exec "$RESOLVER_CONTAINER" pgrep -o "${RESOLVER_PROC[$RESOLVER]}" 2>/dev/null || true)
    if [ -z "$proc_pid" ]; then
        err "Could not find the ${RESOLVER_PROC[$RESOLVER]} process; skipping profile"
        return 1
    fi

    local callgraph_args=()
    if [ "$PROFILE_CALLGRAPH" = "true" ]; then
        # The system libraries (OpenSSL) are built without frame pointers on
        # x86-64: a frame-pointer call graph stops at the leaf, and the
        # validation functions above it never appear. arm64 keeps frame
        # pointers, and its DWARF unwinding is less complete.
        local arch
        arch=$(docker exec "$RESOLVER_CONTAINER" uname -m 2>/dev/null || echo unknown)
        if [ "$arch" = x86_64 ]; then
            callgraph_args=(--call-graph dwarf,16384)
        else
            callgraph_args=(--call-graph fp)
        fi
        log "  call graph: ${callgraph_args[1]} ($arch)"
    fi

    # Profile with the software cpu-clock event, as in the archived samples
    # behind Table III and Fig. 9.
    log "Starting perf record on ${RESOLVER_PROC[$RESOLVER]} (PID=$proc_pid, event=cpu-clock)..."
    docker exec "$RESOLVER_CONTAINER" rm -f /tmp/perf.data /tmp/perf.stacks 2>/dev/null || true
    (
        set +euo pipefail
        docker exec "$RESOLVER_CONTAINER" perf record -F "$PROFILE_FREQUENCY" -e cpu-clock -p "$proc_pid" "${callgraph_args[@]}" -o /tmp/perf.data -- sleep "$profile_duration" 2>&1 || true
    ) &
    local perf_pid=$!

    log "Starting profile attack..."
    docker exec poc-attacker xeval \
        --domain="$domain" \
        --ip="$RESOLVER_IP" \
        --type="$qtype" \
        --rate="$profile_rate" \
        --duration="$profile_duration" \
        --depth="$depth" \
        --subdomain=wprofile \
        --schedule="$XEVAL_SCHEDULE" \
        --parse=false \
        --record_location="$output_container" \
        --record_filename=attacker_query.csv 2>&1 | sed 's/^/[ProfileAttack] /' || true

    log "Waiting for perf data..."
    wait "$perf_pid" 2>/dev/null || true
    docker exec "$RESOLVER_CONTAINER" sh -c "perf script -i /tmp/perf.data > /tmp/perf.stacks" 2>/dev/null || true
    docker cp "$RESOLVER_CONTAINER":/tmp/perf.stacks "${output_host}/perf.stacks" 2>/dev/null || true

    if [ -s "${output_host}/perf.stacks" ]; then
        log "Rendering flame graph..."
        "${SCRIPT_DIR}/stackcollapse-perf.pl" "${output_host}/perf.stacks" 2>/dev/null | \
            "${SCRIPT_DIR}/flamegraph.pl" \
                --title "ReTrap ${vector} profile | ${RESOLVER_NAME[$RESOLVER]} ${RESOLVER_VERSION} | flags='${BIND_FLAGS}'" \
                --subtitle "perf -F ${PROFILE_FREQUENCY} | callgraph=${PROFILE_CALLGRAPH} | rate=${profile_rate}QPS | duration=${profile_duration}s" \
                > "${output_host}/flamegraph.svg" 2>/dev/null || true
        [ -s "${output_host}/flamegraph.svg" ] && log "Flame graph saved to ${output_host}/flamegraph.svg"
    else
        err "No perf stacks captured with the cpu-clock event"
    fi

    stop_malicious_authority
    log "Profile result saved to: ${output_host}"
    echo ""
}

# =============================================================================
# Main
# =============================================================================

main() {
    local vectors=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --resolver)          RESOLVER="$2"; shift 2 ;;
            --resolver-cpus)     RESOLVER_CPUS="$2"; shift 2 ;;
            --resolver-quota)    RESOLVER_QUOTA="$2"; shift 2 ;;
            --authority-cpus|--attacker-cpus) AUTHORITY_CPUS="$2"; shift 2 ;;
            --nsbad-cpus)        NSBAD_CPUS="$2"; shift 2 ;;
            --goodns-delay)      GOODNS_DELAY="$2"; shift 2 ;;
            --protocol)          PROTOCOL="$2"; shift 2 ;;
            --bind-flags)        BIND_FLAGS="$2"; shift 2 ;;
            --bind-version)      BIND_VERSION="$2"; shift 2 ;;
            --bind-versions)     BIND_VERSIONS="$2"; shift 2 ;;
            --paper)             RATES="$(expand_rates 32:512:32)"; STEP_DURATION=10; shift ;;
            --paper-unbound)     RATES="$(expand_rates 8:128:8)"; STEP_DURATION=60; shift ;;
            --rates)             RATES="$2"; shift 2 ;;
            --step-duration)     STEP_DURATION="$2"; shift 2 ;;
            --dnssec)            CLIENT_DNSSEC="true"; shift ;;
            --cached)            CLIENT_CACHED="true"; shift ;;
            --run-tag)           RUN_TAG="$2"; shift 2 ;;
            --build)             FORCE_BUILD=true; shift ;;
            --build-only)        BUILD_ONLY=true; FORCE_BUILD=true; shift ;;
            --no-build)          NO_BUILD=true; shift ;;
            --selfcheck)         SELFCHECK_ONLY=true; shift ;;
            --vector-table)      CONFIG_FILE="$2"; shift 2 ;;
            --skip-selfcheck)    SKIP_SELFCHECK=true; shift ;;
            --profile)           PROFILE_RUN="true"; shift ;;
            --profile-duration)  PROFILE_DURATION="$2"; shift 2 ;;
            --profile-rate)      PROFILE_RATE="$2"; shift 2 ;;
            --profile-frequency) PROFILE_FREQUENCY="$2"; shift 2 ;;
            --profile-callgraph) PROFILE_CALLGRAPH="$2"; shift 2 ;;
            --plot-cpu-axis-mode) PLOT_CPU_AXIS_MODE="$2"; shift 2 ;;
            --plot-cpu-max)      PLOT_CPU_MAX="$2"; shift 2 ;;
            -h|--help)           usage; exit 0 ;;
            -*)                  err "Unknown option: $1"; usage; exit 1 ;;
            *)                   vectors="$vectors $1"; shift ;;
        esac
    done

    select_resolver
    [ -z "$RATES" ] && RATES="$(expand_rates 32:512:32)"   # the paper's ramp

    local protocols first_protocol
    protocols=$(resolver_protocols) || exit 1
    first_protocol="${protocols%% *}"
    local multi_protocol=false
    [ "$protocols" != "$first_protocol" ] && multi_protocol=true

    local versions="$BIND_VERSION" multi_version=false
    if [ -n "$BIND_VERSIONS" ]; then
        [ "$RESOLVER" = "bind" ] || { err "--bind-versions only applies to BIND."; exit 1; }
        versions="$BIND_VERSIONS"
        [ "$versions" != "${versions%% *}" ] && multi_version=true
    fi

    load_vectors
    vectors=$(echo "$vectors" | xargs)
    [ -z "$vectors" ] && vectors="${VECTOR_ORDER[*]}"

    local client_zone="nodnssec"
    [ "$CLIENT_DNSSEC" = "true" ] && client_zone="benign"

    log "========================================="
    log "  ReTrap artifact — ${RESOLVER_NAME[$RESOLVER]}"
    log "========================================="
    log "  Vectors: $vectors"
    log "  Attack rates: $RATES QPS"
    log "  Step duration: ${STEP_DURATION}s"
    log "  Protocol(s): $protocols"
    log "  Client: ${BASELINE_RATE} QPS (zone=$client_zone, cached=$CLIENT_CACHED)"
    [ "$RESOLVER" = "bind" ] && log "  BIND: version(s) $versions, flags '${BIND_FLAGS}'"
    log "  Results: ${LOCAL_DATA_DIR}/${RESOLVER}/"
    echo ""

    for version in $versions; do
        BIND_VERSION="$version"
        export BIND_VERSION
        [ "$multi_version" = true ] && log "############ BIND $version ############"

        start_testbed
        if resolver_needs_root; then
            # Knot Resolver and Technitium reach every zone through the root
            # zone, so it has to be up before the first query.
            start_root_authority
        fi
        wait_for_resolver

        RESOLVER_VERSION=$(detect_version)
        # Start from an empty cache, so that nothing from an earlier configuration
        # (for example a referral to a different address) is still cached.
        restart_resolver
        log "Detected resolver version: ${RESOLVER_VERSION}"

        start_malicious_authority "parent" "poc-malicious-authority" "$MAL_AUTH_IP" "$first_protocol"

        if [ "$SKIP_SELFCHECK" = false ]; then
            selfcheck
        fi

        if [ "$SELFCHECK_ONLY" = true ] || [ "$BUILD_ONLY" = true ]; then
            log "Testbed is up. Nothing was run."
            exit 0
        fi

        for vector in $vectors; do
            if [[ ! -v "VEC_DOMAIN[$vector]" ]]; then
                err "Unknown vector for $RESOLVER: $vector (known: ${VECTOR_ORDER[*]})"
                exit 1
            fi
            for protocol in $protocols; do
                local tag=""
                [ "$multi_protocol" = true ] && tag="$protocol"
                [ -n "$RUN_TAG" ] && tag="${tag:+${tag}_}${RUN_TAG}"
                [ "$multi_version" = true ] && tag="${tag:+${tag}_}v${version}"
                if [ "$PROFILE_RUN" = "true" ]; then
                    local profile_rate="$PROFILE_RATE"
                    [ -z "$profile_rate" ] && profile_rate="${RATES##*,}"
                    run_profile_vector "$vector" "$profile_rate" "$PROFILE_DURATION" "$protocol" "$tag"
                else
                    run_vector "$vector" "$STEP_DURATION" "$RATES" "$protocol" "$tag"
                fi
            done
        done
    done

    log "========================================="
    log "  All runs complete."
    log "  Results: ${LOCAL_DATA_DIR}/${RESOLVER}/"
    log "  Summary: python3 scripts/summarize.py ${LOCAL_DATA_DIR}/${RESOLVER}"
    log "========================================="
}

cleanup() {
    log "Interrupted. Cleaning up..."
    for f in /tmp/poc_cpu_*_$$.pid; do
        [ -f "$f" ] && stop_cpu_monitor "$f"
    done
    stop_malicious_authority || true
    exit 1
}
trap cleanup INT TERM

main "$@"
