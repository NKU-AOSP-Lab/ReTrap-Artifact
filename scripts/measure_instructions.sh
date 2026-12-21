#!/usr/bin/env bash
#
# ReTrap artifact — per-request CPU cost (paper Table II).
#
# For each case, one uncached request is sent to a freshly restarted
# resolver and the CPU it costs is measured in two ways:
#
#   cpu_ms        CPU time the resolver container spends, from the cgroup
#                 CPU accounting. Always available.
#   instructions  instructions retired by the resolver process, from
#                 perf stat. Needs a host that exposes hardware performance
#                 counters to the container; reported as nan otherwise.
#
# An idle window of the same length is measured first and subtracted, so the
# result is the cost of the request itself. The median over the repeats is
# reported.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/common.sh
source "${SCRIPT_DIR}/common.sh"

REPEATS=3
WINDOW=10          # seconds per measurement window
QUERY_DELAY=2      # seconds into the window before the query is sent
BATCH=0            # requests per measurement window; 0 = per-case default
CASES="uncached dnssecflood sigkeytrap hashkeytrap rrsettrap nsectrap tagtrap cnametrap referraltrap delegationtrap worsttrap"
RUN_TAG=""
BIND_VERSIONS=""
NO_BUILD=false

usage() {
    cat <<'USAGE'
Usage: ./scripts/measure_instructions.sh [options]

Options
  --resolver NAME    bind (default), unbound, knot, pdns, technitium
  --repeats N        measurements per case, the median is reported (default 3)
  --window N         seconds per measurement window (default 10)
  --cases "a b c"    cases to measure (default: all baselines and vectors)
  --batch N          send N sequential uncached requests per window and report the
                     mean (default: 100 for the plain uncached request, 1 otherwise;
                     a single plain request is below the resolution of CPU-time
                     accounting)
  --protocol P       udp (default) or tcp
  --goodns-delay D   how long the correct name server of a referral waits before
                     it answers (default 1s)
  --bind-versions "9.20.2 9.20.12 9.20.22"   measure once per BIND version
  --run-tag LABEL    appended to the result directory name
  --vector-table PATH  attack-vector table (default: data/<resolver>/attack-vectors.tsv,
                     written by scripts/probe_vectors.sh)
  --no-build         use the images that are already built
  -h, --help         this text

Cases: uncached (plain non-DNSSEC request), the four baselines, the six
ReTrap vectors and worsttrap, as configured in the attack-vector table.
USAGE
}

# Parse `perf stat` output (on stdin) into "instructions=<n>".
parse_perf() {
    python3 -I - <<'PY'
import re, sys
text = sys.stdin.read()
value = "nan"
for line in text.splitlines():
    m = re.match(r"\s*([\d,]+(?:\.\d+)?)\s+instructions(?::[A-Za-z]+)?\s*$", line)
    if m:
        value = m.group(1).replace(",", "")
print(f"instructions={value}")
PY
}

median() {
    python3 -I - "$@" <<'PY'
import sys
values = sorted(float(v) for v in sys.argv[1:] if v not in ("", "nan"))
if not values:
    print("nan")
else:
    n = len(values)
    print(round(values[n // 2] if n % 2 else (values[n // 2 - 1] + values[n // 2]) / 2, 3))
PY
}

# measure runs every case once against the resolver that is currently up.
measure() {
    local protocol="$1"
    local multi_version="$2"

    start_testbed
    if resolver_needs_root; then
        start_root_authority
    fi
    wait_for_resolver
    RESOLVER_VERSION=$(detect_version)
    log "Detected resolver version: ${RESOLVER_VERSION}"

    local proc="${RESOLVER_PROC[$RESOLVER]}"
    local have_perf=false have_instructions=false
    if docker exec "$RESOLVER_CONTAINER" sh -c "command -v perf >/dev/null 2>&1"; then
        have_perf=true
        local probe
        probe=$(docker exec "$RESOLVER_CONTAINER" sh -c \
            "perf stat -e instructions -p \$(pgrep -o $proc) -- sleep 0.5" 2>&1 || true)
        if echo "$probe" | grep -qE "^[[:space:]]*[0-9,]+ +instructions"; then
            have_instructions=true
        fi
    fi
    if [ "$have_instructions" = false ]; then
        err "Hardware instruction counts are not available here"
        if [ "$have_perf" = false ]; then
            err "(perf is not installed in the resolver image)."
        else
            err "(the host does not expose performance counters to the container)."
        fi
        err "Reporting CPU time per request only (see README, E3)."
    fi

    local run_ts out_dir tag
    run_ts=$(date +%Y%m%d_%H%M%S)
    tag="${RUN_TAG:+${RUN_TAG}_}"
    [ "$multi_version" = true ] && tag="${tag}v${BIND_VERSION}_"
    out_dir="${LOCAL_DATA_DIR}/${RESOLVER}/instructions_${tag}${run_ts}"
    mkdir -p "$out_dir"
    log "Results: ${out_dir}"

    local results="${out_dir}/results.csv"
    echo "case,domain,qtype,depth,protocol,repeats,requests_per_window,instructions,cpu_ms,wall_ms,paper_instructions,paper_x" > "$results"

    for case in $CASES; do
        local domain qtype depth batch
        if [ "$case" = "uncached" ]; then
            domain="nodnssec"; qtype="A"; depth=1
        else
            if [[ ! -v "VEC_DOMAIN[$case]" ]]; then
                log "  ${case}: not configured for ${RESOLVER_NAME[$RESOLVER]}, skipped"
                continue
            fi
            domain="${VEC_DOMAIN[$case]}"; qtype="${VEC_QTYPE[$case]}"; depth="${VEC_DEPTH[$case]}"
        fi

        # The same query name xeval builds for its first query.
        local prefix="" qname
        for (( i = 1; i < depth; i++ )); do prefix="w.${prefix}"; done
        qname="${prefix}w1.1-${domain}"

        batch="$BATCH"
        if [ "$batch" -eq 0 ]; then
            if [ "$case" = "uncached" ]; then batch=100; else batch=1; fi
        fi

        log "========================================="
        log "  ${case}: ${qname} ${qtype} (${batch} request(s) per window)"
        log "========================================="

        local instr_values=() cpu_values=() wall_values=()
        local rep
        for (( rep = 1; rep <= REPEATS; rep++ )); do
            restart_resolver
            start_authorities_for "$case" "$protocol"

            local pid
            pid=$(docker exec "$RESOLVER_CONTAINER" pgrep -o "$proc" 2>/dev/null || true)
            if [ -z "$pid" ]; then
                err "Could not find the $proc process in $RESOLVER_CONTAINER"; exit 1
            fi

            # Idle window on the fresh resolver.
            docker exec "$RESOLVER_CONTAINER" rm -f /tmp/perf_query.txt
            local u0 u1 idle_cpu_ms
            u0=$(cpu_usage_usec)
            sleep "$WINDOW"
            u1=$(cpu_usage_usec)
            idle_cpu_ms=$(python3 -I -c "print(max(0.0, (float('$u1') - float('$u0')) / 1000.0))")

            # Query window: start perf, send exactly one query, wait for the window to end.
            if [ "$have_instructions" = true ]; then
                docker exec "$RESOLVER_CONTAINER" sh -c \
                    "perf stat -e instructions -p $pid -o /tmp/perf_query.txt -- sleep $WINDOW" >/dev/null 2>&1 &
                local perf_pid=$!
            fi
            u0=$(cpu_usage_usec)
            sleep "$QUERY_DELAY"

            local t0 t1 status batch_cmd
            t0=$(python3 -I -c 'import time; print(time.time())')
            if [ "$batch" -gt 1 ]; then
                # Sequential requests, each for a fresh name.
                printf -v batch_cmd 'i=1; while [ $i -le %d ]; do dig @%s %sw1.$i-%s %s +dnssec +time=60 +tries=1 >/dev/null 2>&1; i=$((i+1)); done' \
                    "$batch" "$RESOLVER_IP" "$prefix" "$domain" "$qtype"
                docker exec poc-client sh -c "$batch_cmd" >/dev/null 2>&1 || true
                status="BATCH"
            else
                status=$(docker exec poc-client dig "@$RESOLVER_IP" "$qname" "$qtype" \
                            +dnssec +time=60 +tries=1 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)
            fi
            t1=$(python3 -I -c 'import time; print(time.time())')
            if [ "$have_instructions" = true ]; then
                wait "$perf_pid" 2>/dev/null || true
            fi
            u1=$(cpu_usage_usec)

            local total_cpu_ms net_cpu_ms wall
            total_cpu_ms=$(python3 -I -c "print(max(0.0, (float('$u1') - float('$u0')) / 1000.0))")
            net_cpu_ms=$(python3 -I -c "print('%.2f' % max(0.0, (float('$total_cpu_ms') - float('$idle_cpu_ms')) / $batch))")
            wall=$(python3 -I -c "print(round(1000.0 * (float('$t1') - float('$t0')) / $batch, 1))")

            local instr="nan"
            if [ "$have_instructions" = true ]; then
                instr=$(docker exec "$RESOLVER_CONTAINER" cat /tmp/perf_query.txt 2>/dev/null | parse_perf)
                instr="${instr#instructions=}"
                instr=$(python3 -I -c "print(float('$instr') / $batch)" 2>/dev/null || echo nan)
            fi

            log "  run ${rep}/${REPEATS}: status=${status:-?} instructions=${instr/nan/n/a} cpu_ms=${net_cpu_ms} wall_ms=${wall}"
            instr_values+=("$instr")
            cpu_values+=("$net_cpu_ms")
            wall_values+=("$wall")

            stop_malicious_authority
        done

        local med_instr med_cpu med_wall
        med_instr=$(median "${instr_values[@]}")
        med_cpu=$(median "${cpu_values[@]}")
        med_wall=$(median "${wall_values[@]}")

        # Paper reference (Table II), when this resolver is in the table.
        local paper_instr paper_x
        paper_instr=$(python3 -I -c "
import json
d=json.load(open('config/paper_values.json'))['instructions'].get('$RESOLVER',{}).get('$case')
print(d['instructions'] if d else '')")
        paper_x=$(python3 -I -c "
import json
d=json.load(open('config/paper_values.json'))['instructions'].get('$RESOLVER',{}).get('$case')
print(d['x'] if d else '')")

        echo "${case},${domain},${qtype},${depth},${protocol},${REPEATS},${batch},${med_instr},${med_cpu},${med_wall},${paper_instr},${paper_x}" >> "$results"
        log "  median: instructions=${med_instr/nan/n/a} cpu_ms=${med_cpu} wall_ms=${med_wall} (paper: ${paper_instr:-n/a})"
    done

    log "========================================="
    log "  Wrote ${results}"
    log "========================================="

    # Comparison table: observed cost relative to an uncached request, next to the paper.
    python3 -I - "$results" "$out_dir/comparison.md" "${RESOLVER_NAME[$RESOLVER]} ${RESOLVER_VERSION} (${protocol})" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
base = next((r for r in rows if r["case"] == "uncached"), None)
lines = [f"# Per-request CPU cost — {sys.argv[3]}", "",
         "Observed values are the median of the repeats; the idle window is subtracted.",
         "`x` is the ratio to a plain uncached request, which is measured as the mean of a batch of sequential requests."]
if not any(r["instructions"] and r["instructions"].lower() != "nan" for r in rows):
    lines += ["", "Instruction counts are not available on this host (the container sees no "
                  "hardware performance counters); the CPU-time columns are the measurement."]
lines += ["", "| Case | Observed instructions | Observed x | Paper instructions | Paper x | Observed CPU ms | Observed x (CPU) |",
          "|---|---|---|---|---|---|---|"]

def ratio(value, base_value):
    try:
        value, base_value = float(value), float(base_value)
    except (TypeError, ValueError):
        return ""
    if value != value or base_value != base_value or base_value <= 0:   # nan or zero
        return ""
    return f"{value / base_value:.0f}x"

for r in rows:
    obs_i = r["instructions"] if r["instructions"] and r["instructions"].lower() != "nan" else "n/a"
    obs_x = (ratio(r["instructions"], base["instructions"]) if base else "") or "n/a"
    cpu_x = (ratio(r["cpu_ms"], base["cpu_ms"]) if base else "") or "n/a"
    lines.append(f"| {r['case']} | {obs_i} | {obs_x} | "
                 f"{r['paper_instructions'] or 'n/a'} | {r['paper_x'] + 'x' if r['paper_x'] else 'n/a'} | "
                 f"{float(r['cpu_ms']):.2f} | {cpu_x} |")
open(sys.argv[2], "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --resolver)       RESOLVER="$2"; shift 2 ;;
            --repeats)        REPEATS="$2"; shift 2 ;;
            --window)         WINDOW="$2"; shift 2 ;;
            --cases)          CASES="$2"; shift 2 ;;
            --batch)          BATCH="$2"; shift 2 ;;
            --protocol)       PROTOCOL="$2"; shift 2 ;;
            --goodns-delay)   GOODNS_DELAY="$2"; shift 2 ;;
            --bind-versions)  BIND_VERSIONS="$2"; shift 2 ;;
            --run-tag)        RUN_TAG="$2"; shift 2 ;;
            --vector-table)   CONFIG_FILE="$2"; shift 2 ;;
            --no-build)       NO_BUILD=true; shift ;;
            -h|--help)        usage; exit 0 ;;
            *)                err "Unknown option: $1"; usage; exit 1 ;;
        esac
    done

    select_resolver
    load_vectors

    local protocols protocol
    protocols=$(resolver_protocols) || exit 1
    protocol="${protocols%% *}"

    local versions="$BIND_VERSION" multi_version=false
    if [ -n "$BIND_VERSIONS" ]; then
        [ "$RESOLVER" = "bind" ] || { err "--bind-versions only applies to BIND."; exit 1; }
        versions="$BIND_VERSIONS"
        [ "$versions" != "${versions%% *}" ] && multi_version=true
    fi

    for version in $versions; do
        BIND_VERSION="$version"
        export BIND_VERSION
        [ "$multi_version" = true ] && log "############ BIND $version ############"
        measure "$protocol" "$multi_version"
    done
}

main "$@"
