#!/usr/bin/env python3
"""ReTrap artifact — per-request CPU cost (paper Table II).

Python 3.8+ standard-library equivalent of scripts/measure_instructions.sh.
Runs on Linux, macOS, and Windows without requiring Bash.
"""

import argparse
import csv
from datetime import datetime
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import common

DEFAULT_CASES = (
    "uncached dnssecflood sigkeytrap hashkeytrap rrsettrap nsectrap "
    "tagtrap cnametrap referraltrap delegationtrap worsttrap"
)
QUERY_DELAY = 2


def parse_perf(text):
    for line in text.splitlines():
        match = re.match(r"\s*([\d,]+(?:\.\d+)?)\s+instructions(?::[A-Za-z]+)?\s*$", line)
        if match:
            return match.group(1).replace(",", "")
    return "nan"


def calc_median(values, digits=None):
    nums = []
    for raw in values:
        text = str(raw).strip()
        if not text or text.lower() == "nan":
            continue
        try:
            num = float(text)
        except ValueError:
            continue
        if not math.isnan(num):
            nums.append(num)
    if not nums:
        return "nan"
    nums.sort()
    n = len(nums)
    med = nums[n // 2] if n % 2 else (nums[n // 2 - 1] + nums[n // 2]) / 2.0
    return str(round(med, digits)) if digits is not None else str(med)


def load_paper_reference(resolver, case):
    paper_file = common.ROOT_DIR / "config" / "paper_values.json"
    data = json.loads(paper_file.read_text(encoding="utf-8"))
    entry = data.get("instructions", {}).get(resolver, {}).get(case)
    if not entry:
        return "", ""
    return str(entry.get("instructions", "")), str(entry.get("x", ""))


def format_ratio(value, base_value):
    try:
        v = float(value)
        b = float(base_value)
    except (TypeError, ValueError):
        return ""
    if math.isnan(v) or math.isnan(b) or b <= 0:
        return ""
    return f"{v / b:.0f}x"


def write_comparison(results_csv, comparison_md, title):
    with Path(results_csv).open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    base = next((r for r in rows if r["case"] == "uncached"), None)
    lines = [
        f"# Per-request CPU cost — {title}",
        "",
        "Observed values are the median of the repeats; the idle window is subtracted.",
        "`x` is the ratio to a plain uncached request, which is measured as the mean of a batch of sequential requests.",
    ]
    if not any(r["instructions"] and r["instructions"].lower() != "nan" for r in rows):
        lines += ["", "Instruction counts are not available on this host (the container sees no "
                      "hardware performance counters); the CPU-time columns are the measurement."]
    lines += [
        "",
        "| Case | Observed instructions | Observed x | Paper instructions | Paper x | Observed CPU ms | Observed x (CPU) |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        obs_x = format_ratio(r["instructions"], base["instructions"]) if base else ""
        obs_cpu_x = format_ratio(r["cpu_ms"], base["cpu_ms"]) if base else ""
        obs_i = r["instructions"] if r["instructions"] and r["instructions"].lower() != "nan" else "n/a"
        paper_i = r["paper_instructions"] or "n/a"
        paper_x = f"{r['paper_x']}x" if r["paper_x"] else "n/a"
        lines.append(
            f"| {r['case']} | {obs_i} | {obs_x or 'n/a'} | "
            f"{paper_i} | {paper_x} | {float(r['cpu_ms']):.2f} | {obs_cpu_x or 'n/a'} |"
        )
    text = "\n".join(lines) + "\n"
    Path(comparison_md).write_text(text, encoding="utf-8")
    print(text, end="")
    return text


def measure(cfg, vectors, *, protocol, multi_version, repeats, window, cases, batch_override, run_tag):
    common.start_testbed(cfg)
    if common.resolver_needs_root(cfg.resolver):
        common.start_root_authority()
    common.wait_for_resolver(cfg)
    common.detect_version(cfg)
    common.log(f"Detected resolver version: {cfg.resolver_version}")

    proc = common.RESOLVER_PROC[cfg.resolver]
    have_perf = False
    have_instructions = False
    perf_check = common.run_cmd(
        ["docker", "exec", common.RESOLVER_CONTAINER, "sh", "-c", "command -v perf >/dev/null 2>&1"],
        check=False,
    )
    if perf_check.returncode == 0:
        have_perf = True
        probe = common.run_cmd(
            ["docker", "exec", common.RESOLVER_CONTAINER, "sh", "-c",
             f"perf stat -e instructions -p $(pgrep -o {proc}) -- sleep 0.5"],
            check=False,
        )
        combined = (probe.stdout or "") + (probe.stderr or "")
        if re.search(r"^\s*[0-9,]+\s+instructions", combined, re.M):
            have_instructions = True

    if not have_instructions:
        common.err("Hardware instruction counts are not available here")
        if not have_perf:
            common.err("(perf is not installed in the resolver image).")
        else:
            common.err("(the host does not expose performance counters to the container).")
        common.err("Reporting CPU time per request only (see README, E3).")

    run_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    tag = f"{run_tag}_" if run_tag else ""
    if multi_version:
        tag = f"{tag}v{cfg.bind_version}_"
    out_rel = f"{common.LOCAL_DATA_DIR}/{cfg.resolver}/instructions_{tag}{run_ts}"
    out_dir = common.ROOT_DIR / out_rel
    out_dir.mkdir(parents=True, exist_ok=True)
    common.log(f"Results: {out_rel}")

    results_csv = out_dir / "results.csv"
    with results_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "case", "domain", "qtype", "depth", "protocol", "repeats",
            "requests_per_window", "instructions", "cpu_ms", "wall_ms",
            "paper_instructions", "paper_x",
        ])

    for case in cases:
        if case == "uncached":
            domain, qtype, depth = "nodnssec", "A", 1
        else:
            if case not in vectors:
                common.log(f"  {case}: not configured for {common.RESOLVER_NAME[cfg.resolver]}, skipped")
                continue
            spec = vectors[case]
            domain, qtype, depth = spec["domain"], spec["qtype"], spec["depth"]

        prefix = "w." * max(0, depth - 1)
        qname = common.build_query_name(domain, depth)
        batch = batch_override if batch_override > 0 else (100 if case == "uncached" else 1)

        common.log("=========================================")
        common.log(f"  {case}: {qname} {qtype} ({batch} request(s) per window)")
        common.log("=========================================")

        instr_values = []
        cpu_values = []
        wall_values = []

        for rep in range(1, repeats + 1):
            common.restart_resolver(cfg)
            common.start_authorities_for(cfg, vectors, case, protocol)

            pid_res = common.run_cmd(
                ["docker", "exec", common.RESOLVER_CONTAINER, "pgrep", "-o", proc],
                check=False,
            )
            pid = (pid_res.stdout or "").strip() if pid_res.returncode == 0 else ""
            if not pid:
                raise common.ScriptError(f"Could not find the {proc} process in {common.RESOLVER_CONTAINER}")

            common.run_cmd(
                ["docker", "exec", common.RESOLVER_CONTAINER, "rm", "-f", "/tmp/perf_query.txt"],
                check=False,
            )
            u0 = common.cpu_usage_usec()
            time.sleep(window)
            u1 = common.cpu_usage_usec()
            idle_cpu_ms = max(0.0, (u1 - u0) / 1000.0)

            perf_thread = None
            if have_instructions:
                perf_cmd = [
                    "docker", "exec", common.RESOLVER_CONTAINER, "sh", "-c",
                    f"perf stat -e instructions -p {pid} -o /tmp/perf_query.txt -- sleep {window}",
                ]
                perf_thread = threading.Thread(
                    target=lambda: common.run_cmd(perf_cmd, check=False),
                    daemon=True,
                )
                perf_thread.start()

            u0 = common.cpu_usage_usec()
            time.sleep(QUERY_DELAY)

            t0 = time.time()
            if batch > 1:
                batch_cmd = (
                    f"i=1; while [ $i -le {batch} ]; do "
                    f"dig @{common.RESOLVER_IP} {prefix}w1.$i-{domain} {qtype} "
                    f"+dnssec +time=60 +tries=1 >/dev/null 2>&1; i=$((i+1)); done"
                )
                common.run_cmd(["docker", "exec", "poc-client", "sh", "-c", batch_cmd], check=False)
                status = "BATCH"
            else:
                qres = common.run_cmd(
                    ["docker", "exec", "poc-client", "dig", f"@{common.RESOLVER_IP}",
                     qname, qtype, "+dnssec", "+time=60", "+tries=1"],
                    check=False,
                )
                out = (qres.stdout or "") + (qres.stderr or "")
                match = re.search(r"status: ([A-Z]+)", out)
                status = match.group(1) if match else ""
            t1 = time.time()

            if perf_thread is not None:
                perf_thread.join()
            u1 = common.cpu_usage_usec()

            total_cpu_ms = max(0.0, (u1 - u0) / 1000.0)
            net_cpu_ms = max(0.0, (total_cpu_ms - idle_cpu_ms) / batch)
            wall = round(1000.0 * (t1 - t0) / batch, 1)

            instr = "nan"
            if have_instructions:
                perf_file = common.run_cmd(
                    ["docker", "exec", common.RESOLVER_CONTAINER, "cat", "/tmp/perf_query.txt"],
                    check=False,
                )
                raw_instr = parse_perf(perf_file.stdout or "")
                try:
                    instr = str(float(raw_instr) / batch)
                except ValueError:
                    instr = "nan"

            common.log(
                f"  run {rep}/{repeats}: status={status or '?'} "
                f"instructions={'n/a' if instr == 'nan' else instr} cpu_ms={net_cpu_ms:.2f} wall_ms={wall}"
            )
            instr_values.append(instr)
            cpu_values.append(str(net_cpu_ms))
            wall_values.append(str(wall))
            common.stop_malicious_authority()

        med_instr = calc_median(instr_values)
        med_cpu = calc_median(cpu_values, 3)
        med_wall = calc_median(wall_values, 1)
        paper_instr, paper_x = load_paper_reference(cfg.resolver, case)

        with results_csv.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                case, domain, qtype, depth, protocol, repeats, batch,
                med_instr, med_cpu, med_wall, paper_instr, paper_x,
            ])
        common.log(
            f"  median: instructions={'n/a' if med_instr == 'nan' else med_instr} "
            f"cpu_ms={med_cpu} wall_ms={med_wall} "
            f"(paper: {paper_instr or 'n/a'})"
        )

    common.log("=========================================")
    common.log(f"  Wrote {out_rel}/results.csv")
    common.log("=========================================")

    write_comparison(
        results_csv,
        out_dir / "comparison.md",
        f"{common.RESOLVER_NAME[cfg.resolver]} {cfg.resolver_version} ({protocol})",
    )


def build_parser(cfg):
    parser = argparse.ArgumentParser(
        prog="python3 scripts/measure_instructions.py",
        description="Measure per-request CPU cost and retired instructions (paper Table II).",
    )
    parser.add_argument("--resolver", default=cfg.resolver,
                        help="bind (default), unbound, knot, pdns, technitium")
    parser.add_argument("--repeats", type=int, default=3,
                        help="measurements per case, the median is reported (default: 3)")
    parser.add_argument("--window", type=int, default=10,
                        help="seconds per measurement window (default: 10)")
    parser.add_argument("--cases", default=DEFAULT_CASES,
                        help="space-separated cases to measure (default: all baselines and vectors)")
    parser.add_argument("--batch", type=int, default=0,
                        help="requests per window (default: 100 for uncached, 1 otherwise)")
    parser.add_argument("--protocol", default=cfg.protocol,
                        help="udp (default) or tcp")
    parser.add_argument("--goodns-delay", default=cfg.goodns_delay,
                        help="how long the correct name server of a referral waits before "
                        "it answers (default: 1s)")
    parser.add_argument("--bind-versions", default="",
                        help='measure once per BIND version, e.g. "9.20.2 9.20.12 9.20.22"')
    parser.add_argument("--run-tag", default="",
                        help="appended to the result directory name")
    parser.add_argument("--vector-table", default=cfg.config_file, metavar="PATH",
                        help="attack-vector table (default: data/<resolver>/attack-vectors.tsv, "
                             "written by scripts/probe_vectors.py)")
    parser.add_argument("--no-build", action="store_true",
                        help="use the images that are already built")
    return parser


def main(argv=None):
    cfg = common.TestbedConfig.from_env()
    parser = build_parser(cfg)
    args = parser.parse_args(argv)

    cfg.resolver = args.resolver
    cfg.protocol = args.protocol
    cfg.goodns_delay = args.goodns_delay
    cfg.no_build = args.no_build
    cfg.config_file = args.vector_table

    try:
        common.select_resolver(cfg.resolver)
        _, vectors = common.load_vectors(cfg.resolver, cfg.config_file)
        protocol = common.resolver_protocols(cfg.resolver, cfg.protocol)[0]

        if args.bind_versions:
            if cfg.resolver != "bind":
                raise common.ScriptError("--bind-versions only applies to BIND.")
            versions = args.bind_versions.split()
            multi_version = len(versions) > 1
        else:
            versions = [cfg.bind_version]
            multi_version = False

        cases = args.cases.split()
        for version in versions:
            cfg.bind_version = version
            if multi_version:
                common.log(f"############ BIND {version} ############")
            measure(
                cfg, vectors,
                protocol=protocol,
                multi_version=multi_version,
                repeats=args.repeats,
                window=args.window,
                cases=cases,
                batch_override=args.batch,
                run_tag=args.run_tag,
            )
        return 0
    except KeyboardInterrupt:
        common.log("Interrupted. Cleaning up...")
        common.stop_malicious_authority()
        return 130
    except (common.ScriptError, OSError, subprocess.SubprocessError) as exc:
        common.err(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
