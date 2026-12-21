#!/usr/bin/env python3
"""ReTrap artifact — measurement and CPU profiling experiment.

Python 3.8+ standard-library equivalent of scripts/run_poc.sh. Runs on Linux,
macOS, and Windows without requiring Bash.
"""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import threading
import time

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import common


def _parse_number(value):
    text = str(value).strip()
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return text


def _stream_prefixed(cmd, prefix, *, cwd=common.ROOT_DIR):
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        sys.stdout.write(f"{prefix}{line}")
        sys.stdout.flush()
    return proc.wait()


class CPUMonitor:
    """Samples `docker stats --no-stream` once per second into a CSV file."""

    def __init__(self, container, output_csv):
        self.container = container
        self.output_csv = Path(output_csv)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.output_csv.parent.mkdir(parents=True, exist_ok=True)
        self.output_csv.write_text("TimeStamp,CpuUsage\n", encoding="utf-8")
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            res = common.run_cmd(
                ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}", self.container],
                check=False,
            )
            cpu_pct = (res.stdout or "").strip().replace("%", "")
            if res.returncode == 0 and cpu_pct:
                with self.output_csv.open("a", encoding="utf-8") as handle:
                    handle.write(f"{time.time():.6f},{cpu_pct}\n")
            self._stop.wait(1.0)

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)


def render_result_plots(output_host, *, cpu_axis_mode="auto", cpu_max=""):
    visualize = SCRIPT_DIR / "visualize.py"
    if not visualize.is_file():
        return
    output_dir = Path(output_host)
    pdf_path = output_dir / "plot.pdf"
    svg_path = output_dir / "plot.svg"
    mpl_cache = output_dir / ".mplconfig"
    mpl_cache.mkdir(parents=True, exist_ok=True)

    plot_args = ["--cpu-axis-mode", cpu_axis_mode]
    if cpu_max:
        plot_args += ["--cpu-max", str(cpu_max)]

    env = dict(os.environ, MPLBACKEND="Agg", MPLCONFIGDIR=str(mpl_cache),
               XDG_CACHE_HOME=str(mpl_cache))
    common.log("Rendering result plots...")
    pdf_res = subprocess.run(
        [sys.executable, str(visualize), str(output_dir), "--save", str(pdf_path)] + plot_args,
        cwd=common.ROOT_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if pdf_res.returncode == 0:
        common.log(f"Result plot saved to {pdf_path}")
    else:
        common.err(
            "Failed to render the PDF plot "
            "(plots need pandas, matplotlib and numpy; the CSV files are complete without them)"
        )
    subprocess.run(
        [sys.executable, str(visualize), str(output_dir), "--save", str(svg_path)] + plot_args,
        cwd=common.ROOT_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    shutil.rmtree(mpl_cache, ignore_errors=True)


def generate_metadata(cfg, output_dir, *, vector, domain, depth, step_duration,
                      client_domain, client_zone, qtype, protocol, rates,
                      client_dnssec, client_cached):
    rates_int = [int(r) for r in rates]
    num_steps = len(rates_int)
    max_rate = rates_int[-1]
    attack_duration = step_duration * num_steps
    total_duration = common.START_DELAY + attack_duration + common.RECOVERY_TIME

    payload = {
        "EvaluatedResolver": common.RESOLVER_NAME[cfg.resolver],
        "ResolverVersion": cfg.resolver_version,
        "ResolverCPUFile": "resolver_cpu.csv",
        "MaliciousAthCPUFile": "malicious_cpu.csv",
        "QueryFile": "client_query.csv",
        "AttackFile": "attacker_query.csv",
        "Vector": vector,
        "VectorTable": common.vector_table_label(cfg.resolver, cfg.config_file),
        "Protocol": protocol,
        "QueryRate": common.BASELINE_RATE,
        "QuerySchedule": common.XEVAL_SCHEDULE,
        "QueryDuration": total_duration,
        "QueryDomain": client_domain,
        "QueryZone": client_zone,
        "QueryDNSSEC": bool(client_dnssec),
        "QueryCached": bool(client_cached),
        "AttackDomain": domain,
        "AttackQType": qtype,
        "AttackStartTime": common.START_DELAY,
        "AttackRate": max_rate,
        "AttackSchedule": common.XEVAL_SCHEDULE,
        "AttackDuration": attack_duration,
        "AttackDepth": int(depth),
        "BenignServerType": "xserver",
        "BindFlags": cfg.bind_flags,
        "ResolverPinned": cfg.resolver_cpus > 0,
        "ResolverCPUs": int(cfg.resolver_cpus),
        "ResolverVisibleCPUs": int(cfg.visible_cpus),
        "ResolverCPUQuota": _parse_number(cfg.resolver_quota),
        "AuthorityCPUs": _parse_number(cfg.authority_cpus),
        "NsBadCPUs": _parse_number(cfg.nsbad_cpus),
        "GoodNSDelay": cfg.goodns_delay,
        "IsProgressiveAttack": True,
        "ProgressiveStepDuration": int(step_duration),
        "ProgressiveRateList": rates_int,
        "ProgressiveMaximumRate": max_rate,
        "ProgressiveRecoveryTime": common.RECOVERY_TIME,
    }
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "metadata.json").write_text(json.dumps(payload, indent=4) + "\n", encoding="utf-8")
    return payload


def next_client_domain(client_dnssec):
    zone = "benign" if client_dnssec else "nodnssec"
    return f"{random.randint(1, 1000)}retrap.{zone}"


def run_vector(cfg, vectors, active_monitors, *, vector, step_duration, rates_csv,
               protocol, tag, client_dnssec, client_cached,
               plot_cpu_axis_mode, plot_cpu_max):
    spec = vectors[vector]
    domain = spec["domain"]
    qtype = spec["qtype"]
    depth = spec["depth"]
    ip = common.RESOLVER_IP

    client_zone = "benign" if client_dnssec else "nodnssec"
    client_domain = next_client_domain(client_dnssec)
    rates = [int(r.strip()) for r in rates_csv.split(",") if r.strip()]
    num_steps = len(rates)
    total_duration = common.START_DELAY + step_duration * num_steps + common.RECOVERY_TIME

    run_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    tag_part = f"{tag}_" if tag else ""
    run_name = f"{vector}_{tag_part}{run_ts}"
    output_container = f"{common.DATA_DIR}/{cfg.resolver}/{run_name}"
    output_host = common.ROOT_DIR / common.LOCAL_DATA_DIR / cfg.resolver / run_name
    output_rel = f"{common.LOCAL_DATA_DIR}/{cfg.resolver}/{run_name}"

    common.log("=========================================")
    common.log(f"  {common.RESOLVER_NAME[cfg.resolver]} / {vector}")
    common.log("=========================================")
    common.log(f"  Attack domain: {domain} ({qtype}, depth {depth}, protocol {protocol})")
    common.log(
        f"  Client domain: {client_domain} "
        f"(DNSSEC={'true' if client_dnssec else 'false'}, "
        f"cached={'true' if client_cached else 'false'})"
    )
    common.log(f"  Rates: {rates_csv} QPS ({step_duration}s each, {num_steps} steps)")
    common.log(f"  Total duration: {total_duration}s")
    common.log(f"  Output: {output_rel}")
    print("")

    common.restart_resolver(cfg)
    common.start_authorities_for(cfg, vectors, vector, protocol)

    # Created on the host: the container runs as root, and a directory it
    # creates in the bind mount cannot be written to by the scripts on a
    # Linux host.
    output_host.mkdir(parents=True, exist_ok=True)
    generate_metadata(
        cfg, output_host,
        vector=vector, domain=domain, depth=depth, step_duration=step_duration,
        client_domain=client_domain, client_zone=client_zone, qtype=qtype,
        protocol=protocol, rates=rates, client_dnssec=client_dnssec,
        client_cached=client_cached,
    )

    if client_cached:
        common.log("Warming the resolver cache with the names of this run...")
        _stream_prefixed([
            "docker", "exec", "poc-client", "xeval",
            f"--domain={client_domain}",
            f"--ip={ip}",
            "--type=A",
            f"--rate={common.BASELINE_RATE}",
            f"--duration={total_duration}",
            "--depth=0",
            "--subdomain=w",
            f"--schedule={common.XEVAL_SCHEDULE}",
            "--parse",
            f"--record_location={output_container}",
            "--record_filename=warmup_client_query.csv",
        ], "[Warmup] ")

    res_mon = CPUMonitor(common.RESOLVER_CONTAINER, output_host / "resolver_cpu.csv")
    mal_mon = CPUMonitor("poc-malicious-authority", output_host / "malicious_cpu.csv")
    active_monitors.extend([res_mon, mal_mon])
    res_mon.start()
    mal_mon.start()

    def attack_worker():
        time.sleep(common.START_DELAY)
        for idx, rate in enumerate(rates):
            common.log(f"Attack step: {rate} QPS (subdomain=w{rate})")
            append_flag = "--append=false" if idx == 0 else "--append=true"
            _stream_prefixed([
                "docker", "exec", "poc-attacker", "xeval",
                f"--domain={domain}",
                f"--ip={ip}",
                f"--type={qtype}",
                f"--rate={rate}",
                f"--duration={step_duration}",
                f"--depth={depth}",
                f"--subdomain=w{rate}",
                f"--schedule={common.XEVAL_SCHEDULE}",
                "--parse",
                f"--record_location={output_container}",
                "--record_filename=attacker_query.csv",
                append_flag,
            ], "[Attacker] ")
            common.log(f"Finished attack step: {rate} QPS")

    attack_thread = threading.Thread(target=attack_worker, daemon=True)
    attack_thread.start()

    try:
        common.log(
            f"Starting client ({common.BASELINE_RATE} QPS for {total_duration}s, "
            f"domain={client_domain})..."
        )
        _stream_prefixed([
            "docker", "exec", "poc-client", "xeval",
            f"--domain={client_domain}",
            f"--ip={ip}",
            "--type=A",
            f"--rate={common.BASELINE_RATE}",
            f"--duration={total_duration}",
            "--depth=0",
            "--subdomain=w",
            f"--schedule={common.XEVAL_SCHEDULE}",
            "--parse",
            f"--record_location={output_container}",
            "--record_filename=client_query.csv",
        ], "[Client] ")

        attack_thread.join()
        common.log(f"Recovery period ({common.RECOVERY_TIME}s)...")
        time.sleep(common.RECOVERY_TIME)
    finally:
        res_mon.stop()
        mal_mon.stop()
        for mon in (res_mon, mal_mon):
            if mon in active_monitors:
                active_monitors.remove(mon)

    render_result_plots(output_host, cpu_axis_mode=plot_cpu_axis_mode, cpu_max=plot_cpu_max)
    common.stop_malicious_authority()
    common.log(f"Result saved to: {output_rel}")
    print("")


def run_profile_vector(cfg, vectors, *, vector, profile_rate, profile_duration,
                       protocol, tag, profile_frequency, profile_callgraph):
    spec = vectors[vector]
    domain = spec["domain"]
    qtype = spec["qtype"]
    depth = spec["depth"]

    run_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    tag_part = f"{tag}_" if tag else ""
    run_name = f"{vector}_profile_{tag_part}{run_ts}"
    output_host = common.ROOT_DIR / common.LOCAL_DATA_DIR / cfg.resolver / run_name
    output_rel = f"{common.LOCAL_DATA_DIR}/{cfg.resolver}/{run_name}"
    output_container = f"{common.DATA_DIR}/{cfg.resolver}/{run_name}"

    common.log("=========================================")
    common.log(f"  {common.RESOLVER_NAME[cfg.resolver]} / {vector} PROFILE")
    common.log("=========================================")
    common.log(f"  Attack domain: {domain} (protocol {protocol})")
    common.log(f"  Attack rate: {profile_rate} QPS for {profile_duration}s")
    common.log(
        f"  perf: event=cpu-clock, frequency={profile_frequency}Hz, "
        f"callgraph={'true' if profile_callgraph else 'false'}"
    )
    print("")

    have_perf = common.run_cmd(
        ["docker", "exec", common.RESOLVER_CONTAINER, "sh", "-c", "command -v perf >/dev/null 2>&1"],
        check=False,
    )
    if have_perf.returncode != 0:
        common.err("perf is not installed in the resolver image.")
        raise common.ScriptError("perf is not installed in the resolver image.")

    common.restart_resolver(cfg)
    common.start_authorities_for(cfg, vectors, vector, protocol)

    output_host.mkdir(parents=True, exist_ok=True)

    payload = {
        "ExperimentType": "profile",
        "EvaluatedResolver": common.RESOLVER_NAME[cfg.resolver],
        "ResolverVersion": cfg.resolver_version,
        "Vector": vector,
        "VectorTable": common.vector_table_label(cfg.resolver, cfg.config_file),
        "Protocol": protocol,
        "AttackDomain": domain,
        "AttackRate": int(profile_rate),
        "AttackSchedule": common.XEVAL_SCHEDULE,
        "AttackDuration": int(profile_duration),
        "AttackDepth": int(depth),
        "BindFlags": cfg.bind_flags,
        "ResolverPinned": cfg.resolver_cpus > 0,
        "ResolverCPUs": int(cfg.resolver_cpus),
        "ResolverVisibleCPUs": int(cfg.visible_cpus),
        "ResolverCPUQuota": _parse_number(cfg.resolver_quota),
        "AuthorityCPUs": _parse_number(cfg.authority_cpus),
        "GoodNSDelay": cfg.goodns_delay,
        "PerfEvent": "cpu-clock",
        "PerfFrequency": int(profile_frequency),
        "PerfCallGraph": bool(profile_callgraph),
        "PerfStacks": "perf.stacks",
        "FlameGraph": "flamegraph.svg",
    }
    (output_host / "metadata.json").write_text(json.dumps(payload, indent=4) + "\n", encoding="utf-8")

    proc_name = common.RESOLVER_PROC[cfg.resolver]
    pid_res = common.run_cmd(
        ["docker", "exec", common.RESOLVER_CONTAINER, "pgrep", "-o", proc_name],
        check=False,
    )
    proc_pid = (pid_res.stdout or "").strip() if pid_res.returncode == 0 else ""
    if not proc_pid:
        common.err(f"Could not find the {proc_name} process; skipping profile")
        raise common.ScriptError(f"Could not find the {proc_name} process.")

    # Profile with the software cpu-clock event, as in the archived samples
    # behind Table III and Fig. 9.
    common.log(f"Starting perf record on {proc_name} (PID={proc_pid}, event=cpu-clock)...")
    common.run_cmd(
        ["docker", "exec", common.RESOLVER_CONTAINER, "rm", "-f", "/tmp/perf.data", "/tmp/perf.stacks"],
        check=False,
    )
    perf_cmd = ["docker", "exec", common.RESOLVER_CONTAINER, "perf", "record",
                "-F", str(profile_frequency), "-e", "cpu-clock", "-p", proc_pid]
    if profile_callgraph:
        # The system libraries (OpenSSL) are built without frame pointers on
        # x86-64: a frame-pointer call graph stops at the leaf, and the
        # validation functions above it never appear. arm64 keeps frame
        # pointers, and its DWARF unwinding is less complete.
        arch_res = common.run_cmd(
            ["docker", "exec", common.RESOLVER_CONTAINER, "uname", "-m"], check=False)
        arch = (arch_res.stdout or "").strip()
        callgraph = "dwarf,16384" if arch == "x86_64" else "fp"
        common.log(f"  call graph: {callgraph} ({arch or 'unknown architecture'})")
        perf_cmd += ["--call-graph", callgraph]
    perf_cmd += ["-o", "/tmp/perf.data", "--", "sleep", str(profile_duration)]

    perf_thread = threading.Thread(
        target=lambda: common.run_cmd(perf_cmd, capture=False, check=False),
        daemon=True,
    )
    perf_thread.start()

    common.log("Starting profile attack...")
    _stream_prefixed([
        "docker", "exec", "poc-attacker", "xeval",
        f"--domain={domain}",
        f"--ip={common.RESOLVER_IP}",
        f"--type={qtype}",
        f"--rate={profile_rate}",
        f"--duration={profile_duration}",
        f"--depth={depth}",
        "--subdomain=wprofile",
        f"--schedule={common.XEVAL_SCHEDULE}",
        "--parse=false",
        f"--record_location={output_container}",
        "--record_filename=attacker_query.csv",
    ], "[ProfileAttack] ")

    common.log("Waiting for perf data...")
    perf_thread.join()
    common.run_cmd(
        ["docker", "exec", common.RESOLVER_CONTAINER, "sh", "-c",
         "perf script -i /tmp/perf.data > /tmp/perf.stacks"],
        check=False,
    )
    stacks_path = output_host / "perf.stacks"
    common.run_cmd(
        ["docker", "cp", f"{common.RESOLVER_CONTAINER}:/tmp/perf.stacks", str(stacks_path)],
        check=False,
    )

    if stacks_path.is_file() and stacks_path.stat().st_size > 0:
        collapse = SCRIPT_DIR / "stackcollapse-perf.pl"
        flame = SCRIPT_DIR / "flamegraph.pl"
        if collapse.is_file() and flame.is_file() and shutil.which("perl"):
            common.log("Rendering flame graph...")
            collapsed = subprocess.run(
                ["perl", str(collapse), str(stacks_path)],
                capture_output=True, text=True, check=False,
            )
            if collapsed.returncode == 0 and collapsed.stdout:
                svg_res = subprocess.run(
                    [
                        "perl", str(flame),
                        "--title",
                        f"ReTrap {vector} profile | {common.RESOLVER_NAME[cfg.resolver]} "
                        f"{cfg.resolver_version} | flags='{cfg.bind_flags}'",
                        "--subtitle",
                        f"perf -F {profile_frequency} | "
                        f"callgraph={'true' if profile_callgraph else 'false'} | "
                        f"rate={profile_rate}QPS | duration={profile_duration}s",
                    ],
                    input=collapsed.stdout, capture_output=True, text=True, check=False,
                )
                svg_path = output_host / "flamegraph.svg"
                if svg_res.returncode == 0 and svg_res.stdout:
                    svg_path.write_text(svg_res.stdout, encoding="utf-8")
                    common.log(f"Flame graph saved to {svg_path}")
    else:
        common.err("No perf stacks captured with the cpu-clock event")

    common.stop_malicious_authority()
    common.log(f"Profile result saved to: {output_rel}")
    print("")


def _str_to_bool(value):
    lower = value.strip().lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    raise argparse.ArgumentTypeError("expected true or false")


class _PresetAction(argparse.Action):
    def __init__(self, option_strings, dest, rates_spec, step_duration, **kwargs):
        self.rates_spec = rates_spec
        self.step_duration = step_duration
        super().__init__(option_strings, dest, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        namespace.rates = common.expand_rates(self.rates_spec)
        namespace.step_duration = self.step_duration


def build_parser(cfg):
    parser = argparse.ArgumentParser(
        prog="python3 scripts/run_poc.py",
        description="Runs the measurement experiment against one resolver. "
                    "With no vector given, every vector configured for that resolver "
                    "in data/<resolver>/attack-vectors.tsv is run.",
    )
    parser.add_argument("--resolver", default=cfg.resolver,
                        help="bind (default), unbound, knot, pdns, technitium")
    parser.add_argument("--resolver-cpus", type=int, default=cfg.resolver_cpus,
                        help="pin the resolver container to N CPUs (default: 0, not pinned)")
    parser.add_argument("--resolver-quota", default=cfg.resolver_quota,
                        help="CPU quota of the resolver container in cores (default: 1; 0 = no limit)")
    parser.add_argument("--authority-cpus", "--attacker-cpus", dest="authority_cpus",
                        default=cfg.authority_cpus,
                        help="CPU limit of the malicious authority (default: 8)")
    parser.add_argument("--nsbad-cpus", default=cfg.nsbad_cpus,
                        help="CPU limit of the second malicious server (default: 8)")
    parser.add_argument("--goodns-delay", default=cfg.goodns_delay,
                        help="how long the correct name server of a referral waits before "
                        "it answers (default: 1s)")
    parser.add_argument("--protocol", default=cfg.protocol,
                        help="udp (default), tcp or both")
    parser.add_argument("--bind-flags", default=cfg.bind_flags,
                        help='extra flags for named, e.g. "-n 4" (BIND only)')
    parser.add_argument("--bind-version", default=cfg.bind_version,
                        help="9.20.12 (default), 9.20.2, 9.20.22")
    parser.add_argument("--bind-versions", default="",
                        help='run everything once per BIND version, e.g. "9.20.2 9.20.22"')

    parser.add_argument("--paper", action=_PresetAction, rates_spec="32:512:32",
                        step_duration=10,
                        help="the paper's method, which is also the default: 32..512 QPS in "
                             "32-QPS steps, 10 s each")
    parser.add_argument("--paper-unbound", action=_PresetAction, rates_spec="8:128:8",
                        step_duration=60,
                        help="the paper's Unbound method: 8..128 QPS in 8-QPS steps, 60 s each")
    parser.add_argument("--rates", default="",
                        help='explicit rate list, e.g. "64,128,256,512"')
    parser.add_argument("--step-duration", type=int, default=10,
                        help="seconds per rate step (default: 10)")
    parser.add_argument("--dnssec", action="store_true",
                        help="benign client queries the signed benign zone")
    parser.add_argument("--cached", action="store_true",
                        help="warm the resolver cache with a first run of the same names")
    parser.add_argument("--run-tag", default="",
                        help="appended to the result directory name")

    parser.add_argument("--build", action="store_true",
                        help="rebuild the images from source, even if they are present")
    parser.add_argument("--build-only", action="store_true",
                        help="rebuild the images, start the testbed, run nothing")
    parser.add_argument("--no-build", action="store_true",
                        help="use the images that are already present")
    parser.add_argument("--selfcheck", action="store_true",
                        help="run the validation self-checks and exit")
    parser.add_argument("--vector-table", default=cfg.config_file, metavar="PATH",
                        help="attack-vector table (default: data/<resolver>/attack-vectors.tsv, "
                             "written by scripts/probe_vectors.py)")
    parser.add_argument("--skip-selfcheck", action="store_true",
                        help="do not run the self-checks before the experiments")
    parser.add_argument("--profile", action="store_true",
                        help="run a perf profile experiment instead of the measurement")
    parser.add_argument("--profile-duration", type=int, default=60,
                        help="seconds to profile (default: 60)")
    parser.add_argument("--profile-rate", default="",
                        help="attack QPS during the profile (default: highest rate)")
    parser.add_argument("--profile-frequency", type=int, default=99,
                        help="perf sampling frequency in Hz (default: 99)")
    parser.add_argument("--profile-callgraph", type=_str_to_bool, default=True,
                        help="true|false, collect call graphs (default: true)")
    parser.add_argument("--plot-cpu-axis-mode", default="auto",
                        help="auto|on|off for the auto-saved plots")
    parser.add_argument("--plot-cpu-max", default="",
                        help="fixed CPU axis maximum for the auto-saved plots")
    parser.add_argument("vectors", nargs="*", help="optional subset of vectors to run")
    return parser


def main(argv=None):
    cfg = common.TestbedConfig.from_env()
    parser = build_parser(cfg)
    args = parser.parse_args(argv)

    cfg.resolver = args.resolver
    cfg.resolver_cpus = args.resolver_cpus
    cfg.resolver_quota = args.resolver_quota
    cfg.authority_cpus = args.authority_cpus
    cfg.nsbad_cpus = args.nsbad_cpus
    cfg.goodns_delay = args.goodns_delay
    cfg.protocol = args.protocol
    cfg.bind_flags = args.bind_flags
    cfg.bind_version = args.bind_version
    cfg.force_build = args.build or args.build_only
    cfg.no_build = args.no_build
    cfg.config_file = args.vector_table

    active_monitors = []
    try:
        common.select_resolver(cfg.resolver)
        rates_csv = args.rates or common.expand_rates("32:512:32")

        protocols = common.resolver_protocols(cfg.resolver, cfg.protocol)
        first_protocol = protocols[0]
        multi_protocol = len(protocols) > 1

        if args.bind_versions:
            if cfg.resolver != "bind":
                raise common.ScriptError("--bind-versions only applies to BIND.")
            versions = args.bind_versions.split()
            multi_version = len(versions) > 1
        else:
            versions = [cfg.bind_version]
            multi_version = False

        vector_order, vectors = common.load_vectors(cfg.resolver, cfg.config_file)
        selected_vectors = args.vectors or list(vector_order)

        client_zone = "benign" if args.dnssec else "nodnssec"
        common.log("=========================================")
        common.log(f"  ReTrap artifact — {common.RESOLVER_NAME[cfg.resolver]}")
        common.log("=========================================")
        common.log(f"  Vectors: {' '.join(selected_vectors)}")
        common.log(f"  Attack rates: {rates_csv} QPS")
        common.log(f"  Step duration: {args.step_duration}s")
        common.log(f"  Protocol(s): {' '.join(protocols)}")
        common.log(
            f"  Client: {common.BASELINE_RATE} QPS "
            f"(zone={client_zone}, cached={'true' if args.cached else 'false'})"
        )
        if cfg.resolver == "bind":
            common.log(f"  BIND: version(s) {' '.join(versions)}, flags '{cfg.bind_flags}'")
        common.log(f"  Results: {common.LOCAL_DATA_DIR}/{cfg.resolver}/")
        print("")

        for version in versions:
            cfg.bind_version = version
            if multi_version:
                common.log(f"############ BIND {version} ############")

            common.start_testbed(cfg)
            if common.resolver_needs_root(cfg.resolver):
                common.start_root_authority()
            common.wait_for_resolver(cfg)

            common.detect_version(cfg)
            common.restart_resolver(cfg)
            common.log(f"Detected resolver version: {cfg.resolver_version}")

            common.start_malicious_authority(
                cfg, "parent", "poc-malicious-authority", common.MAL_AUTH_IP, first_protocol
            )

            if not args.skip_selfcheck:
                common.selfcheck(cfg)

            if args.selfcheck or args.build_only:
                common.log("Testbed is up. Nothing was run.")
                return 0

            for vector in selected_vectors:
                if vector not in vectors:
                    raise common.ScriptError(
                        f"Unknown vector for {cfg.resolver}: {vector} "
                        f"(known: {' '.join(vector_order)})"
                    )
                for protocol in protocols:
                    tag_parts = []
                    if multi_protocol:
                        tag_parts.append(protocol)
                    if args.run_tag:
                        tag_parts.append(args.run_tag)
                    if multi_version:
                        tag_parts.append(f"v{version}")
                    tag = "_".join(tag_parts)
                    if args.profile:
                        profile_rate = args.profile_rate or rates_csv.split(",")[-1].strip()
                        run_profile_vector(
                            cfg, vectors,
                            vector=vector,
                            profile_rate=int(profile_rate),
                            profile_duration=args.profile_duration,
                            protocol=protocol,
                            tag=tag,
                            profile_frequency=args.profile_frequency,
                            profile_callgraph=args.profile_callgraph,
                        )
                    else:
                        run_vector(
                            cfg, vectors, active_monitors,
                            vector=vector,
                            step_duration=args.step_duration,
                            rates_csv=rates_csv,
                            protocol=protocol,
                            tag=tag,
                            client_dnssec=args.dnssec,
                            client_cached=args.cached,
                            plot_cpu_axis_mode=args.plot_cpu_axis_mode,
                            plot_cpu_max=args.plot_cpu_max,
                        )

        common.log("=========================================")
        common.log("  All runs complete.")
        common.log(f"  Results: {common.LOCAL_DATA_DIR}/{cfg.resolver}/")
        common.log(f"  Summary: python3 scripts/summarize.py {common.LOCAL_DATA_DIR}/{cfg.resolver}")
        common.log("=========================================")
        return 0
    except KeyboardInterrupt:
        common.log("Interrupted. Cleaning up...")
        for mon in list(active_monitors):
            mon.stop()
        common.stop_malicious_authority()
        return 130
    except (common.ScriptError, OSError, subprocess.SubprocessError) as exc:
        common.err(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
