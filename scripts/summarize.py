#!/usr/bin/env python3
"""Summarize ReTrap measurement runs and compare them with the paper.

Reads every run directory below the given result root (one per vector and
timestamp, written by scripts/run_poc.sh) and reports, for each run, the
lowest attack rate at which benign queries were lost. Then it prints the
paper's Table I next to the observed values.

With --profiles it instead aggregates perf stacks of profile runs into the
paper's Table III: the share of samples whose call stack contains a given
family of frames ("inclusive" share, so the shares of different rows can
overlap). With --out PREFIX, also save PREFIX.csv.

A benign query counts as lost when the resolver answered with an error
(SERVFAIL) or did not answer within 5 s, as in the paper.

Only the Python standard library is used, except for --plot, which renders
the per-run plots with scripts/visualize.py (pandas, matplotlib and numpy).

Usage:
    python3 scripts/summarize.py data/bind
    python3 scripts/summarize.py data/bind --out data/bind/summary
    python3 scripts/summarize.py data/bind --plot     # also render plot.pdf for every run
    python3 scripts/summarize.py --profiles old=old.stacks new=new.stacks --out data/profiles/bind
"""

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PAPER_FILE = os.path.join(os.path.dirname(HERE), "config", "paper_values.json")

RESOLVER_KEYS = {
    "BIND": "bind",
    "Unbound": "unbound",
    "Knot Resolver": "knot",
    "PowerDNS Recursor": "pdns",
    "Technitium": "technitium",
}

VECTOR_ORDER = [
    "queryflood", "dnssecflood", "sigkeytrap", "hashkeytrap",
    "rrsettrap", "nsectrap", "tagtrap", "cnametrap", "referraltrap",
    "delegationtrap", "worsttrap", "boguskeyjam",
]

# A first-loss rate that is at most this many rate steps above the paper's
# value still counts as reproduced: the threshold moves with the speed of
# the CPU the resolver runs on (see README, "What to expect").
TOLERANCE_STEPS = 2

# Frame families of the paper's cross-version comparison of BIND 9.20.2 and
# 9.20.22 under the same DelegationTrap workload (Section 6.3, Table III).
METRICS = [
    ("Crypto verification", ("EVP_DigestVerifyFinal", "dns_dnssec_verify", "opensslecdsa_verify")),
    ("Answer-key validation", ("validate_answer_signing_key",)),
    ("DNSKEY validation", ("validate_dnskey",)),
    ("DS-set validation", ("validate_dnskey_dsset",)),
    ("Resolver/fetch workflow", ("dns_resolver_createfetch", "create_fetch", "fctx_", "resquery_",
                                 "resume_dslookup", "findname")),
    ("Helper thread", ("helper_thread",)),
]

# perf script writes one header line per sample:
#   named 1234 [000] 1234.567890:   10101010 cpu-clock:
# Command alignment, PID/TID, CPU number and sample period vary by perf settings.
SAMPLE_RE = re.compile(
    r"^\s*(?P<thread>\S.*?)\s+\d+(?:/\d+)?\s+(?:\[\d+\]\s+)?"
    r"\d+(?:\.\d+)?:\s+(?:\d+\s+)?[\w.-]+:"
)


def frame_from_line(line):
    """Keep symbol names and module basenames, omitting addresses and host paths."""
    parts = line.strip().split()
    if len(parts) < 2:
        return None
    frame = parts[1].split("+", 1)[0]
    if frame == "[unknown]" and len(parts) > 2:
        module = os.path.basename(parts[-1].strip("()"))
        if module and module != "[unknown]":
            return f"[{module}]"
    return os.path.basename(frame)


def sample_stacks(path):
    """Read perf script samples in leaf-first order, preserving the thread name."""
    frames = []
    thread = None
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            header = SAMPLE_RE.match(line)
            if header:
                if frames:
                    yield thread, frames
                frames = []
                thread = os.path.basename(header.group("thread").rstrip())
            elif thread and line.startswith((" ", "\t")):
                frame = frame_from_line(line)
                if frame:
                    frames.append(frame)
    if frames:
        yield thread, frames


def iter_samples(path):
    """Yield one list of frame names per nonempty perf sample (leaf first)."""
    for _, frames in sample_stacks(path):
        yield frames


def profile_counts(path, stacks=None):
    """Count each family once per sample, using all frames before display clipping."""
    counts = {name: 0 for name, _ in METRICS}
    total = 0
    for thread, frames in sample_stacks(path):
        total += 1
        for name, patterns in METRICS:
            if any(pattern in frame for frame in frames for pattern in patterns):
                counts[name] += 1
        if stacks is not None:
            # Figure 9 folds root first and omits the common "named" prefix.
            root = () if thread == "named" else (thread,)
            stacks[root + tuple(reversed(frames))] += 1
    if total == 0:
        raise SystemExit(f"no perf samples parsed from {path}")
    return total, counts


def profile(path):
    total, counts = profile_counts(path)
    return total, {name: 100.0 * count / total for name, count in counts.items()}


def save_profiles(prefix, reports, sources):
    """Write a tidy CSV of exact inclusive call-stack counts."""
    from pathlib import Path
    from tempfile import TemporaryDirectory

    table = Path(prefix + ".csv")
    if not os.path.basename(prefix) or table.resolve() in sources:
        raise SystemExit("Choose an output prefix distinct from the input files.")
    if table.is_dir():
        raise SystemExit("A profile output path is a directory. Choose another --out prefix.")
    table.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=table.parent) as tmp:
        csv_path = Path(tmp) / table.name
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["profile", "source", "family", "matched_samples",
                             "total_samples", "share_percent"])
            for report in reports:
                label = report["label"]
                if label.lstrip().startswith(("=", "+", "-", "@")):
                    label = "'" + label
                total = report["total"]
                for family, count in report["counts"].items():
                    writer.writerow([label, report["source"], family, count, total,
                                     f"{100 * count / total:.6f}"])
        csv_path.replace(table)
    print(f"Saved {table}")


def profiles_main(specs, out=None):
    """Print inclusive stack shares and optionally export the underlying counts."""
    from pathlib import Path

    inputs = []
    for spec in specs:
        label, sep, path = spec.partition("=")
        if not sep or os.path.isfile(spec):
            path, label = spec, ""
        if not path:
            raise SystemExit("Expected a stack file after LABEL=.")
        label = label.strip() or os.path.basename(os.path.dirname(path)) or os.path.basename(path)
        inputs.append((label, path, "supplied"))
    if not inputs:
        raise SystemExit("no profiles given")
    missing = [path for _, path, _ in inputs if not os.path.isfile(path)]
    if missing:
        raise SystemExit("no such file: " + ", ".join(missing))
    if len({label for label, _, _ in inputs}) != len(inputs):
        raise SystemExit("Duplicate profile labels. Give each sample file a distinct LABEL=PATH.")

    reports = []
    for label, path, source in inputs:
        total, counts = profile_counts(path)
        reports.append({"label": label, "source": source, "total": total, "counts": counts})

    labels = [label for label, _, _ in inputs]
    print("| Profile metric | " + " | ".join(s.replace("|", r"\|") for s in labels) + " |")
    print("|---" * (len(inputs) + 1) + "|")
    for name, _ in METRICS:
        values = [f"{100 * r['counts'][name] / r['total']:.1f}%" for r in reports]
        print(f"| {name} | " + " | ".join(values) + " |")
    print("| Samples | " + " | ".join(f"{r['total']:,}" for r in reports) + " |")
    if out is not None:
        save_profiles(out, reports, {Path(path).resolve() for _, path, _ in inputs})


def read_csv(path):
    with open(path, newline="") as handle:
        return [{k: float(v) for k, v in row.items()} for row in csv.DictReader(handle)]


def analyze(run_dir):
    """Return per-step loss statistics for one run, or None if it is not a measurement run."""
    meta_path = os.path.join(run_dir, "metadata.json")
    if not os.path.isfile(meta_path):
        return None
    with open(meta_path) as handle:
        meta = json.load(handle)
    if meta.get("ExperimentType") == "profile":
        return None
    client_path = os.path.join(run_dir, meta["QueryFile"])
    if not os.path.isfile(client_path):
        return None

    rows = read_csv(client_path)
    if not rows:
        return None

    rates = meta["ProgressiveRateList"]
    step = meta["ProgressiveStepDuration"]
    start = meta["AttackStartTime"]
    t0 = rows[0]["QueryTime"]

    steps = {rate: {"batches": 0, "total": 0, "lost": 0, "servfail": 0, "timeout": 0,
                    "other": 0, "delay_sum": 0.0, "delay_n": 0} for rate in rates}
    baseline = {"batches": 0, "total": 0, "lost": 0}

    for row in rows:
        elapsed = row["QueryTime"] - t0
        lost = row["TimeoutCount"] + row["ServfailCount"]
        other = row["ConnectFailCount"] + row["ParseErrorCount"]
        if elapsed < start:
            baseline["batches"] += 1
            baseline["total"] += row["TotalCount"]
            baseline["lost"] += lost + other
            continue
        index = int((elapsed - start) // step)
        if index >= len(rates):
            continue  # recovery window
        bucket = steps[rates[index]]
        bucket["batches"] += 1
        bucket["total"] += row["TotalCount"]
        bucket["lost"] += lost
        bucket["servfail"] += row["ServfailCount"]
        bucket["timeout"] += row["TimeoutCount"]
        bucket["other"] += other
        bucket["delay_sum"] += row["AvgDelay"]
        bucket["delay_n"] += 1

    def loss_pct(rate):
        bucket = steps[rate]
        return 100.0 * bucket["lost"] / bucket["total"] if bucket["total"] else 0.0

    def avg_delay(rate):
        bucket = steps[rate]
        return bucket["delay_sum"] / bucket["delay_n"] if bucket["delay_n"] else 0.0

    first_loss = next((rate for rate in rates if steps[rate]["lost"] > 0), None)
    first_loss_5pct = next((rate for rate in rates if loss_pct(rate) >= 5.0), None)

    return {
        "run": os.path.basename(run_dir),
        "resolver": meta.get("EvaluatedResolver", "?"),
        "version": meta.get("ResolverVersion", "?"),
        "vector": meta.get("Vector") or meta.get("AttackDomain", "?"),
        "domain": meta.get("AttackDomain", ""),
        "rates": rates,
        "step": step,
        "dnssec": meta.get("QueryDNSSEC", False),
        "cached": meta.get("QueryCached", False),
        "protocol": meta.get("Protocol", ""),
        "pinned": meta.get("ResolverPinned", meta.get("ResolverCPUs", 1) > 0),
        "resolver_cpus": meta.get("ResolverCPUs", 1),
        "resolver_quota": meta.get("ResolverCPUQuota", meta.get("ResolverCPUs", 1)),
        "authority_cpus": meta.get("AuthorityCPUs", meta.get("AttackerCPUs", 8)),
        "baseline_lost": baseline["lost"],
        "first_loss": first_loss,
        "first_loss_5pct": first_loss_5pct,
        "loss_pct": {rate: loss_pct(rate) for rate in rates},
        "avg_delay": {rate: avg_delay(rate) for rate in rates},
        "max_rate": rates[-1],
    }


def fmt_rate(value):
    return "No Loss" if value is None else f"{int(value)} QPS"


def run_time(run):
    """Timestamp suffix of a run directory name, used to pick the most recent run."""
    match = re.search(r"(\d{8}_\d{6})$", run["run"])
    return match.group(1) if match else run["run"]


def scenario(run):
    if run["cached"]:
        name = "cached"
    elif run["dnssec"]:
        name = "dnssec"
    elif run["pinned"]:
        name = f"{run['resolver_cpus']}-core"
    elif run["resolver_quota"] == 0:
        name = "no quota"
    elif run["resolver_quota"] != 1:
        name = f"quota {run['resolver_quota']:g} core"
    else:
        name = "default"
    # A resolver that is evaluated with both protocols names its run
    # directories <vector>_<protocol>_...; keep the two apart.
    if run["protocol"] and re.search(rf"_{run['protocol']}_", run["run"]):
        name += f" ({run['protocol']})"
    return name


def verdict(observed, paper, step):
    """Compare an observed first-loss rate with the paper's value."""
    if paper is None:
        return "reproduced" if observed is None else "stronger than in the paper"
    if observed is None:
        return "not reproduced (no loss up to the highest rate)"
    if observed == paper:
        return "reproduced"
    if observed < paper:
        return "reproduced (lower rate)" if paper - observed <= TOLERANCE_STEPS * step \
            else "stronger than in the paper"
    return "reproduced (within tolerance)" if observed - paper <= TOLERANCE_STEPS * step \
        else "not reproduced (higher rate)"


def render_plots(result_root, run_names):
    """Write plot.pdf into every run directory, with scripts/visualize.py.

    The plotting packages of requirements.txt are needed here and nowhere else
    in this script.
    """
    visualize = os.path.join(HERE, "visualize.py")
    for name in run_names:
        run_dir = os.path.join(result_root, name)
        cache = os.path.join(run_dir, ".mplconfig")
        os.makedirs(cache, exist_ok=True)
        env = dict(os.environ, MPLBACKEND="Agg", MPLCONFIGDIR=cache, XDG_CACHE_HOME=cache)
        result = subprocess.run(
            [sys.executable, visualize, run_dir, "--save", os.path.join(run_dir, "plot.pdf")],
            env=env, capture_output=True, text=True,
        )
        shutil.rmtree(cache, ignore_errors=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            sys.exit("Rendering plot.pdf needs pandas, matplotlib and numpy (see requirements.txt): "
                     + (detail[-1] if detail else "visualize.py failed"))
    print(f"Rendered plot.pdf for {len(run_names)} run(s) under {result_root}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("result_root", nargs="?", help="directory holding the run directories, e.g. data/bind")
    parser.add_argument("--out", help="output prefix (profiles: CSV table, runs: <result_root>/summary)")
    parser.add_argument("--profiles", nargs="*", metavar="LABEL=PATH",
                        help="aggregate perf stacks (LABEL=path/to/perf.stacks) instead of runs")
    parser.add_argument("--plot", action="store_true",
                        help="also render plot.pdf for every run (needs pandas, matplotlib and numpy)")
    args = parser.parse_args()

    if args.profiles is not None:
        try:
            profiles_main(args.profiles, args.out)
        except OSError as exc:
            sys.exit(f"Profile report failed: {exc}")
        return

    if not args.result_root:
        sys.exit("usage: summarize.py <result_root> (or --profiles LABEL=PATH ...)")
    if not os.path.isdir(args.result_root):
        sys.exit(f"no such directory: {args.result_root}")
    out_prefix = args.out or os.path.join(args.result_root, "summary")

    with open(PAPER_FILE) as handle:
        paper = json.load(handle)

    runs = []
    for name in sorted(os.listdir(args.result_root)):
        result = analyze(os.path.join(args.result_root, name))
        if result:
            runs.append(result)
    if not runs:
        sys.exit(f"no measurement runs found under {args.result_root}")

    # ---- one row per run -----------------------------------------------------
    # Runs in the same directory may use different rate lists; the loss columns
    # cover every rate that occurs in any run and are empty where a run did not
    # use that rate.
    all_rates = sorted({rate for run in runs for rate in run["rates"]})
    with open(out_prefix + "_runs.csv", "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["run", "resolver", "version", "vector", "scenario", "resolver_cpus",
                         "rates", "step_seconds", "first_loss_rate",
                         "first_loss_rate_5pct", "baseline_lost"] +
                        [f"loss_pct_at_{r}" for r in all_rates])
        for run in runs:
            writer.writerow([run["run"], run["resolver"], run["version"], run["vector"],
                             scenario(run), run["resolver_cpus"],
                             " ".join(str(r) for r in run["rates"]), run["step"],
                             "" if run["first_loss"] is None else run["first_loss"],
                             "" if run["first_loss_5pct"] is None else run["first_loss_5pct"],
                             run["baseline_lost"]] +
                            [f"{run['loss_pct'][r]:.1f}" if r in run["loss_pct"] else ""
                             for r in all_rates])

    # ---- most recent run per (vector, scenario) -------------------------------
    latest = {}
    for run in runs:
        key = (run["vector"], scenario(run))
        previous = latest.get(key)
        if previous is None or run_time(run) >= run_time(previous):
            latest[key] = run

    resolver_key = RESOLVER_KEYS.get(runs[0]["resolver"], runs[0]["resolver"].lower())
    paper_table = paper["minimum_rate"]

    def order(item):
        vector = item[0][0]
        return VECTOR_ORDER.index(vector) if vector in VECTOR_ORDER else 99

    rows = []
    for (vector, scen), run in sorted(latest.items(), key=order):
        paper_value = paper_table.get(vector, {}).get(resolver_key) if scen == "default" else None
        step = run["rates"][1] - run["rates"][0] if len(run["rates"]) > 1 else 32
        loss_at_paper = run["loss_pct"].get(paper_value) if paper_value is not None else None
        rows.append({
            "vector": vector,
            "scenario": scen,
            "observed": run["first_loss"],
            "paper": paper_value,
            "loss_at_paper": loss_at_paper,
            "loss_at_max": run["loss_pct"][run["max_rate"]],
            "delay_at_max": run["avg_delay"][run["max_rate"]],
            "verdict": verdict(run["first_loss"], paper_value, step) if scen == "default" else "",
            "run": run,
        })

    with open(out_prefix + "_minimum_rate.csv", "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["vector", "scenario", "observed_first_loss_rate",
                         "paper_first_loss_rate", "loss_pct_at_paper_rate",
                         "loss_pct_at_max_rate", "avg_delay_s_at_max_rate", "verdict"])
        for row in rows:
            writer.writerow([row["vector"], row["scenario"],
                             fmt_rate(row["observed"]), fmt_rate(row["paper"]),
                             "" if row["loss_at_paper"] is None else f"{row['loss_at_paper']:.1f}",
                             f"{row['loss_at_max']:.1f}", f"{row['delay_at_max']:.2f}",
                             row["verdict"]])

    lines = []
    lines.append(f"# Observed vs. paper — {runs[0]['resolver']} {runs[0]['version']}")
    lines.append("")
    lines.append("Paper values are Table I: the minimum attack rate at which benign-query loss was")
    lines.append("first observed. Observed values come from the most recent run of each vector.")
    lines.append("A benign query counts as lost on SERVFAIL or after 5 s without an answer.")
    lines.append(f"A result counts as reproduced when loss appears at the paper's rate or at most {TOLERANCE_STEPS} rate steps above it.")
    lines.append("")
    lines.append("| Vector | Scenario | Observed first loss | Paper | Loss at paper rate | Loss at max rate | Avg delay at max rate | Verdict |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for row in rows:
        loss_at_paper = "-" if row["loss_at_paper"] is None else "{:.1f}%".format(row["loss_at_paper"])
        lines.append(f"| {row['vector']} | {row['scenario']} | "
                     f"{fmt_rate(row['observed'])} | {fmt_rate(row['paper'])} | "
                     f"{loss_at_paper} | "
                     f"{row['loss_at_max']:.1f}% | {row['delay_at_max']:.2f} s | {row['verdict']} |")
    lines.append("")
    lines.append("Per-step benign-query loss (%), most recent run per vector and scenario:")
    lines.append("")
    for row in rows:
        run = row["run"]
        steps_txt = " ".join("{:.0f}:{:.1f}".format(rate, run["loss_pct"][rate]) for rate in run["rates"])
        lines.append(f"- {row['vector']} / {row['scenario']}: {steps_txt}")
    lines.append("")
    lines.append("Per-run details: " + os.path.basename(out_prefix + "_runs.csv") + ".")
    with open(out_prefix + "_comparison.md", "w") as handle:
        handle.write("\n".join(lines) + "\n")

    print("\n".join(lines))
    print(f"\nWrote {out_prefix}_runs.csv, {out_prefix}_minimum_rate.csv, {out_prefix}_comparison.md")
    if args.plot:
        render_plots(args.result_root, [run["run"] for run in runs])


if __name__ == "__main__":
    main()
