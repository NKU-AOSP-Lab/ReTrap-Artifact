#!/usr/bin/env python3
"""ReTrap artifact — CPU profiles of BIND 9.20.2 and 9.20.22 (E4).

Runs the profiling experiment of scripts/run_poc.py once per BIND release
under the same workload (256 QPS of DelegationTrap for 60 s by default), with
BIND limited to one worker thread (-n 1) as in the paper's profiles, aggregates
the call-stack shares with scripts/summarize.py and writes, under
data/profiles/:

    bind.csv                  frame-family shares of both releases
    bind-9.20.2.svg           flame graph of BIND 9.20.2
    bind-9.20.22.svg          flame graph of BIND 9.20.22

Python 3.8+ standard library only; scripts/profile_bind.sh runs this script.
The flame graphs are rendered with the bundled Perl scripts.
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
import common

VERSIONS = ("9.20.2", "9.20.22")


def profile_dirs(data_dir, vector, version):
    """Profile run directories of one BIND release that hold collected stacks."""
    return sorted(path for path in Path(data_dir).glob(f"{vector}_profile_v{version}_*")
                  if (path / "perf.stacks").is_file())


def flame_graph(stacks, target, title):
    """Render a flame graph with the bundled Perl scripts; False if that is not possible."""
    collapse, flame = SCRIPT_DIR / "stackcollapse-perf.pl", SCRIPT_DIR / "flamegraph.pl"
    if not shutil.which("perl") or not collapse.is_file() or not flame.is_file():
        return False
    collapsed = subprocess.run(["perl", str(collapse), str(stacks)], capture_output=True, text=True)
    if collapsed.returncode != 0 or not collapsed.stdout:
        return False
    with Path(target).open("w", encoding="utf-8") as handle:
        rendered = subprocess.run(["perl", str(flame), "--title", title],
                                  input=collapsed.stdout, stdout=handle, text=True)
    return rendered.returncode == 0 and Path(target).stat().st_size > 0


def shown(path):
    """A path relative to the artifact root when it lies inside it."""
    try:
        return str(Path(path).relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 scripts/profile_bind.py",
        description="Profile BIND 9.20.2 and 9.20.22 under the same workload and compare them (E4).",
    )
    parser.add_argument("--vector", default="delegationtrap",
                        help="workload to profile (default: delegationtrap)")
    parser.add_argument("--profile-rate", type=int, default=256,
                        help="attack QPS during the profile (default: 256)")
    parser.add_argument("--profile-duration", type=int, default=60,
                        help="seconds to profile (default: 60)")
    parser.add_argument("--profile-frequency", type=int, default=99,
                        help="perf sampling frequency in Hz (default: 99)")
    parser.add_argument("--vector-table", metavar="PATH",
                        help="attack-vector table (default: data/bind/attack-vectors.tsv from E1)")
    parser.add_argument("--out", default="data/profiles",
                        help="directory for the summary and the flame graphs (default: data/profiles)")
    parser.add_argument("--build", action="store_true",
                        help="rebuild the images from source, even if they are present")
    parser.add_argument("--no-build", action="store_true",
                        help="use the images that are already present")
    parser.add_argument("--bind-flags", default="-n 1",
                        help='flags for named (default: "-n 1", one worker thread, as in the '
                             "paper's profiles; pass an empty string for BIND's default)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        data_dir = ROOT_DIR / common.LOCAL_DATA_DIR / "bind"
        out_dir = Path(args.out)
        if not out_dir.is_absolute():
            out_dir = ROOT_DIR / out_dir
        before = {version: set(profile_dirs(data_dir, args.vector, version)) for version in VERSIONS}

        command = [
            sys.executable, str(SCRIPT_DIR / "run_poc.py"), "--profile",
            "--bind-versions", " ".join(VERSIONS),
            "--profile-rate", str(args.profile_rate),
            "--profile-duration", str(args.profile_duration),
            "--profile-frequency", str(args.profile_frequency),
            "--bind-flags", args.bind_flags,
        ]
        if args.build:
            command.append("--build")
        if args.no_build:
            command.append("--no-build")
        if args.vector_table:
            command += ["--vector-table", args.vector_table]
        command.append(args.vector)
        common.log(f"Profiling BIND {' and '.join(VERSIONS)} with {args.vector} "
                   f"at {args.profile_rate} QPS for {args.profile_duration} s "
                   f"(named flags: '{args.bind_flags}')")
        result = subprocess.run(command, cwd=ROOT_DIR)
        if result.returncode != 0:
            raise common.ScriptError(f"The profiling experiment failed (exit code {result.returncode}).")

        stacks = {}
        for version in VERSIONS:
            fresh = [path for path in profile_dirs(data_dir, args.vector, version)
                     if path not in before[version]]
            if not fresh:
                raise common.ScriptError(f"No new profile for BIND {version} under {shown(data_dir)}.")
            stacks[version] = fresh[-1] / "perf.stacks"

        out_dir.mkdir(parents=True, exist_ok=True)
        missing = []
        for version in VERSIONS:
            target = out_dir / f"bind-{version}.svg"
            if flame_graph(stacks[version], target, f"ReTrap {args.vector} profile | BIND {version}"):
                common.log(f"Flame graph saved to {shown(target)}")
            else:
                missing.append(version)
                common.err(f"No flame graph for BIND {version}: the bundled Perl scripts could not render it.")

        specs = [f"{version}={stacks[version]}" for version in VERSIONS]
        result = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "summarize.py"), "--profiles", *specs,
             "--out", str(out_dir / "bind")],
            cwd=ROOT_DIR,
        )
        if result.returncode != 0:
            raise common.ScriptError("Aggregating the profiles failed.")
        common.log(f"Summary saved to {shown(out_dir / 'bind.csv')}")
        if missing:
            raise common.ScriptError(
                "The summary is complete, but the flame graphs of BIND "
                + ", ".join(missing) + " are missing (perl is required).")
        return 0
    except KeyboardInterrupt:
        common.log("Interrupted.")
        return 130
    except (common.ScriptError, OSError, subprocess.SubprocessError) as exc:
        common.err(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
