#!/usr/bin/env python3
"""Stop the testbed. Keeps result data under data/ unless --all is given."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true",
                        help="also remove generated result data under data/")
    args = parser.parse_args(argv)

    subprocess.run(
        ["docker", "compose", "--profile", "root", "down", "--remove-orphans"],
        cwd=ROOT_DIR, check=True,
    )

    if args.all:
        print("Removing result data under data/ ...")
        data_dir = ROOT_DIR / "data"
        if data_dir.is_dir():
            for entry in data_dir.iterdir():
                if entry.name == ".gitkeep":
                    continue
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry)
                else:
                    entry.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
