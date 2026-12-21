#!/usr/bin/env python3
"""Load the prebuilt x86-64 images from images/retrap-amd64.tar.gz."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common

IMAGES = (
    "retrap-tools",
    "retrap-bind",
    "retrap-unbound",
    "retrap-knot",
    "retrap-pdns",
    "retrap-technitium",
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)

    archive = common.ROOT_DIR / "images" / "retrap-amd64.tar.gz"
    if not archive.is_file():
        common.err(f"No {archive}: this copy of the artifact does not contain prebuilt images.")
        common.err("The setup script can build the images from source without the archive.")
        return 1

    info = common.run_cmd(["docker", "info", "--format", "{{.Architecture}}"], check=False)
    arch = (info.stdout or "").strip() if info.returncode == 0 else "unknown"
    if arch not in ("amd64", "x86_64"):
        if os.environ.get("RETRAP_ALLOW_EMULATION") != "1":
            common.err(f"The prebuilt images are for x86-64; this Docker environment is '{arch}'.")
            common.err("The setup script can build the images from source without the archive.")
            common.err("RETRAP_ALLOW_EMULATION=1 allows x86-64 images under emulation.")
            return 1
        common.log(
            f"Warning: this Docker environment is '{arch}'; the x86-64 images will run under emulation."
        )

    size_mb = archive.stat().st_size / (1024 * 1024)
    common.log(f"Loading {size_mb:.1f} MiB...")
    subprocess.run(["docker", "load", "-i", str(archive)],
                   cwd=common.ROOT_DIR, check=True, stdout=subprocess.DEVNULL)
    for name in IMAGES:
        subprocess.run(["docker", "tag", f"{name}:amd64", f"{name}:latest"],
                       cwd=common.ROOT_DIR, check=True)

    common.log("Images loaded:")
    listed = common.run_cmd(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}  {{.Size}}"],
        check=False,
    )
    prefix_set = tuple(f"{name}:latest" for name in IMAGES)
    for line in (listed.stdout or "").splitlines():
        if line.startswith(prefix_set):
            print(f"  {line}")
    common.log("Next: python3 scripts/setup.py --no-build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
