#!/usr/bin/env python3
"""Check normal DNS and DNSSEC lookups on one isolated resolver service."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
TOOLS_IMAGE = "retrap-tools"


class CheckError(Exception):
    """The setup or a DNS reply did not meet the testbed's expectations."""


class NotReady(CheckError):
    """The server may still be starting."""


def check_reply(output, name, address, *, signed, signer=None, authority=False, require_ad=True):
    """Check the actual answer, since dig also exits zero on DNS errors."""
    status = re.search(r"^;; ->>HEADER<<- opcode: QUERY, status: (\w+),", output, re.M)
    flags_line = re.search(r"^;; flags: ([^;]*);", output, re.M)
    if not status or not flags_line:
        raise CheckError("missing DNS response header")
    if status[1] in {"SERVFAIL", "REFUSED"}:
        raise NotReady(status[1])
    if status[1] != "NOERROR":
        raise CheckError(status[1])
    flags = set(flags_line[1].split())
    expected = {"qr", "aa" if authority else "ra"}
    if not expected <= flags or flags & {"tc", "cd"}:
        raise CheckError(f"unexpected reply flags: {flags_line[1]}")

    # Inspect only the answer section. Glue or a matching IP in a diagnostic
    # message cannot substitute for an A record at the question name.
    answer = output.partition(";; ANSWER SECTION:\n")[2].split("\n\n", 1)[0]
    records = [line.split() for line in answer.splitlines() if line.strip()]
    if not records:
        raise CheckError("empty answer")
    for rr in records:
        if (len(rr) < 5 or rr[0].lower() != name.lower() or rr[2] != "IN"
                or rr[3] not in {"A", "RRSIG"}):
            raise CheckError("unexpected owner, class or record type")
    addresses = [rr[4] for rr in records if rr[3] == "A"]
    if addresses != [address]:
        raise CheckError(f"expected A {address}, got {addresses}")
    signatures = [rr for rr in records if rr[3] == "RRSIG"]
    if signed:
        expected_signer = (signer or name.split(".", 1)[1]).rstrip(".").lower() + "."
        if not any(len(rr) >= 13 and rr[4] == "A" and rr[11].lower() == expected_signer
                   for rr in signatures):
            raise CheckError(f"missing RRSIG for the {expected_signer} A record")
        if not authority and require_ad and "ad" not in flags:
            raise CheckError("signed answer without the AD flag")
    elif signatures or "ad" in flags:
        raise CheckError("unexpected signature or AD flag on the unsigned answer")
    return "ad" in flags


def local_image(image):
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if not result.returncode:
        return True
    if "no such image" in result.stderr.lower() or "no such object" in result.stderr.lower():
        return False
    raise CheckError(result.stderr.strip() or f"could not inspect {image}")


def lookup(compose, target, name, *, authority, signed):
    try:
        return compose("exec", "-T", "client", "dig", f"@{target}", name, "A",
                       "+norecurse" if authority else "+recurse",
                       "+dnssec" if signed else "+nodnssec", "+adflag", "+nocdflag",
                       "+time=2", "+tries=1", "+noall", "+comments", "+answer", timeout=8)
    except subprocess.TimeoutExpired as exc:
        raise NotReady("client timed out") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "client query failed").strip()
        if exc.returncode == 9:  # dig received no reply
            raise NotReady(detail) from exc
        raise CheckError(detail) from exc


def check_dns(compose, resolver_ip, benign_ip, malicious_ip, *,
              malicious_zone="test", require_ad=True):
    """Compare direct and recursive ordinary lookups against both authorities."""
    ad_by_zone = {}
    zones = (
        ("nodnssec", False, benign_ip, "benign authority"),
        ("benign", True, benign_ip, "benign authority"),
        (malicious_zone, True, malicious_ip, "malicious authority"),
    )
    for zone, signed, authority_ip, authority_role in zones:
        deadline = time.monotonic() + 30
        delay = 1
        while True:
            # Use a fresh label with no hyphens so neither server caches an
            # earlier failure and the experimental authority serves an ordinary
            # response rather than an attack vector.
            name = f"check{secrets.token_hex(8)}.{zone}."
            authority = True
            try:
                for authority, target in ((True, authority_ip), (False, resolver_ip)):
                    output = lookup(compose, target, name, authority=authority, signed=signed)
                    ad = check_reply(output, name, authority_ip, signed=signed,
                                     signer=f"{zone}.", authority=authority,
                                     require_ad=require_ad)
            except CheckError as exc:
                if isinstance(exc, NotReady) and time.monotonic() + delay <= deadline:
                    time.sleep(delay)
                    delay = min(4, delay * 2)
                    continue
                role = authority_role if authority else "resolver"
                raise CheckError(f"{role}, {zone}: {exc}") from exc
            validation = ""
            if signed:
                ad_by_zone[zone] = ad
                validation = ", AD=1" if ad else ", AD=0 (validation not asserted)"
            print(f"{zone}: {authority_role} and resolver returned A {authority_ip}, "
                  f"{'signed' if signed else 'unsigned'}{validation}", flush=True)
            break
    return ad_by_zone


def setup(args):
    # Use a separate Compose project so cleanup only removes this invocation's
    # client, authorities, optional local root, resolver and private bridge.
    project = "retrap-check-" + secrets.token_hex(6)
    cmd = ["docker", "compose", "-p", project, "-f", "compose.check.yaml"]
    env = dict(os.environ, RESOLVER=args.resolver, COMPOSE_PROFILES="")
    if args.root:
        cmd += ["--profile", "root"]

    def compose(*argv, capture=True, timeout=None):
        return subprocess.run(cmd + list(argv), cwd=ROOT, env=env, check=True,
                              capture_output=capture, text=True, timeout=timeout).stdout

    config = json.loads(compose("config", "--format", "json"))
    services = config["services"]
    if (set(config["networks"]) != {"poc_net"} or not config["networks"]["poc_net"].get("internal")
            or any(s.get("ports") or s.get("privileged") for s in services.values())):
        raise CheckError("the DNS check requires an internal network, no host ports and no privileges")
    resolver_ip = services["resolver"]["networks"]["poc_net"]["ipv4_address"]
    benign_ip = services["benign_authority"]["networks"]["poc_net"]["ipv4_address"]
    malicious_ip = services["malicious_authority"]["networks"]["poc_net"]["ipv4_address"]

    missing = [s for s in ("resolver", "client")
               if args.build or not local_image(services[s]["image"])]
    if args.no_build and missing:
        names = ", ".join(services[s]["image"] for s in missing)
        raise CheckError(f"missing local images: {names}")
    if missing:
        compose("build", *missing, capture=False)
    try:
        fixtures = ["client", "benign_authority", "malicious_authority"]
        if args.root:
            fixtures.append("root_authority")
        up = ("up", "-d", "--no-deps", "--no-build", "--pull", "never")
        compose(*up, *fixtures)
        compose(*up, "resolver")
        ad_by_zone = check_dns(compose, resolver_ip, benign_ip, malicious_ip,
                               malicious_zone=args.malicious_zone,
                               require_ad=not args.allow_no_ad)
    finally:
        compose("down", "--timeout", "3")
    unconfirmed = [zone for zone, ad in ad_by_zone.items() if not ad]
    scope = (f" (DNSSEC validation unconfirmed on {', '.join(unconfirmed)}, AD=0)"
             if unconfirmed else "")
    print(f"{args.resolver}: OK{scope}", flush=True)
    print("Setup complete; exiting gracefully", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", default=os.getenv("RESOLVER") or "bind",
                        help="one resolver image suffix (defaults to RESOLVER or bind)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build", action="store_true",
                      help="rebuild the tools and resolver images from source")
    mode.add_argument("--no-build", action="store_true", help="use only local images")
    parser.add_argument("--root", action="store_true", help="include the signed local root")
    parser.add_argument("--malicious-zone", default="test",
                        help="signed zone to query on the malicious authority (default: test)")
    parser.add_argument("--allow-no-ad", action="store_true",
                        help="allow a signed reply without AD if a zone has no trust anchor")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", args.resolver):
        parser.error("the resolver must be a single image suffix")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args.malicious_zone):
        parser.error("the malicious zone must be a single DNS label")
    try:
        setup(args)
    except (CheckError, OSError, subprocess.SubprocessError) as exc:
        detail = str(exc)
        if isinstance(exc, subprocess.CalledProcessError):
            detail = (exc.stderr or exc.stdout or detail).strip()
        print(f"{args.resolver}: FAILED: {detail}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
