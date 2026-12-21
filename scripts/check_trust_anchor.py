#!/usr/bin/env python3
"""Check that every resolver configuration carries the testbed's trust anchors.

Three zones are signed: `test` (the malicious authority), `benign` (the benign
authority) and the testbed's own root zone, which delegates all of them.

  BIND           static-key for `test` and `benign` (bind/named.conf)
  Unbound        trust-anchor for `test`; none for `benign` (unbound/unbound.conf)
  PowerDNS       trustanchorfile = src/trust-anchor/test.key (pdns/recursor.conf)
  Knot Resolver  the root zone's KSK as the root trust anchor, in kresd.conf and
                 in the keyfile the image is built with (knot/root.key)
  Technitium     the root zone's KSK through root-anchors.xml (not checked here)

This script needs no Docker and sends no traffic.
"""

import base64
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESOLVER = os.path.join(ROOT, "containers", "resolver")
ROOT_SERVER = "10.10.5.2"


def read_key(path, owner):
    """Return (flags, protocol, algorithm, public key bytes) of a zone's DNSKEY."""
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            parts = line.strip().split()
            if len(parts) >= 7 and parts[0] == owner and parts[1:3] == ["IN", "DNSKEY"]:
                flags, protocol, algorithm = (int(x) for x in parts[3:6])
                return flags, protocol, algorithm, base64.b64decode("".join(parts[6:]))
    sys.exit(f"no {owner} DNSKEY in {path}")


def read_raw_key(path):
    with open(path, "rb") as handle:
        return 257, 3, 14, handle.read()


def parse_anchor(text, pattern):
    match = re.search(pattern, text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)),
            base64.b64decode(re.sub(r"\s+", "", match.group(4))))


def read(path):
    with open(os.path.join(RESOLVER, path), encoding="utf-8", errors="ignore") as handle:
        return handle.read()


def main():
    test = read_key(os.path.join(ROOT, "src", "trust-anchor", "test.key"), "test.")
    benign = read_key(os.path.join(ROOT, "src", "trust-anchor", "benign.key"), "benign.")
    benign_public = open(os.path.join(ROOT, "src", "benign", "keys", "ksk", "public_key"), "rb").read()
    root_key = read_raw_key(os.path.join(ROOT, "src", "benign", "keys_root", "ksk", "public_key"))
    print("anchors: test. DNSKEY %d %d %d, benign. DNSKEY %d %d %d, root DNSKEY %d %d %d"
          % (test[:3] + benign[:3] + root_key[:3]))

    failures = []

    def check(name, ok, detail):
        print(f"  {name}: {'ok' if ok else 'MISMATCH'} ({detail})")
        if not ok:
            failures.append(name)

    check("src/benign/keys/ksk", benign[3] == benign_public, "public_key equals src/trust-anchor/benign.key")

    text = read("bind/named.conf")
    for zone, key in (("test", test), ("benign", benign)):
        other = parse_anchor(text, rf'"{zone}"\s+static-key\s+(\d+)\s+(\d+)\s+(\d+)\s+"([^"]+)"')
        check(f"bind/named.conf {zone}", other == key, "static-key" if other else "no trust-anchors entry")

    text = read("unbound/unbound.conf")
    other = parse_anchor(text, r'trust-anchor:\s*"test\.\s+IN\s+DNSKEY\s+(\d+)\s+(\d+)\s+(\d+)\s+([^"]+)"')
    check("unbound/unbound.conf test", other == test, "trust-anchor" if other else "no trust-anchor statement")
    check("unbound/unbound.conf benign", re.search(r'trust-anchor:\s*"benign\.', text) is None,
          "no trust-anchor for benign, as in the authors' configuration")

    text = read("pdns/recursor.conf")
    check("pdns/recursor.conf test", "trustanchorfile: /usr/local/etc/retrap/test.key" in text,
          "trustanchorfile is src/trust-anchor/test.key")
    check("pdns/recursor.conf benign", re.search(r"-\s+name:\s+benign\s+dsrecords", text) is None,
          "no trust anchor for benign, as in the authors' configuration")

    text = read("knot/kresd.conf")
    other = parse_anchor(text, r"trust_anchors\.add\('\.\s+IN\s+DNSKEY\s+(\d+)\s+(\d+)\s+(\d+)\s+([^']+)'\)")
    check("knot/kresd.conf root", other == root_key, "trust_anchors.add" if other else "no root trust anchor")
    check("knot/root.key", read_key(os.path.join(RESOLVER, "knot", "root.key"), ".") == root_key,
          "keyfile of the image")

    for path in ("knot/named.root", "technitium/named.root"):
        check(path, re.search(r"A\.ROOT-SERVERS\.NET\.\s+\d+\s+A\s+" + re.escape(ROOT_SERVER), read(path)) is not None,
              f"root server {ROOT_SERVER}")

    if failures:
        sys.exit("trust anchor mismatch in: " + ", ".join(failures))
    print("all resolver configurations carry the same trust anchors")


if __name__ == "__main__":
    main()
