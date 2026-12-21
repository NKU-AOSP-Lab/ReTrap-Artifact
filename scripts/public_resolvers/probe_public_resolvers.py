#!/usr/bin/env python3
"""ReTrap artifact — low-rate public resolver validation-bound prober (Sec. V-D).

Measures the DNSSEC validation bounds of recursive DNS resolvers using
low-rate binary-search probing against a domain controlled by the operator
and served by the experimental authoritative server (autotraps).

Safety and ethics:
  - Requires an explicit --domain under the operator's control.
  - Requires explicit target resolver(s) via --resolver or --resolvers.
  - Enforces a minimum inter-query period of 1.0 s per resolver (<= 1 QPS),
    matching the responsible-measurement methodology in Section V-D.
  - Never run high-volume attack workloads against third-party resolvers.

Python 3.8+ standard library only.
"""

import argparse
import csv
from dataclasses import dataclass
import ipaddress
import logging
import os
from pathlib import Path
import random
import socket
import struct
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

QTYPE_A = 1
QTYPE_TXT = 16
QTYPE_OPT = 41
QCLASS_IN = 1

RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3

MIN_PERIOD_SECONDS = 1.0


@dataclass(frozen=True)
class Host:
    vendor: str
    ip: str
    port: int = 53


@dataclass(frozen=True)
class ParamSpec:
    name: str
    query_format: str
    low: int
    high: int
    qtype: int = QTYPE_A


@dataclass(frozen=True)
class QueryResult:
    timed_out: bool = False
    error: Optional[str] = None
    rcode: int = -1
    tc: bool = False
    answer_types: Tuple[int, ...] = ()
    latency_s: float = 0.0


PARAM_ORDER: Tuple[str, ...] = (
    "ksk", "zsk", "ds", "sig",
    "rrnum", "rrsize", "nsec",
    "keytag", "dstag", "sigtag",
    "cname", "referral", "delegation",
)

PARAM_SPECS: Dict[str, ParamSpec] = {
    "ksk": ParamSpec("ksk", "atkvec-ksk{v}zsk0ds0sig0tk1-trap", 0, 50),
    "zsk": ParamSpec("zsk", "atkvec-ksk0zsk{v}ds0sig0tk1-trap", 0, 50),
    "ds": ParamSpec("ds", "atkvec-ksk0zsk0ds{v}sig0tk1-trap", 0, 611),
    "sig": ParamSpec("sig", "atkvec-ksk0zsk0ds0sig{v}tk1-trap", 0, 266),
    "rrnum": ParamSpec("rrnum", "n{v}s0-ksk0zsk0ds0sig0tk1-rrsettrap", 1, 1024, QTYPE_TXT),
    "rrsize": ParamSpec("rrsize", "n0s{v}-ksk0zsk0ds0sig0tk1-rrsettrap", 1, 60000, QTYPE_TXT),
    "nsec": ParamSpec("nsec", "nsec{v}-ksk0zsk0ds0sig0tk1-nsectrap", 1, 197),
    "keytag": ParamSpec("keytag", "k{v}d0r0-ksk0zsk0ds0sig0tk1-tagtrap", 0, 506),
    "dstag": ParamSpec("dstag", "k0d{v}r0-ksk0zsk0ds0sig0tk1-tagtrap", 0, 507),
    "sigtag": ParamSpec("sigtag", "k0d0r{v}-ksk0zsk0ds0sig0tk1-tagtrap", 0, 302),
    "cname": ParamSpec("cname", "cname{v}-ksk0zsk0ds0sig0tk1-cnametrap", 1, 116),
    "referral": ParamSpec("referral", "ns{v}-ksk0zsk0ds0sig0tk1-referraltrap", 1, 117),
    "delegation": ParamSpec("delegation", "delegation{v}-ksk0zsk0ds0sig0tk1-delegationtrap", 1, 93),
}


def parse_host_spec(raw: str, vendor: str = "") -> Host:
    """Parse IP or IP:PORT (IPv4 or bracketed IPv6) into a Host."""
    text = raw.strip()
    if not text:
        raise ValueError("empty resolver address")
    ip_str = text
    port = 53
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"invalid bracketed IPv6 address: {raw!r}")
        ip_str = text[1:end]
        rest = text[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"invalid port suffix: {raw!r}")
            port = int(rest[1:])
    elif text.count(":") == 1:
        ip_str, port_str = text.rsplit(":", 1)
        port = int(port_str)
    ipaddress.ip_address(ip_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return Host(vendor=vendor.strip() or ip_str, ip=ip_str, port=port)


def load_hosts_csv(path: Path) -> List[Host]:
    """Load resolver entries from a CSV file (columns: Vendor, IP[:PORT])."""
    hosts: List[Host] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            cells = [c.strip() for c in row if c.strip()]
            if not cells or cells[0].startswith("#"):
                continue
            if len(cells) >= 2 and cells[0].lower() == "vendor" and cells[1].lower() in ("ip", "address"):
                continue
            if len(cells) == 1:
                hosts.append(parse_host_spec(cells[0]))
            else:
                # Accept either (Vendor, IP) or (IP, Vendor).
                try:
                    hosts.append(parse_host_spec(cells[1], vendor=cells[0]))
                except ValueError:
                    hosts.append(parse_host_spec(cells[0], vendor=cells[1]))
    if not hosts:
        raise ValueError(f"no resolver entries found in {path}")
    return hosts


def build_qname(param: str, value: int, domain: str, subdomain: str) -> str:
    """Build the parameter-encoded query domain for one probe step."""
    spec = PARAM_SPECS[param]
    clean_domain = domain.strip().strip(".")
    clean_sub = subdomain.strip().strip(".")
    mid_label = spec.query_format.format(v=value)
    qname = f"{clean_sub}.{mid_label}.{clean_domain}"
    if param == "delegation" and value > 0:
        qname = ("w." * value) + qname
    return qname


def encode_dns_name(name: str) -> bytes:
    """Encode a DNS domain name into RFC 1035 wire labels."""
    parts = [p for p in name.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        raw = part.encode("ascii")
        if len(raw) > 63:
            raise ValueError(f"DNS label exceeds 63 bytes: {part!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def encode_dns_query(qname: str, qtype: int, txid: Optional[int] = None, edns: bool = True) -> Tuple[int, bytes]:
    """Build a DNS query message (RD=1, AD=1, optional EDNS0 DO=1 4096-byte OPT)."""
    if txid is None:
        txid = random.randint(0, 65535)
    flags = 0x0120  # RD=1, AD=1
    arcount = 1 if edns else 0
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, arcount)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, QCLASS_IN)
    additional = b""
    if edns:
        # Root name (0), OPT(41), UDP payload 4096, ext-rcode 0, version 0, DO=1 (0x8000), rdlen 0
        additional = b"\x00" + struct.pack("!HHIH", QTYPE_OPT, 4096, 0x00008000, 0)
    return txid, header + question + additional


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past an RFC 1035 wire name (handling compression pointers)."""
    n = len(packet)
    visited = 0
    while offset < n:
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            if offset + 2 > n:
                raise ValueError("truncated compression pointer")
            return offset + 2
        if (length & 0xC0) != 0:
            raise ValueError(f"invalid label length bits: {length:#x}")
        offset += 1 + length
        visited += 1
        if visited > 128 or offset > n:
            raise ValueError("malformed DNS name")
    raise ValueError("truncated DNS name")


def decode_dns_response(packet: bytes) -> Tuple[int, int, bool, Tuple[int, ...]]:
    """Decode DNS header and Answer RR types -> (txid, rcode, tc, answer_types)."""
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    tc = bool(flags & 0x0200)
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("truncated question section")
        offset += 4
    answer_types: List[int] = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated answer RR header")
        rtype, _, _, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("truncated answer RDATA")
        answer_types.append(rtype)
        offset += rdlength
    return txid, rcode, tc, tuple(answer_types)


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise EOFError("TCP connection closed prematurely")
        chunks.extend(chunk)
    return bytes(chunks)


def send_dns_query(host: Host, qname: str, qtype: int, timeout: float = 30.0) -> QueryResult:
    """Send one UDP DNS query with automatic TCP retry on TC=1."""
    family = socket.AF_INET6 if ":" in host.ip else socket.AF_INET
    addr = (host.ip, host.port)
    start = time.monotonic()

    def _query_udp() -> QueryResult:
        _, payload = encode_dns_query(qname, qtype, edns=False)
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(payload, addr)
            data, _ = sock.recvfrom(65535)
        _, rcode, tc, ans_types = decode_dns_response(data)
        return QueryResult(rcode=rcode, tc=tc, answer_types=ans_types, latency_s=time.monotonic() - start)

    def _query_tcp() -> QueryResult:
        _, payload = encode_dns_query(qname, qtype, edns=True)
        framed = struct.pack("!H", len(payload)) + payload
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(addr)
            sock.sendall(framed)
            raw_len = _recv_exact(sock, 2)
            resp_len = struct.unpack("!H", raw_len)[0]
            data = _recv_exact(sock, resp_len)
        _, rcode, tc, ans_types = decode_dns_response(data)
        return QueryResult(rcode=rcode, tc=tc, answer_types=ans_types, latency_s=time.monotonic() - start)

    try:
        res = _query_udp()
        if res.tc:
            res = _query_tcp()
        return res
    except socket.timeout:
        return QueryResult(timed_out=True, latency_s=time.monotonic() - start)
    except (OSError, ValueError, EOFError) as exc:
        return QueryResult(error=str(exc), latency_s=time.monotonic() - start)


def is_probe_success(param: str, result: QueryResult) -> bool:
    """Evaluate whether a single probe response indicates the setting succeeded."""
    if result.timed_out or result.error is not None:
        return False
    if param == "nsec":
        return result.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN)
    if result.rcode != RCODE_NOERROR:
        return False
    if param == "cname":
        return QTYPE_A in result.answer_types
    return True


def probe_parameter(
    host: Host,
    param: str,
    domain: str,
    subdomain: str = "rxid",
    period: float = 1.0,
    max_errors: int = 5,
    timeout: float = 30.0,
    unique_labels: bool = False,
    query_fn: Callable[[Host, str, int, float], QueryResult] = send_dns_query,
    sleep_fn: Callable[[float], None] = time.sleep,
    logger: Optional[logging.Logger] = None,
) -> int:
    """Binary-search the largest viable parameter value accepted by host."""
    spec = PARAM_SPECS[param]
    low, high = spec.low, spec.high
    max_viable = low - 1
    errors_left = max_errors
    step = 0

    while low <= high:
        mid = (low + high) // 2
        step += 1
        leaf = f"{subdomain}{step}" if unique_labels else subdomain
        qname = build_qname(param, mid, domain, leaf)
        result = query_fn(host, qname, spec.qtype, timeout)
        if period > 0:
            sleep_fn(period)

        if is_probe_success(param, result):
            errors_left = max_errors
            max_viable = mid
            low = mid + 1
        else:
            errors_left -= 1
            if logger:
                reason = "timeout" if result.timed_out else (result.error or f"rcode={result.rcode}")
                logger.info("%s:%d %s=%d failed (%s); retries left=%d",
                            host.ip, host.port, param.upper(), mid, reason, errors_left)
            if errors_left <= 0:
                high = mid - 1
                errors_left = max_errors

    if logger:
        logger.info("%s:%d %s bound=%d", host.ip, host.port, param.upper(), max_viable)
    return max_viable


def parse_params(raw: str) -> List[str]:
    if raw.strip().lower() == "all":
        return list(PARAM_ORDER)
    selected: List[str] = []
    for item in raw.split(","):
        key = item.strip().lower()
        if not key:
            continue
        if key not in PARAM_SPECS:
            valid = ", ".join(PARAM_ORDER)
            raise ValueError(f"unknown parameter {key!r}; valid options: {valid}")
        if key not in selected:
            selected.append(key)
    if not selected:
        raise ValueError("no valid parameters selected")
    return selected


def run_survey(
    hosts: Sequence[Host],
    params: Sequence[str],
    domain: str,
    out_csv: Path,
    subdomain: str = "rxid",
    period: float = 1.0,
    max_errors: int = 5,
    timeout: float = 30.0,
    unique_labels: bool = False,
    query_fn: Callable[[Host, str, int, float], QueryResult] = send_dns_query,
    sleep_fn: Callable[[float], None] = time.sleep,
    logger: Optional[logging.Logger] = None,
) -> List[Dict[str, str]]:
    """Probe every host sequentially per parameter and write the summary CSV."""
    fieldnames = ["Vendor", "IP"] + [p.upper() for p in params]
    rows: List[Dict[str, str]] = []
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    with out_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        handle.flush()

        for host in hosts:
            row: Dict[str, str] = {"Vendor": host.vendor, "IP": host.ip}
            for param in params:
                bound = probe_parameter(
                    host=host,
                    param=param,
                    domain=domain,
                    subdomain=subdomain,
                    period=period,
                    max_errors=max_errors,
                    timeout=timeout,
                    unique_labels=unique_labels,
                    query_fn=query_fn,
                    sleep_fn=sleep_fn,
                    logger=logger,
                )
                row[param.upper()] = str(bound)
            rows.append(row)
            writer.writerow(row)
            handle.flush()

    return rows


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 scripts/public_resolvers/probe_public_resolvers.py",
        description="Low-rate DNSSEC validation-bound prober for public resolvers (Sec. V-D).",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--resolver", metavar="IP[:PORT]",
                        help="single target resolver IP (optionally IP:PORT)")
    target.add_argument("--resolvers", metavar="CSV",
                        help="CSV file listing resolvers (Vendor,IP[:PORT])")
    parser.add_argument("--domain", required=True,
                        help="your delegated DNSSEC domain served by autotraps (required)")
    parser.add_argument("--subdomain", default="rxid",
                        help="leaf label prefix in probe queries (default: rxid)")
    parser.add_argument("--unique-labels", action="store_true",
                        help="append a step counter to --subdomain to bypass resolver caching")
    parser.add_argument("--params", default="all",
                        help="comma-separated parameters or 'all' (default: all)")
    parser.add_argument("--period", type=float, default=MIN_PERIOD_SECONDS,
                        help=f"seconds between queries per resolver (default & minimum: {MIN_PERIOD_SECONDS})")
    parser.add_argument("--max-errors", type=int, default=5,
                        help="consecutive errors before lowering the upper bound (default: 5)")
    parser.add_argument("--timeout", type=float, default=30.0,
                        help="per-query socket timeout in seconds (default: 30)")
    parser.add_argument("--out", default="public_resolver_bounds.csv",
                        help="output CSV path (default: public_resolver_bounds.csv)")
    parser.add_argument("--log", default="",
                        help="optional log file path (default: stderr only)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print planned targets and sample queries without sending packets")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.period < MIN_PERIOD_SECONDS:
        parser.error(
            f"--period must be at least {MIN_PERIOD_SECONDS} s (<= 1 QPS per resolver, Sec. V-D)."
        )
    if args.max_errors < 1:
        parser.error("--max-errors must be at least 1.")
    if args.timeout <= 0:
        parser.error("--timeout must be positive.")

    try:
        hosts = [parse_host_spec(args.resolver)] if args.resolver else load_hosts_csv(Path(args.resolvers))
        params = parse_params(args.params)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    if args.dry_run:
        print(f"Domain: {args.domain.strip('.')}")
        print(f"Rate limit: 1 query every {args.period:.2f} s per resolver")
        print(f"Targets ({len(hosts)}):")
        for h in hosts:
            print(f"  - {h.vendor} ({h.ip}:{h.port})")
        print(f"Sample probe queries ({len(params)} parameters):")
        for p in params:
            spec = PARAM_SPECS[p]
            mid = (spec.low + spec.high) // 2
            qtype_name = "TXT" if spec.qtype == QTYPE_TXT else "A"
            print(f"  - {p:10s} [{spec.low}..{spec.high}] {qtype_name:3s} {build_qname(p, mid, args.domain, args.subdomain)}")
        return 0

    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if args.log:
        log_path = Path(args.log)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_path, encoding="utf-8"))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )
    logger = logging.getLogger("public_resolvers")
    logger.info("Starting low-rate survey: %d resolver(s), %d parameter(s), domain=%s, period=%.2fs",
                len(hosts), len(params), args.domain.strip("."), args.period)
    run_survey(
        hosts=hosts,
        params=params,
        domain=args.domain,
        out_csv=Path(args.out),
        subdomain=args.subdomain,
        period=args.period,
        max_errors=args.max_errors,
        timeout=args.timeout,
        unique_labels=args.unique_labels,
        logger=logger,
    )
    logger.info("Survey complete; results written to %s", os.fspath(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
