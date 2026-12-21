"""Shared helpers for the ReTrap artifact Python scripts.

Mirrors scripts/common.sh using only the Python 3.8+ standard library so the
Python experiment entry points run independently of Bash.
"""

from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT_DIR = Path(__file__).resolve().parent.parent

# Addresses on the testbed network (see docker-compose.yml).
CLIENT_IP = "10.10.0.2"
ATTACKER_IP = "10.10.0.3"
MAL_AUTH_IP = "10.10.1.4"
NS_BAD_IP = "10.10.3.3"
NS_GOOD_IP = "10.10.3.2"              # the correct name server of a referral
REFERRAL_WRONG_BASE = "10.10.3.100"   # the wrong ones: this address and the ones after it
BENIGN_IP = "10.10.4.2"
RESOLVER_IP = "10.10.2.3"
ROOT_AUTH_IP = "10.10.5.2"

BASELINE_RATE = 100
START_DELAY = 10
RECOVERY_TIME = 10
XEVAL_SCHEDULE = "burst"

RESOLVER_NAME = {
    "bind": "BIND",
    "unbound": "Unbound",
    "knot": "Knot Resolver",
    "pdns": "PowerDNS Recursor",
    "technitium": "Technitium",
}

RESOLVER_PROC = {
    "bind": "named",
    "unbound": "unbound",
    "knot": "kresd",
    "pdns": "pdns_recursor",
    "technitium": "dotnet",
}

# Transport of the attack responses. "udp" sends every answer whole, which is
# the default in the paper's runs; "tcp" makes the malicious authority truncate
# answers above 1200 bytes, so that the resolver retries over TCP. PowerDNS
# drops UDP answers larger than its EDNS payload size (over UDP it stops at 3
# RRset records and 2 NSEC records), so it uses TCP, where it reaches the
# paper's bounds of 256 and 26.
RESOLVER_PROTOCOLS = {
    "bind": ["udp"],
    "unbound": ["udp"],
    "knot": ["udp"],
    "pdns": ["tcp"],
    "technitium": ["udp"],
}

SRC_DIR = "/usr/local/retrap"
DATA_DIR = "/usr/local/data"
LOCAL_DATA_DIR = "data"
RESOLVER_CONTAINER = "poc-resolver"

NETWORK_ERROR_RE = re.compile(
    r"Name or service not known|Temporary failure in name resolution|"
    r"Temporary failure resolving|Could not resolve '[^']+'|"
    r"Could not resolve host: |Failed to establish a new connection|"
    r"NewConnectionError|ConnectTimeoutError|ReadTimeoutError|"
    r"Connection timed out|Connection reset by peer|[Nn]etwork is unreachable|"
    r"curl: \([0-9]+\) (Failed to connect|Operation timed out|Recv failure|"
    r"SSL connection timeout|Empty reply from server)|"
    r"50[234] (Bad Gateway|Service Unavailable|Gateway Time-out)|"
    r"429 Too Many Requests"
)


class ScriptError(Exception):
    """Operational error in an artifact script."""


@dataclass
class TestbedConfig:
    resolver: str = "bind"
    resolver_cpus: int = 0
    resolver_quota: str = ""
    authority_cpus: str = "8"
    authority_cpuset: str = ""
    nsbad_cpus: str = "8"
    goodns_delay: str = "1s"
    bind_flags: str = ""
    bind_version: str = "9.20.12"
    protocol: str = ""
    force_build: bool = False
    no_build: bool = False
    config_file: str = ""
    build_retry_delay: int = 30
    visible_cpus: int = 1
    resolver_cpuset: str = ""
    resolver_version: str = "unknown"

    @classmethod
    def from_env(cls):
        return cls(
            resolver=os.environ.get("RESOLVER") or "bind",
            resolver_cpus=int(os.environ.get("RESOLVER_CPUS") or "0"),
            resolver_quota=os.environ.get("RESOLVER_QUOTA", ""),
            authority_cpus=os.environ.get("AUTHORITY_CPUS") or "8",
            authority_cpuset=os.environ.get("AUTHORITY_CPUSET", ""),
            nsbad_cpus=os.environ.get("NSBAD_CPUS") or "8",
            goodns_delay=os.environ.get("GOODNS_DELAY") or "1s",
            bind_flags=os.environ.get("BIND_FLAGS", ""),
            bind_version=os.environ.get("BIND_VERSION") or "9.20.12",
            protocol=os.environ.get("PROTOCOL", ""),
            config_file=os.environ.get("CONFIG_FILE", ""),
            build_retry_delay=int(os.environ.get("BUILD_RETRY_DELAY") or "30"),
        )


def log(message):
    stamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)


def err(message):
    stamp = datetime.now().strftime("%H:%M:%S")
    print(f"[{stamp}] ERROR: {message}", file=sys.stderr, flush=True)


def select_resolver(resolver):
    if resolver not in RESOLVER_NAME:
        known = " ".join(RESOLVER_NAME)
        raise ScriptError(f"Unknown resolver: {resolver} (known: {known})")


def resolver_needs_root(resolver):
    return resolver in ("knot", "technitium")


def resolver_protocols(resolver, protocol=""):
    if not protocol:
        return list(RESOLVER_PROTOCOLS[resolver])
    if protocol == "both":
        return ["udp", "tcp"]
    if protocol in ("udp", "tcp"):
        return [protocol]
    raise ScriptError(f"Unknown protocol: {protocol} (udp, tcp or both)")


def expand_rates(spec):
    parts = spec.split(":")
    if len(parts) != 3:
        raise ScriptError(f"Invalid rate range: {spec}")
    start, end, step = (int(p) for p in parts)
    if step <= 0 or start > end:
        raise ScriptError(f"Invalid rate range: {spec}")
    return ",".join(str(r) for r in range(start, end + 1, step))


def vector_table(resolver, config_file=""):
    """Path of the attack-vector table: the output of E1 unless another file is given."""
    path = Path(config_file) if config_file else Path(LOCAL_DATA_DIR) / resolver / "attack-vectors.tsv"
    return path if path.is_absolute() else ROOT_DIR / path


def vector_table_label(resolver, config_file=""):
    """The attack-vector table as recorded in run metadata: relative to the
    artifact root when it lies inside it."""
    path = vector_table(resolver, config_file)
    try:
        return str(path.relative_to(ROOT_DIR))
    except ValueError:
        return str(path)


def load_vectors(resolver, config_file=""):
    path = vector_table(resolver, config_file)
    if not path.is_file():
        if config_file:
            raise ScriptError(f"Attack-vector table not found: {path}")
        raise ScriptError(
            f"No attack-vector table at {path}. Run ./scripts/probe_vectors.sh first (E1), "
            "or pass --vector-table PATH (config/attack-vectors.tsv holds the archived vectors).")
    order = []
    vectors = {}
    with path.open(encoding="utf-8") as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 6:
                continue
            res, vector, domain, qtype, depth, nsbad = fields[:6]
            if res != resolver:
                continue
            order.append(vector)
            vectors[vector] = {
                "domain": domain,
                "qtype": qtype,
                "depth": int(depth),
                "nsbad": nsbad,
            }
    if not order:
        raise ScriptError(f"No vectors configured for resolver '{resolver}' in {config_file}")
    return order, vectors


def build_query_name(domain, depth, index=1):
    prefix = "w." * max(0, int(depth) - 1)
    return f"{prefix}w1.{index}-{domain}"


def compose_cmd(resolver, *args):
    cmd = ["docker", "compose"]
    if resolver_needs_root(resolver):
        cmd += ["--profile", "root"]
    cmd.extend(args)
    return cmd


def compose_env(cfg):
    env = dict(os.environ)
    env.update({
        "RESOLVER": cfg.resolver,
        "BIND_VERSION": cfg.bind_version,
        "BIND_FLAGS": cfg.bind_flags,
        "RESOLVER_CPUSET": cfg.resolver_cpuset,
        "RESOLVER_QUOTA": str(cfg.resolver_quota),
        "VISIBLE_CPUS": str(cfg.visible_cpus),
        "AUTHORITY_CPUS": str(cfg.authority_cpus),
        "NSBAD_CPUS": str(cfg.nsbad_cpus),
    })
    if cfg.authority_cpuset:
        env["AUTHORITY_CPUSET"] = cfg.authority_cpuset
    return env


def run_cmd(cmd, *, cwd=ROOT_DIR, env=None, capture=True, check=True, timeout=None):
    return subprocess.run(
        cmd, cwd=cwd, env=env, check=check,
        capture_output=capture, text=True, timeout=timeout,
    )


def images_present(resolver):
    res = run_cmd(
        ["docker", "image", "inspect", "retrap-tools:latest", f"retrap-{resolver}:latest"],
        check=False,
    )
    return res.returncode == 0


def build_images(cfg):
    if not cfg.force_build and images_present(cfg.resolver):
        log("Using the images that are already present (pass --build to rebuild them from source).")
        return
    log(f"Building the tools image and the {RESOLVER_NAME[cfg.resolver]} image (a few minutes on eight cores)...")
    cmd = compose_cmd(cfg.resolver, "build")
    env = compose_env(cfg)
    for attempt in range(1, 4):
        proc = subprocess.Popen(
            cmd, cwd=ROOT_DIR, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        chunks = []
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            chunks.append(line)
        rc = proc.wait()
        if rc == 0:
            return
        combined = "".join(chunks)
        if not NETWORK_ERROR_RE.search(combined):
            raise ScriptError(f"Image build failed (exit code {rc}).")
        if attempt < 3:
            err(
                f"The image build failed on a network error (attempt {attempt} of 3); "
                f"retrying in {cfg.build_retry_delay} seconds. The layers built so far are kept."
            )
            time.sleep(cfg.build_retry_delay)
    raise ScriptError("The image build failed on a network error three times.")


def start_testbed(cfg):
    info = run_cmd(["docker", "info", "--format", "{{.NCPU}}"], check=False)
    try:
        host_cpus = int((info.stdout or "").strip()) if info.returncode == 0 else 1
    except ValueError:
        host_cpus = 1
    if cfg.resolver_cpus > host_cpus:
        raise ScriptError(
            f"--resolver-cpus {cfg.resolver_cpus} exceeds the {host_cpus} CPUs available to Docker."
        )
    if cfg.resolver_cpus > 0:
        cfg.resolver_cpuset = "0" if cfg.resolver_cpus == 1 else f"0-{cfg.resolver_cpus - 1}"
        if not cfg.resolver_quota:
            cfg.resolver_quota = str(cfg.resolver_cpus)
    else:
        cfg.resolver_cpuset = ""
        if not cfg.resolver_quota:
            cfg.resolver_quota = "1"
    cfg.visible_cpus = host_cpus

    if cfg.resolver_cpuset:
        cpu_model = f"pinned to CPUs {cfg.resolver_cpuset}, quota {cfg.resolver_quota}"
    elif str(cfg.resolver_quota) == "0":
        cpu_model = f"all {host_cpus} CPUs, no quota"
    else:
        cpu_model = f"all {host_cpus} CPUs, quota {cfg.resolver_quota}"

    log(
        f"Starting testbed (resolver={cfg.resolver}: {cpu_model}; "
        f"authority cpus={cfg.authority_cpus}, ns_bad cpus={cfg.nsbad_cpus})"
    )
    if not cfg.no_build:
        build_images(cfg)
    # The client container mounts ./data. If the directory does not exist,
    # Docker creates it as root, and the scripts, which run as the user,
    # cannot write their results into it.
    (ROOT_DIR / LOCAL_DATA_DIR).mkdir(parents=True, exist_ok=True)
    run_cmd(compose_cmd(cfg.resolver, "up", "-d"), env=compose_env(cfg), capture=False)


def wait_for_resolver(cfg, quiet=False):
    if not quiet:
        log(f"Waiting for {RESOLVER_NAME[cfg.resolver]} at {RESOLVER_IP} ...")
    for _ in range(90):
        res = run_cmd(
            ["docker", "exec", "poc-client", "dig", f"@{RESOLVER_IP}",
             "www.nodnssec", "A", "+short", "+time=2", "+tries=1"],
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip() == BENIGN_IP:
            if not quiet:
                log(f"{RESOLVER_NAME[cfg.resolver]} is ready.")
            return
        time.sleep(2)
    err(f"{RESOLVER_NAME[cfg.resolver]} did not answer within 3 minutes.")
    logs = run_cmd(["docker", "logs", "--tail", "20", RESOLVER_CONTAINER], check=False)
    if logs.stdout or logs.stderr:
        sys.stderr.write((logs.stdout or "") + (logs.stderr or ""))
    raise ScriptError(f"{RESOLVER_NAME[cfg.resolver]} did not answer within 3 minutes.")


def restart_resolver(cfg, quiet=False):
    if not quiet:
        log(f"Restarting {RESOLVER_NAME[cfg.resolver]} (clean cache and validation state)...")
    run_cmd(["docker", "restart", RESOLVER_CONTAINER])
    wait_for_resolver(cfg, quiet=quiet)


def cpu_usage_usec():
    script = (
        "if [ -f /sys/fs/cgroup/cpu.stat ]; then "
        "awk '/^usage_usec/ {print $2}' /sys/fs/cgroup/cpu.stat; "
        "elif [ -f /sys/fs/cgroup/cpuacct/cpuacct.usage ]; then "
        "awk '{printf \"%d\", $1 / 1000}' /sys/fs/cgroup/cpuacct/cpuacct.usage; "
        "else echo 0; fi"
    )
    res = run_cmd(["docker", "exec", RESOLVER_CONTAINER, "sh", "-c", script], check=False)
    text = (res.stdout or "").strip()
    try:
        return int(float(text))
    except ValueError:
        return 0


def detect_version(cfg):
    res = run_cmd(
        ["docker", "exec", RESOLVER_CONTAINER, "cat", "/run/retrap-version"],
        check=False,
    )
    version = (res.stdout or "").strip() if res.returncode == 0 else ""
    cfg.resolver_version = version or "unknown"
    return cfg.resolver_version


def start_malicious_authority(cfg, role="parent", container="poc-malicious-authority",
                              ip=MAL_AUTH_IP, protocol=""):
    if not protocol:
        protocol = resolver_protocols(cfg.resolver, cfg.protocol)[0]
    if protocol == "tcp":
        enable_tcp = "true"
    elif protocol == "udp":
        enable_tcp = "false"
    else:
        raise ScriptError(f"Unknown protocol: {protocol} (udp or tcp)")

    log(f"Starting malicious authority ({container}, role={role}, ip={ip}, protocol={protocol})...")
    run_cmd(["docker", "restart", container], check=False)
    time.sleep(2)

    run_cmd([
        "docker", "exec", "-d", container, "autotraps",
        "--server-ip", ip,
        "--hosted-domain", "test,trap,txt",
        "--role", role,
        f"--enable-tcp={enable_tcp}",
        "--key-directory", f"{SRC_DIR}/autotraps/keys",
    ])

    for _ in range(30):
        res = run_cmd(
            ["docker", "exec", "poc-client", "dig", f"@{ip}",
             "healthcheck.test", "A", "+time=2", "+tries=1", "+short"],
            check=False,
        )
        if res.returncode == 0:
            log(f"{container} is ready.")
            return
        time.sleep(1)
    raise ScriptError(f"{container} did not start within 30 seconds.")


def referral_ns_count(domain):
    """The number of name servers a ReferralTrap vector asks for (ns<N>-...-referraltrap.<zone>)."""
    match = re.match(r"ns(\d+)-", domain)
    return int(match.group(1)) if match else 2


def referral_wrong_addresses(num_ns):
    """The addresses of the wrong name servers of a referral of num_ns name servers."""
    prefix, last = REFERRAL_WRONG_BASE.rsplit(".", 1)
    return [f"{prefix}.{int(last) + i}" for i in range(max(0, num_ns - 1))]


def correct_server_asked(name):
    """Whether the correct name server of a referral (poc-ns-good) was asked
    for `name`. Its log in the container lists every query it receives."""
    res = run_cmd(["docker", "exec", "poc-ns-good", "sh", "-c",
                   f"grep -F -c 'Name: {name},' /tmp/goodns.log"], check=False)
    try:
        return int((res.stdout or "0").strip() or 0) > 0
    except ValueError:
        return False


def start_referral_servers(cfg, num_ns=2, protocol="", delay=None):
    """The name servers of a ReferralTrap referral (see src/autotraps/referraltrap.go):
    num_ns-1 wrong ones, each on its own address (REFERRAL_WRONG_BASE and the
    addresses after it), and one correct one (NS_GOOD_IP) that answers after
    the delay. The server framework listens on every address of its container
    and answers from the container's primary address, so one wrong server
    answers for all of them: queries to a wrong address are redirected to the
    primary address, and conntrack rewrites the source of the replies back to
    the address that was queried."""
    if not protocol:
        protocol = resolver_protocols(cfg.resolver, cfg.protocol)[0]
    if protocol == "tcp":
        enable_tcp = "true"
    elif protocol == "udp":
        enable_tcp = "false"
    else:
        raise ScriptError(f"Unknown protocol: {protocol} (udp or tcp)")
    delay = delay or cfg.goodns_delay
    log(f"Starting the referral's name servers ({num_ns - 1} wrong at {REFERRAL_WRONG_BASE}+, "
        f"1 correct at {NS_GOOD_IP}, delay {delay}, protocol={protocol})...")
    run_cmd(["docker", "restart", "poc-ns-bad", "poc-ns-good"], check=False)
    time.sleep(2)
    wrong = referral_wrong_addresses(num_ns)
    if wrong:
        run_cmd(["docker", "exec", "poc-ns-bad", "sh", "-c",
                 "for ip in " + " ".join(wrong) + "; do "
                 "ip addr add $ip/24 dev eth0 2>/dev/null || true; done"], check=False)
        run_cmd(["docker", "exec", "poc-ns-bad", "sh", "-c",
                 "for ip in " + " ".join(wrong) + "; do "
                 "iptables -t nat -A PREROUTING -d $ip/32 -p udp --dport 53 "
                 f"-j DNAT --to-destination {NS_BAD_IP}:53; done"], check=False)
        # The log of the wrong server is kept in its container as well.
        run_cmd(["docker", "exec", "-d", "poc-ns-bad", "sh", "-c",
                 "exec autotraps "
                 f"--server-ip {REFERRAL_WRONG_BASE} --hosted-domain test,trap,txt "
                 f"--role badns --enable-tcp={enable_tcp} "
                 f"--key-directory {SRC_DIR}/autotraps/keys "
                 "> /tmp/wrong.log 2>&1"])
    # The log of the correct server is kept in its container: it shows which
    # names the resolver asked it for.
    run_cmd(["docker", "exec", "-d", "poc-ns-good", "sh", "-c",
             "exec autotraps "
             f"--server-ip {NS_GOOD_IP} --hosted-domain test,trap,txt "
             f"--role goodns --enable-tcp={enable_tcp} "
             f"--key-directory {SRC_DIR}/autotraps/keys --reply-delay {delay} "
             "> /tmp/goodns.log 2>&1"])
    for ip in (NS_GOOD_IP, REFERRAL_WRONG_BASE):
        ready = False
        for _ in range(30):
            res = run_cmd(["docker", "exec", "poc-client", "dig", f"@{ip}",
                           "healthcheck.test", "A", "+time=5", "+tries=1", "+short"],
                          check=False)
            if res.returncode == 0:
                ready = True
                break
            time.sleep(1)
        if not ready:
            raise ScriptError(f"The name server at {ip} did not start within 30 seconds.")
    log("The referral's name servers are ready.")


def stop_malicious_authority():
    for container in ("poc-malicious-authority", "poc-ns-bad", "poc-ns-good", "poc-root-authority"):
        run_cmd(
            ["docker", "exec", container, "sh", "-c", "pkill -f autotraps 2>/dev/null || true"],
            check=False,
        )


def start_root_authority():
    log(f"Starting root authority (poc-root-authority, ip={ROOT_AUTH_IP})...")
    run_cmd(["docker", "restart", "poc-root-authority"], check=False)
    time.sleep(2)

    run_cmd([
        "docker", "exec", "-d", "poc-root-authority", "benign",
        "--role", "root",
        "--ip", ROOT_AUTH_IP,
        "--root-key-directory", f"{SRC_DIR}/benign/keys_root",
        "--benign-key-directory", f"{SRC_DIR}/benign/keys",
        "--test-key", f"{SRC_DIR}/trust-anchor/test.key",
    ])

    for _ in range(30):
        res = run_cmd(
            ["docker", "exec", "poc-client", "dig", f"@{ROOT_AUTH_IP}",
             ".", "NS", "+time=2", "+tries=1", "+short"],
            check=False,
        )
        if res.returncode == 0:
            log("poc-root-authority is ready.")
            return
        time.sleep(1)
    raise ScriptError("poc-root-authority did not start within 30 seconds.")


def start_authorities_for(cfg, vectors, vector, protocol=""):
    if resolver_needs_root(cfg.resolver):
        start_root_authority()
    start_malicious_authority(cfg, "parent", "poc-malicious-authority", MAL_AUTH_IP, protocol)
    if vector in vectors and vectors[vector].get("nsbad") == "yes":
        start_referral_servers(cfg, referral_ns_count(vectors[vector]["domain"]), protocol)


def selfcheck(cfg):
    signed_zone = "trap" if cfg.resolver == "knot" else "test"
    checks = [
        ("unsigned zone resolves", rf"^{re.escape(BENIGN_IP)}$",
         ["dig", f"@{RESOLVER_IP}", "www.nodnssec", "A", "+short", "+time=5", "+tries=1"]),
        ("signed benign zone resolves", rf"^{re.escape(BENIGN_IP)}$",
         ["dig", f"@{RESOLVER_IP}", "www.benign", "A", "+short", "+time=5", "+tries=1"]),
        ("validly signed answer is accepted", r"status: NOERROR",
         ["dig", f"@{RESOLVER_IP}", f"w1.dnssec.{signed_zone}", "A", "+dnssec", "+time=5", "+tries=1"]),
        ("bogus signature is rejected (SERVFAIL)", r"status: SERVFAIL",
         ["dig", f"@{RESOLVER_IP}", f"w1.bogus-ksk0zsk0ds0sig0tk1-bogus.{signed_zone}",
          "A", "+dnssec", "+time=5", "+tries=1"]),
        ("names outside the testbed do not resolve",
         r"(SERVFAIL|REFUSED|status: NXDOMAIN|timed out|no servers could be reached)",
         ["dig", f"@{RESOLVER_IP}", "example.com", "A", "+time=3", "+tries=1"]),
    ]
    if cfg.resolver in ("bind", "knot", "technitium"):
        checks.append((
            "signed benign zone is validated (AD flag)", r"flags:.* ad[ ;]",
            ["dig", f"@{RESOLVER_IP}", "www.benign", "A", "+dnssec", "+time=5", "+tries=1"],
        ))

    log(f"Self-checks against {RESOLVER_NAME[cfg.resolver]} ({RESOLVER_IP}):")
    failures = 0
    for name, pattern, args in checks:
        res = run_cmd(["docker", "exec", "poc-client"] + args, check=False)
        out = (res.stdout or "") + (res.stderr or "")
        if re.search(pattern, out, re.M):
            log(f"  self-check OK   : {name}")
        else:
            err(f"  self-check FAIL : {name} (expected /{pattern}/)")
            for line in out.splitlines()[:8]:
                print(f"      {line}", file=sys.stderr)
            failures += 1

    if failures:
        raise ScriptError(
            f"{failures} self-check(s) failed. The resolver is not configured as the experiment requires."
        )
    log("All self-checks passed.")
