# ReTrap Artifact

*What Is Left After the Fire: The ReTrap Algorithmic Complexity Attack on
DNSSEC via Multiple DNS Mechanisms* (NDSS 2027)

An isolated Docker Compose testbed, Go-based experimental authoritative DNS
server ([`xdns`](src/xdns/)), and measurement/profiling toolkit for evaluating
DNSSEC algorithmic complexity attacks. For the paper's claims and artifact
evaluation mapping, see the [Artifact Appendix](appendix/artifact_appendix.pdf).

[Quick Start](#2-quick-start-and-setup) ·
[Testbed Layout](#3-repository-layout-and-testbed) ·
[Usage & Customization](#5-running-experiments-and-customization) ·
[Output Metrics](#6-output-files-and-metrics) ·
[Notes](#7-notes)

## Safety

This repository contains a denial-of-service proof of concept and runs several
services in privileged Linux containers.

- Run experiments only inside an isolated, authorized environment. The Docker
  Compose network (`10.10.0.0/16`) is configured as `internal`.
- Never point the attacker or malicious authority at production or third-party
  resolvers.
- The standalone public-resolver probing script in
  [`scripts/public_resolvers/`](scripts/public_resolvers/README.md) is separate
  from the Docker testbed, requires an explicit delegated domain under your
  control, and enforces a 1 QPS rate floor per resolver.

## 1. Requirements

| Component | Requirement |
|---|---|
| Hardware | 8 CPU cores, 16 GB RAM, 25 GB free disk space (recommended) |
| Container runtime | Docker Engine 24+ and Docker Compose v2+ |
| Scripts | Python 3.8+ (standard library only) for setup, analysis, and `.py` entry points; Bash 4.2+ for equivalent `.sh` entry points |
| Flame graphs | `perl` (for rendering SVG flame graphs during CPU profiling) |
| Plotting (optional) | Matplotlib, NumPy, and pandas (`requirements.txt`); CSV outputs work without them |
| Instruction counts | Host hardware performance counters accessible to Docker (otherwise reports per-query CPU time) |
| Network | Internet access for initial image builds; experiments run on an internal Docker network |

To install the optional plotting packages:

```bash
python3 -m pip install -r requirements.txt
```

## 2. Quick Start and Setup

From the repository root, build the default images (`retrap-tools` and
`retrap-bind`) and verify basic DNS/DNSSEC resolution against BIND 9.20.12:

```bash
./scripts/setup.sh
```

An equivalent Python entry point (`python3 scripts/setup.py`) is also provided.
Building from source takes 3–15 minutes depending on hardware and network
speed. Use `--no-build` to require local images or `--build` to force a rebuild.
If building from source fails, load a prebuilt x86-64 image archive with
`./scripts/load_images.sh` (reads `images/retrap-amd64.tar.gz`).

### Validation checks

Setup starts a temporary, unprivileged internal network and sends ordinary `A`
queries (no attack syntax) through the resolver and directly to both
authoritative servers (`nodnssec.`, `benign.`, and `test.`), checking `NOERROR`,
expected `A` records, `RRSIG` presence, and the `AD` flag on signed zones:

```text
nodnssec: benign authority and resolver returned A 10.10.4.2, unsigned
benign: benign authority and resolver returned A 10.10.4.2, signed, AD=1
test: malicious authority and resolver returned A 10.10.1.4, signed, AD=1
bind: OK
Setup complete; exiting gracefully
```

To verify another resolver image (`unbound`, `pdns`, `knot`, `technitium`, or a
custom `retrap-<name>` image), pass `--resolver NAME`:

- `--root`: start the optional local signed root authority (used by Knot
  Resolver and Technitium).
- `--malicious-zone NAME`: override the malicious authority zone (e.g., `trap`
  for Knot Resolver).
- `--allow-no-ad`: allow `AD=0` on zones without a configured trust path (e.g.,
  `benign.` on Unbound and PowerDNS).

See [ordinary lookups](containers/resolver/README.md#ordinary-lookups) for the
exact trust settings of each supplied resolver image.

### Troubleshooting

- **Missing images:** Omit `--no-build` to build missing images from source, or
  load prebuilt images via `./scripts/load_images.sh`.
- **Subnet conflict:** The testbed uses `10.10.0.0/16`; ensure no VPN or
  existing Docker network overlaps this subnet.
- **Lookup failure:** Setup retries transient startup delays and prints the
  failing zone and container on error.
- **Hardware counters unavailable:** If `perf` reports `not supported` or
  `not counted` (common in virtual machines or Apple Silicon), instruction
  measurement automatically falls back to per-query CPU time. CPU profiling uses
  the software `cpu-clock` event and does not require hardware counters.
- **Missing plots:** Install `requirements.txt` and re-run
  `python3 scripts/summarize.py data/bind --plot`.

## 3. Repository Layout and Testbed

```text
ReTrap-Artifact/
├── README.md, LICENSE, THIRD_PARTY.md
├── requirements.txt             optional Python plotting dependencies
├── docker-compose.yml           isolated testbed (client, attacker, authorities, resolver)
├── compose.check.yaml           unprivileged setup validation topology
├── config/
│   ├── attack-vectors.tsv       reference attack-vector table across resolvers
│   └── paper_values.json        reference table values from the paper
├── containers/
│   ├── tools/                   tools image (Dockerfile, Go toolchains)
│   └── resolver/                resolver images, configs, and bundled source archives
├── src/                         Go source (xdns, xperi, xserver, xeval, autotraps, benign, tools/)
├── scripts/                     Bash (.sh) and Python (.py) automation & analysis scripts
│   └── public_resolvers/        standalone low-rate public-resolver prober (with README)
├── tests/                       offline unit tests
├── data/                        local experiment outputs (git-ignored except .gitkeep)
└── appendix/                    artifact appendix PDF, LaTeX source, and topology diagram
```

<p align="center">
  <a href="appendix/figures/testbed.pdf"><img src="appendix/figures/testbed.png" width="720" alt="Experimental testbed topology"></a>
</p>

### CPU quota model

By default, the resolver container sees all host CPUs available to Docker and
is capped by a one-core CPU quota (`--resolver-quota 1`). The two malicious
authorities default to an 8-core quota (`--authority-cpus 8`, `--nsbad-cpus 8`).
Pass `--resolver-cpus N` to pin the resolver to `N` cores with an `N`-core
quota (used for multi-core evaluations). Active CPU settings are recorded in
each run's `metadata.json`.

## 4. Workflow Overview

Run all commands from the repository root. Every workflow step provides
equivalent Bash (`.sh`) and Python (`.py`) entry points; the examples below use
the Bash scripts.

| Step | Command | Primary output |
|---|---|---|
| 1. Attack-vector probing | `./scripts/probe_vectors.sh` | `data/bind/attack-vectors.tsv` |
| 2. Service impact measurement | `./scripts/run_poc.sh` && `python3 scripts/summarize.py data/bind --plot` | `data/bind/summary_runs.csv`, per-run `plot.pdf` |
| 3. Per-query instruction counting | `./scripts/measure_instructions.sh` | `data/bind/instructions_*/comparison.md` |
| 4. BIND CPU profiling | `./scripts/profile_bind.sh` | `data/profiles/bind-9.20.2.svg`, `bind-9.20.22.svg`, `bind.csv` |

Steps 2–4 read the vector table generated by Step 1 (`data/<resolver>/attack-vectors.tsv`).

## 5. Running Experiments and Customization

### Attack-vector probing

Probes the target resolver's validation bounds using query-encoded parameters
(`<id>.<atk_vec>-<dnssec_params>-<trap_type>.test`) and writes viable baseline
and ReTrap vectors to `data/<resolver>/attack-vectors.tsv`:

```bash
./scripts/probe_vectors.sh
```

**Options:** `--resolver NAME` (default `bind`), `--timeout N` (default `5` s),
`--record-size N` (RRSetTrap TXT record size), `--output PATH`, and `--build` /
`--no-build`.

**Manual check:** With the testbed running (`docker compose up -d`), start
`autotraps` on `poc-malicious-authority` and query any parameter-encoded domain
from `poc-client`:

```bash
docker exec poc-client dig @10.10.2.3 +dnssec +tcp \
    probe1.n16s512-ksk0zsk0ds0sig1tk1-rrsettrap.test TXT
```

To generate fresh `KeyTag`-colliding `DNSKEY`s offline, see
[`src/tools/keygenerator/`](src/tools/keygenerator/README.md).

### Service impact measurement

Runs each baseline and ReTrap vector in `data/bind/attack-vectors.tsv` while
the benign client sends 100 QPS and the attacker ramps from 32 to 512 QPS in
32-QPS steps of 10 seconds (10 s lead-in and 10 s recovery). Then aggregates
results and renders time-series plots:

```bash
./scripts/run_poc.sh
python3 scripts/summarize.py data/bind --plot
```

**Options:**
- Run specific vectors only: `./scripts/run_poc.sh delegationtrap tagtrap`
- Custom rate schedule: `--rates "64,128,256,512" --step-duration 30`
- Custom vector table: `--vector-table PATH`
- Omit `--plot` from `summarize.py` to generate CSV summaries without plotting
  dependencies.

Each run creates a timestamped directory under `data/bind/` containing
`client_query.csv`, `resolver_cpu.csv`, `metadata.json`, and `plot.pdf`.

### Per-query instruction counting

Restarts the resolver per case, subtracts an idle window from 100 sequential
baseline queries or one uncached attack query, and reports the median over
three trials in `data/bind/instructions_<timestamp>/comparison.md`:

```bash
./scripts/measure_instructions.sh
```

**Options:** `--resolver NAME`, `--cases "uncached delegationtrap"`,
`--repeats N` (default `3`), `--window N` (default `10` s), `--protocol udp|tcp`,
`--bind-versions "9.20.2 9.20.12 9.20.22"`, and `--vector-table PATH`.

Inspect `Observed instructions` (per-query counts) and `Observed x` (ratio to
the uncached baseline in the same run) in `comparison.md`. When host hardware
counters are unavailable to Docker, `Observed x (CPU)` provides the per-query
CPU-time ratio fallback.

### BIND CPU profiling

Samples BIND 9.20.2 and 9.20.22 under the 256 QPS, 60 s `DelegationTrap`
workload using `perf` (`cpu-clock` event, `-n 1` single worker thread) and
writes `bind-9.20.2.svg`, `bind-9.20.22.svg`, and `bind.csv` under
`data/profiles/`:

```bash
./scripts/profile_bind.sh
```

**Options:** `--vector NAME`, `--profile-rate N`, `--profile-duration N`,
`--profile-frequency N`, `--bind-flags "..."`, and `--out DIR`.

**Step-by-step manual execution:**

```bash
./scripts/run_poc.sh --skip-selfcheck --profile --bind-versions "9.20.2 9.20.22" \
    --bind-flags "-n 1" --profile-rate 256 --profile-duration 60 delegationtrap
python3 scripts/summarize.py --profiles \
    9.20.2=<path/to/9.20.2/perf.stacks> 9.20.22=<path/to/9.20.22/perf.stacks> \
    --out data/profiles/bind
```

### Customization

Clients, resolvers, and authoritative servers can be configured or replaced
independently in `docker-compose.yml`. The scripts also provide automated
options for common variants:

#### Cached, DNSSEC-validating, and multi-core scenarios

These scenarios can be configured by adjusting resolver CPU limits in
`docker-compose.yml` and the benign client's query zone or cache warm-up, or
run directly with `run_poc.sh`:

```bash
./scripts/run_poc.sh --cached --run-tag cached worsttrap
./scripts/run_poc.sh --dnssec --run-tag dnssec worsttrap
./scripts/run_poc.sh --resolver-cpus 8 --authority-cpus 8 --nsbad-cpus 8 \
    --run-tag 8core worsttrap delegationtrap
```

Runs are tagged `cached`, `dnssec`, and `<N>core` and grouped as separate
scenarios in `summary_runs.csv`.

#### Switching resolvers

Swap the resolver service in `docker-compose.yml` or pass `--resolver NAME`
(`unbound`, `pdns`, `knot`, `technitium`) to run probing and service-impact
measurements on another implementation:

```bash
./scripts/probe_vectors.sh --resolver <resolver>
./scripts/run_poc.sh --resolver <resolver>
python3 scripts/summarize.py data/<resolver> --plot
```

Knot Resolver and Technitium automatically start the optional local signed root
authority (`10.10.5.2`), as Technitium does not support a non-root trust anchor
and configuring one in Knot Resolver is complex. All resolvers default to a
one-core quota here. For Unbound, `--paper-unbound` selects the 8–128 QPS
(8-QPS steps, 60 s each) schedule.

#### Comparing BIND releases

Pass `--bind-version` or `--bind-versions "9.20.2 9.20.12 9.20.22"` to
`run_poc.sh` or `measure_instructions.sh` to compare BIND releases under the
same workload and CPU allocation.

#### Workloads, authoritative server, and signing keys

- **Workloads:** Adjust `--rates`, `--step-duration`, `--protocol`, or
  `--vector-table` without modifying source code.
- **Authoritative server:** [`src/autotraps/`](src/autotraps/) builds on
  [`src/xdns/`](src/xdns/) and can be extended to synthesize new DNSSEC
  workloads or test mitigations.
- **Signing keys:** Use [`src/tools/keygenerator/`](src/tools/keygenerator/README.md)
  to generate fresh `KeyTag`-colliding `DNSKEY`s, and `src/tools/genzonekey/`
  to generate ordinary replacement KSK/ZSK pairs for the benign and local root
  zones (update matching trust anchors accordingly).

## 6. Output Files and Metrics

- **`summary_runs.csv`** (one row per run; `summary_comparison.md` shows the
  latest run per workload):
  - `first_loss_rate`: lowest tested rate with at least one timeout (>5 s) or
    `SERVFAIL` (blank if no loss occurred).
  - `first_loss_rate_5pct`: lowest tested rate with at least 5% benign loss.
  - `loss_pct_at_<rate>`: benign loss percentage at that rate.
  - `baseline_lost`: client errors during the pre-attack baseline window.
- **`client_query.csv`**: interval loss is
  `100 × sum(TimeoutCount + ServfailCount) / sum(TotalCount)`. Connection and
  parsing errors are recorded in separate columns.
- **`data/profiles/bind.csv`**: inclusive call-stack sample shares per function
  family (`100 × matched_samples / total_samples`); because a single stack can
  match multiple families, shares can overlap.
- **Cross-host comparisons:** Exact QPS thresholds and instruction counts vary
  with host CPU microarchitecture and scheduling; check `metadata.json` for
  recorded CPU settings and compare relative trends.

## 7. Notes

- **Public resolver survey (Section V-D):** Requires external servers and a
  delegated DNSSEC domain under your control. See
  [`scripts/public_resolvers/`](scripts/public_resolvers/README.md) for the
  standalone low-rate probing script and usage instructions.
- **Microsoft DNS:** Not included because Windows Server cannot be
  redistributed in the artifact bundle (evaluated in the paper using a
  Windows Server 2025 container via QEMU/KVM).
- **Resolver and zone details:** See
  [`containers/resolver/README.md`](containers/resolver/README.md) for bundled
  versions, zone definitions, local root delegation, and cache settings.
- **Protocol defaults:** By default, the malicious authority sends answers over
  UDP and truncates oversized UDP answers (>1200 bytes) to trigger TCP retry for
  PowerDNS Recursor; `--protocol udp|tcp|both` overrides this behavior.
- **Reference vector table & malformed-DNSKEY case study:**
  `config/attack-vectors.tsv` stores a reference parameter table across
  resolvers, including `boguskeyjam` (Section V-C):
  ```bash
  ./scripts/measure_instructions.sh --vector-table config/attack-vectors.tsv \
      --bind-versions "9.20.2 9.20.12 9.20.22" --cases "uncached boguskeyjam" --run-tag malformed
  ```

## 8. License

See [`LICENSE`](LICENSE) and [`THIRD_PARTY.md`](THIRD_PARTY.md).
