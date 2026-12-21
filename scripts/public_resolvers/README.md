# Public Resolver Validation-Bound Survey (Section V-D)

This directory contains the standalone measurement script for the public DNS
resolver survey in Section V-D of the paper. Unlike the main testbed
experiments, which run inside an isolated Docker network, reproducing the
public resolver survey requires external Internet infrastructure under the
operator's control.

## Ethical and safety constraints

- **Own domain only.** Point probes exclusively at a registered domain whose
  DNSSEC delegation (`DS` record) you control.
- **Low-rate probing only.** `probe_public_resolvers.py` enforces a minimum
  interval of `1.0 s` between queries per resolver (at most 1 QPS), matching
  Section V-D, and stops once each binary search converges.
- **No load testing against third-party services.** Never run high-volume
  attack scripts (`scripts/run_poc.sh`, `xeval`) against public or
  unauthorized resolvers.

## Prerequisites

1. A registered domain with valid DNSSEC delegation (`DS` record at the
   parent TLD) pointing to an authoritative server you operate.
2. An instance of the experimental authoritative server (`src/autotraps/`)
   deployed on that public server, configured with your delegated domain and
   `KeyTag`-colliding keys (see `src/tools/keygenerator/`).
   - Note: In the local Docker testbed, `autotraps` parses the parameter label
     immediately below a single-label TLD (`.test`). When deploying under a
     multi-label public domain (such as `example.net`), configure the
     authoritative server to parse the parameter label directly below your
     delegated zone name.
3. Python 3.8 or later (standard library only; no external packages needed).

## Usage

Preview the target list and parameter-encoded probe queries without sending
any network packets:

```bash
python3 scripts/public_resolvers/probe_public_resolvers.py \
    --resolvers scripts/public_resolvers/resolvers.example.csv \
    --domain <your-delegated-domain> \
    --dry-run
```

Probe a single resolver or a CSV list of resolvers (copy and populate
`resolvers.example.csv` with your intended targets):

```bash
python3 scripts/public_resolvers/probe_public_resolvers.py \
    --resolvers my_resolvers.csv \
    --domain <your-delegated-domain> \
    --period 1 \
    --out data/public_resolver_bounds.csv
```

### Main options

| Option | Default | Description |
|---|---|---|
| `--resolver IP[:PORT]` | — | Single target resolver address (mutually exclusive with `--resolvers`) |
| `--resolvers CSV` | — | CSV file with `Vendor,IP[:PORT]` rows (see `resolvers.example.csv`) |
| `--domain DOMAIN` | required | Your DNSSEC-delegated domain served by `autotraps` |
| `--params LIST` | `all` | Comma-separated subset of the 13 axes (`ksk,zsk,ds,sig,rrnum,rrsize,nsec,keytag,dstag,sigtag,cname,referral,delegation`) |
| `--period SECONDS` | `1.0` | Inter-query delay per resolver (minimum enforced: `1.0` s) |
| `--max-errors N` | `5` | Consecutive failures/timeouts before lowering the binary-search upper bound |
| `--timeout SECONDS` | `30.0` | Per-query UDP/TCP timeout |
| `--unique-labels` | off | Append a step counter to `--subdomain` to avoid intermediate cache hits |
| `--out PATH` | `public_resolver_bounds.csv` | Destination CSV recording one row per resolver |
| `--dry-run` | off | Validate arguments and print sample queries without sending traffic |

## Output format

The output CSV records `Vendor`, `IP`, and the largest observed viable bound
for each probed parameter (one column per parameter, uppercase). Values below
the parameter's lower bound indicate that no tested setting succeeded.
