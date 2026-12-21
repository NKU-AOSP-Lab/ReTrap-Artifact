# Resolver Images

| Directory | Image | Resolver | Version |
|---|---|---|---|
| `bind/` | `retrap-bind` | BIND | 9.20.2, 9.20.12, 9.20.22 |
| `unbound/` | `retrap-unbound` | Unbound | 1.24.0 |
| `knot/` | `retrap-knot` | Knot Resolver (Knot DNS 3.4.7) | 5.7.6 |
| `pdns/` | `retrap-pdns` | PowerDNS Recursor | 5.1.9 |
| `technitium/` | `retrap-technitium` | Technitium DNS Server | 14.3.0 |

BIND 9.20.12 is the default resolver for probing, service-impact, and
instruction-count runs, while CPU profiling compares BIND 9.20.2 against
9.20.22. The remaining images provide the cross-resolver versions evaluated in
Table I of the paper.

The bundled [source archives](src/) correspond to these images. At runtime,
`/run/retrap-version` records the active resolver release.

## Zones

| Zone | Served by | Signed with | Used for |
|---|---|---|---|
| `test` | malicious authority (`10.10.1.4`) | `src/trust-anchor/test.key` | attack vectors and DNSSEC-flood baseline |
| `trap` | malicious authority (`10.10.1.4`) | `src/trust-anchor/test.key` | Knot Resolver evaluation (`test` is reserved by Knot) |
| `txt` | malicious authority (`10.10.1.4`) | unsigned | plain query-flood baseline |
| `benign` | benign authority (`10.10.4.2`) | `src/benign/keys/ksk` | benign client DNSSEC-validating scenario (Fig. 7b) |
| `nodnssec` | benign authority (`10.10.4.2`) | unsigned | benign client default and cached scenarios |

BIND, Unbound, and PowerDNS Recursor use direct zone configurations.
Knot Resolver and Technitium resolve through the optional local signed root
authority (`10.10.5.2`), which delegates all five zones: Technitium does not
support a non-root trust anchor, and configuring one in Knot Resolver is
complex.

### Ordinary lookups

During setup, ordinary `A` queries return `10.10.4.2` for `nodnssec.` and
`benign.` (benign authority), and `10.10.1.4` for `test.` or `trap.` (malicious
authority). When DNSSEC records are requested (`DO=1`, `AD=1`), signed-zone
responses include an `RRSIG` and set the Authenticated Data (`AD`) flag
according to each resolver's configured trust anchors
([RFC 6840, Section 5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8)):

| Resolver configuration | [Setup options](../../README.md#validation-checks) | `AD` on `benign.` | `AD` on `test.` / `trap.` | `AD` on `nodnssec.` |
|---|---|---|---|---|
| BIND | Default | Set | Set (`test.`) | Clear |
| Knot Resolver | `--root --malicious-zone trap` | Set | Set (`trap.`) | Clear |
| Technitium | `--root` | Set | Set (`test.`) | Clear |
| Unbound, PowerDNS Recursor | `--allow-no-ad` | Clear | Set (`test.`) | Clear |

Technitium performs a brief internal restart during initial configuration; the
setup script retries automatically until the resolver is ready.

## Configuration notes

- **Zone names.** Knot Resolver reserves `.test`, so its evaluation uses the
  `trap.` zone signed with the same key.
- **Unsigned zones.** Resolvers configured without a local root explicitly
  exclude unsigned local zones (`nodnssec.`, `txt.`) from DNSSEC validation, as
  there is no signed parent zone to prove the absence of a `DS` record.
- **Cache settings.** PowerDNS Recursor disables the packet cache and starts
  with an empty record cache; Knot Resolver uses a 100 MB cache.

## Build dependencies

Resolver images build on Debian 12 with the ASP.NET Core 9 runtime base image.
See [`THIRD_PARTY.md`](../../THIRD_PARTY.md) for bundled sources, build
dependencies, and component licenses.

[Back to the artifact overview](../../README.md)
