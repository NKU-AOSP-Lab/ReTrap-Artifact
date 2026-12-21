# Third-party components

The [repository license](LICENSE) is MIT. The
components below are bundled, built, or downloaded while building the images.
They keep their own licenses. Nothing in this file changes those licenses.

## Bundled in the repository

| Component | Version | Used for | License | Source |
|---|---|---|---|---|
| BIND source | 9.20.2, 9.20.12, 9.20.22 | resolver under test (`containers/resolver/`) | MPL-2.0 | https://www.isc.org/downloads/ |
| Go toolchain | 1.24.7 (linux/amd64, linux/arm64) | builds `autotraps`, `xeval` and `benign` (`containers/tools/`) | BSD-3-Clause | https://go.dev/dl/ |
| Unbound | 1.24.0 | resolver under test (`containers/resolver/`) | BSD-3-Clause | https://nlnetlabs.nl/downloads/unbound/ |
| Knot Resolver | 5.7.6 | resolver under test (`containers/resolver/`) | GPL-3.0-or-later | https://knot-resolver.nic.cz/ |
| Knot DNS libraries | 3.4.7 | dependency of Knot Resolver | GPL-3.0-or-later | https://www.knot-dns.cz/ |
| PowerDNS Recursor | 5.1.9 | resolver under test (`containers/resolver/`) | GPL-2.0-or-later | https://www.powerdns.com/ |
| Technitium DNS Server | 14.3.0 | resolver under test (`containers/resolver/`) | GPL-3.0-or-later | https://technitium.com/dns/ |
| `flamegraph.pl`, `stackcollapse-perf.pl` | `41fee1f` | flame graphs of profile runs (`scripts/`) | [CDDL-1.0](scripts/docs/cddl1.txt) | [FlameGraph](https://github.com/brendangregg/FlameGraph/tree/41fee1f99f9276008b7cd112fca19dc3ea84ac32) |

## Pulled or installed while building the images

| Component | Used for | License |
|---|---|---|
| `debian:bookworm` | base image of the tools image | Debian packages under their own licenses (GPL, LGPL, BSD, MIT, Apache-2.0 and others) |
| `mcr.microsoft.com/dotnet/aspnet:9.0` (pinned by digest) | base image of the resolver images (Debian 12) | MIT (.NET runtime), plus the Debian packages of the base image |
| `linux-perf` (Debian) or `linux-tools-common` and `linux-tools-generic` (Ubuntu) | instruction counts and profiles in the resolver image | GPL-2.0-or-later |
| Build tools and libraries (gcc, make, meson, ninja, ragel, Rust, OpenSSL, Boost, Lua, GnuTLS, jemalloc and others) | building the resolvers | their own licenses; not redistributed in the artifact |
