# ReTrap artifact — testbed tools.
#
# Builds the three Go programs of the testbed from src/:
#
#   autotraps   malicious authoritative nameserver: the six ReTrap vectors and
#               the KeyTrap-style baselines
#   xeval       query generator that records per-second loss and delay
#   benign      the testbed's own authority: the benign zones `nodnssec`
#               (unsigned) and `benign` (signed), and the signed root zone
#               used for Technitium (--role root)
#
# The image is shared by the client, the attacker, the malicious authority,
# the second malicious server, the benign authority and the root authority.
# The Go sources are compiled here, so nothing is compiled or downloaded
# while an experiment runs. The key material is mounted at run time from
# src/ (/usr/local/retrap), not baked into the image.
#
# The Go toolchains for linux/amd64 and linux/arm64 are bundled; TARGETARCH
# (set by the builder) selects the one matching the image being built.
FROM debian:bookworm

ARG TARGETARCH=amd64

RUN apt-get -y update \
    && apt-get -y install --no-install-recommends \
        iptables iproute2 dnsutils ca-certificates procps \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY containers/tools/go1.24.7.linux-${TARGETARCH}.tar.gz /tmp/go.tar.gz
COPY src /usr/local/src/retrap
# The toolchain and the sources are removed again in the same step, so that
# only the three programs stay in the image.
RUN tar -C /usr/local -xzf /tmp/go.tar.gz && rm /tmp/go.tar.gz \
    && export PATH="/usr/local/go/bin:$PATH" GOTOOLCHAIN=local GOPROXY=off \
    && cd /usr/local/src/retrap \
    && go build -o /usr/local/bin/autotraps ./autotraps \
    && go build -o /usr/local/bin/xeval ./xeval \
    && go build -o /usr/local/bin/benign ./benign \
    && cd / && rm -rf /usr/local/src/retrap /usr/local/go

CMD ["tail", "-f", "/dev/null"]
