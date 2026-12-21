# ReTrap artifact — Technitium DNS Server, a portable build that runs on the
# .NET runtime of the base image. It reaches every zone through the testbed's
# signed root zone, so it is started together with the root authority.
FROM mcr.microsoft.com/dotnet/aspnet:9.0@sha256:22db800f670f4c21327f463df2a0bc8f0947b44f58c13e582ab4ed7e34310f3e

COPY containers/resolver/install-perf.sh /tmp/
# Common to all five resolver images: compiler, the tools the entrypoint and
# the scripts need, and perf.
RUN apt-get -y update \
    && apt-get -y install --no-install-recommends \
        build-essential pkg-config ca-certificates curl xz-utils bzip2 \
        iptables procps bind9utils dnsutils \
    && sh /tmp/install-perf.sh \
    && rm -rf /var/lib/apt/lists/*

COPY containers/resolver/src/DnsServerPortable.tar.gz /tmp/
RUN mkdir -p /usr/local/technitium/dns \
    && tar -xzf /tmp/DnsServerPortable.tar.gz -C /usr/local/technitium/dns \
    && rm /tmp/DnsServerPortable.tar.gz \
    && echo "14.3.0" > /etc/retrap-version

COPY containers/resolver/technitium/start.sh /usr/local/technitium/start.sh
COPY containers/resolver/technitium/named.root containers/resolver/technitium/root-anchors.xml /usr/local/technitium/dns/
COPY containers/resolver/entrypoint.sh /usr/local/sbin/retrap-resolver
RUN chmod +x /usr/local/technitium/start.sh /usr/local/sbin/retrap-resolver
CMD ["/usr/local/sbin/retrap-resolver"]
