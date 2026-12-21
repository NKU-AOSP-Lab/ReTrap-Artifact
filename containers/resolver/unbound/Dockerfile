# ReTrap artifact — Unbound.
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

RUN apt-get -y update \
    && apt-get -y install --no-install-recommends libexpat1-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY containers/resolver/src/unbound-1.24.0.tar.gz /usr/local/src/
# Unbound's own default is to build with link-time optimization (-flto). The
# LTO link step fails in some container builders ("write jobserver: Bad file
# descriptor"); in that case the build is repeated once without LTO.
RUN cd /usr/local/src && tar xzf unbound-1.24.0.tar.gz && rm unbound-1.24.0.tar.gz \
    && cd unbound-1.24.0 && ./configure --prefix=/usr/local \
    && (make -j"$(nproc)" || { make clean >/dev/null 2>&1 || true; \
         echo "WARNING: the link-time-optimization build failed; rebuilding with --disable-flto"; \
         ./configure --prefix=/usr/local --disable-flto && make -j"$(nproc)"; }) \
    && make install \
    && cd / && rm -rf /usr/local/src/unbound-1.24.0 \
    && groupadd -r unbound && useradd -r -g unbound unbound

COPY containers/resolver/unbound/unbound.conf /usr/local/etc/retrap/unbound.conf
COPY containers/resolver/entrypoint.sh /usr/local/sbin/retrap-resolver
RUN chmod +x /usr/local/sbin/retrap-resolver
CMD ["/usr/local/sbin/retrap-resolver"]
