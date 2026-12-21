# ReTrap artifact — BIND. Three releases, each installed under its own prefix.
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
    && apt-get -y install --no-install-recommends \
        libssl-dev libperl-dev libcap-dev libuv1-dev liburcu-dev \
    && rm -rf /var/lib/apt/lists/*

COPY containers/resolver/src/bind-9.20.2.tar.xz containers/resolver/src/bind-9.20.12.tar.xz containers/resolver/src/bind-9.20.22.tar.xz /usr/local/src/
RUN set -eu; for v in 9.20.2 9.20.12 9.20.22; do \
        cd /usr/local/src && tar xf "bind-$v.tar.xz" && rm "bind-$v.tar.xz" && cd "bind-$v" && \
        ./configure --prefix="/opt/bind-$v" --disable-doh && \
        make -j"$(nproc)" && make install && \
        cd / && rm -rf "/usr/local/src/bind-$v"; \
    done

COPY containers/resolver/bind/named.conf /usr/local/etc/retrap/named.conf
COPY containers/resolver/entrypoint.sh /usr/local/sbin/retrap-resolver
RUN chmod +x /usr/local/sbin/retrap-resolver
CMD ["/usr/local/sbin/retrap-resolver"]
