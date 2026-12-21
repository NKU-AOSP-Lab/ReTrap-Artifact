# ReTrap artifact — Knot Resolver, built against the bundled Knot DNS libraries.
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
        libssl-dev libuv1-dev libluajit-5.1-dev luajit libjemalloc-dev liblmdb-dev \
        libnghttp2-dev libgnutls28-dev meson ninja-build \
    && rm -rf /var/lib/apt/lists/*

# -Dkeyfile_default: the resolver's built-in trust-anchor file. kresd loads it
#   unconditionally at start-up and it must contain exactly one anchor, so it
#   is pointed at the KSK of the testbed's own root zone (root.key); there is
#   no root trust anchor of the Internet in this image.
COPY containers/resolver/src/knot-3.4.7.tar.xz containers/resolver/src/knot-resolver-5.7.6.tar.xz /usr/local/src/
RUN cd /usr/local/src && tar xf knot-3.4.7.tar.xz && rm knot-3.4.7.tar.xz && cd knot-3.4.7 \
    && ./configure --prefix=/usr/local --disable-static \
        --disable-daemon --disable-modules --disable-utilities --disable-documentation \
        --enable-systemd=no --enable-dbus=no --enable-xdp=no --enable-quic=no \
        --enable-maxminddb=no --enable-cap-ng=no \
    && make -C src -j"$(nproc)" && make -C src install && ldconfig \
    && cd /usr/local/src && tar xf knot-resolver-5.7.6.tar.xz && rm knot-resolver-5.7.6.tar.xz \
    && cd knot-resolver-5.7.6 \
    && meson setup build --prefix=/usr/local \
        -Dkeyfile_default=/usr/local/etc/knot-resolver/root.key \
        -Dinstall_root_keys=disabled -Dmalloc=jemalloc \
        -Dunit_tests=disabled -Dconfig_tests=disabled \
    && meson compile -C build -j "$(nproc)" && meson install -C build && ldconfig \
    && cd / && rm -rf /usr/local/src/knot-3.4.7 /usr/local/src/knot-resolver-5.7.6 \
    && mkdir -p /usr/local/etc/knot-resolver /var/cache/knot-resolver

COPY containers/resolver/knot/kresd.conf /usr/local/etc/retrap/kresd.conf
COPY containers/resolver/knot/root.key containers/resolver/knot/named.root /usr/local/etc/knot-resolver/
COPY containers/resolver/entrypoint.sh /usr/local/sbin/retrap-resolver
RUN chmod +x /usr/local/sbin/retrap-resolver
CMD ["/usr/local/sbin/retrap-resolver"]
