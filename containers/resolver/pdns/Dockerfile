# ReTrap artifact — PowerDNS Recursor. Autotools build; the settings layer
# contains a small Rust crate, so cargo comes from a pinned rustup toolchain.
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
        libssl-dev libboost-dev libboost-context-dev liblua5.3-dev ragel \
    && rm -rf /var/lib/apt/lists/*

ENV CARGO_HOME=/opt/cargo \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:$PATH

COPY containers/resolver/src/pdns-recursor-5.1.9.tar.bz2 /usr/local/src/
RUN cd /usr/local/src && tar xjf pdns-recursor-5.1.9.tar.bz2 && rm pdns-recursor-5.1.9.tar.bz2

# The Rust toolchain is installed and removed in the same step, so that it
# does not stay in the image as a layer of its own. settings/rust is built by
# a serial make first: when this image is built for linux/amd64 on an arm64
# host (x86-64 emulation), a parallel make fails to run the `cp` that follows
# the cargo build in that directory (exit status 127).
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain 1.90.0 \
    && cd /usr/local/src/pdns-recursor-5.1.9 \
    && ./configure --prefix=/usr/local \
         --without-libsodium --without-libcap --without-libcurl \
         --disable-dnstap --disable-nod --without-net-snmp \
    && make -j1 -C settings/rust \
    && make -j"$(nproc)" && make install \
    && cd / && rm -rf /usr/local/src/pdns-recursor-5.1.9 /opt/cargo /opt/rustup \
    && mkdir -p /var/run/pdns-recursor

COPY containers/resolver/pdns/recursor.conf /usr/local/etc/retrap/recursor.conf
COPY src/trust-anchor/test.key /usr/local/etc/retrap/test.key
COPY containers/resolver/entrypoint.sh /usr/local/sbin/retrap-resolver
RUN chmod +x /usr/local/sbin/retrap-resolver
CMD ["/usr/local/sbin/retrap-resolver"]
