# Linux release build image: zig links the cgo code against glibc 2.28 for every
# architecture, so the binaries run on EL8 and newer. qemu-user and the cross C
# libraries run the smoke tests of the other architectures.

FROM debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c

ARG GO_VERSION=1.27.5
ARG GO_SHA256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
ARG ZIG_VERSION=0.17.1
ARG ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ARG NFPM_VERSION=2.49.2
ARG NFPM_SHA256=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      binutils ca-certificates curl git xz-utils \
      qemu-user libc6-arm64-cross libc6-armhf-cross \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/go.tgz https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz \
 && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
 && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz

RUN curl -fsSL -o /tmp/zig.txz https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz \
 && echo "${ZIG_SHA256}  /tmp/zig.txz" | sha256sum -c - \
 && mkdir /usr/local/zig && tar -C /usr/local/zig --strip-components=1 -xJf /tmp/zig.txz && rm /tmp/zig.txz

RUN curl -fsSL -o /tmp/nfpm.tgz https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz \
 && echo "${NFPM_SHA256}  /tmp/nfpm.tgz" | sha256sum -c - \
 && tar -C /usr/local/bin -xzf /tmp/nfpm.tgz nfpm && rm /tmp/nfpm.tgz

ENV PATH=/usr/local/go/bin:/usr/local/zig:$PATH \
    GOTOOLCHAIN=local
