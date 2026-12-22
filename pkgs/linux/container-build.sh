#!/bin/bash
# Builds, checks and packages the Linux binaries inside the build image.
# Mounts: /src (repository, read only), /out, /gomod (module cache), /gocache.
# The tree is exported from the committed HEAD; ALLOW_DIRTY=1 builds the tracked
# files as they are in the working tree.

set -euo pipefail

: "${VERSION:?VERSION is required}"
MAX_GLIBC=${MAX_GLIBC:-2.28}
ARCHS=${ARCHS:-amd64 arm64 armv7}
TAGS=nopgxregisterdefaulttypes,disable_grpc_modules

declare -A GO_ARCH=([amd64]=amd64 [arm64]=arm64 [armv7]=arm)
declare -A GO_ARM=([armv7]=7)
declare -A ZIG_TARGET=([amd64]=x86_64-linux-gnu [arm64]=aarch64-linux-gnu [armv7]=arm-linux-gnueabihf)
# armhf baseline: ARMv7-A, Thumb-2, VFPv3-D16, no NEON
declare -A ZIG_CPU=([armv7]="-mcpu=generic+v7a+vfp3d16+thumb2-neon-d32")
declare -A QEMU=([arm64]="qemu-aarch64 -L /usr/aarch64-linux-gnu" [armv7]="qemu-arm -L /usr/arm-linux-gnueabihf")
declare -A TAR_ARCH=([amd64]=x86_64 [arm64]=arm64 [armv7]=armv7)
declare -A NFPM_ARCH=([amd64]=amd64 [arm64]=arm64 [armv7]=arm7)

export HOME=/tmp GOMODCACHE=/gomod GOCACHE=/gocache GOWORK=off GOPROXY=off \
  GOFLAGS="-mod=readonly -buildvcs=false" \
  ZIG_GLOBAL_CACHE_DIR=/gocache/zig ZIG_LOCAL_CACHE_DIR=/gocache/zig

git config --global --add safe.directory /src
COMMIT=$(git -C /src rev-parse --short=8 HEAD)
BUILD_DATE=$(TZ=UTC git -C /src log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)

WORK=/tmp/work
rm -rf "$WORK" && mkdir -p "$WORK"
if [ -n "${ALLOW_DIRTY:-}" ]; then
  COMMIT="${COMMIT}-dirty"
  git -C /src ls-files -z | tar -C /src --null -T - -cf - | tar -x -C "$WORK"
else
  git -C /src archive --format=tar HEAD | tar -x -C "$WORK"
fi
cd "$WORK"

UPLOAD=/out/upload
rm -rf /out/bin "$UPLOAD"
mkdir -p /out/bin "$UPLOAD"

run_bin() { # arch binary args...
  local arch=$1; shift
  ${QEMU[$arch]:-} "$@"
}

if [[ " $ARCHS " == *" armv7 "* ]]; then
  echo 'double f(const double *a, int n) { double s = 0; for (int i = 0; i < n; i++) s += a[i] * a[i]; return s; }' > /tmp/fpu.c
  zig cc -target "${ZIG_TARGET[armv7]}.${MAX_GLIBC}" ${ZIG_CPU[armv7]} -O2 -c /tmp/fpu.c -o /tmp/fpu.o
  attrs=$(readelf -A /tmp/fpu.o)
  if ! grep -q 'Tag_FP_arch: VFPv3-D16' <<< "$attrs" || grep -q 'Tag_Advanced_SIMD_arch' <<< "$attrs"; then
    echo "zig cc ${ZIG_CPU[armv7]} does not target VFPv3-D16 without NEON" >&2
    exit 1
  fi
fi

echo "==> build ${VERSION} commit ${COMMIT} date ${BUILD_DATE}"
for arch in $ARCHS; do
  start=$(date +%s)
  target="-target ${ZIG_TARGET[$arch]}.${MAX_GLIBC} ${ZIG_CPU[$arch]:-}"
  CGO_ENABLED=1 GOOS=linux GOARCH=${GO_ARCH[$arch]} GOARM=${GO_ARM[$arch]:-} \
    CGO_CFLAGS="-O2 -g -fomit-frame-pointer -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
    CC="zig cc $target" CXX="zig c++ $target" \
    go build -trimpath -tags "$TAGS" \
    -ldflags "-s -w -extldflags=-Wl,--strip-all -X github.com/drakkan/sftpgo/v2/internal/version.commit=${COMMIT} -X github.com/drakkan/sftpgo/v2/internal/version.date=${BUILD_DATE}" \
    -o "/out/bin/$arch/sftpgo"
  echo "    $arch: $(( $(date +%s) - start ))s"
done

echo "==> linkage (max GLIBC_${MAX_GLIBC}) and hardening"
for arch in $ARCHS; do
  bin=/out/bin/$arch/sftpgo
  readelf -l "$bin" | grep -q 'Requesting program interpreter' || { echo "    $bin is static" >&2; exit 1; }
  need=$(readelf -V "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
  if [ "$(printf '%s\n%s\n' "$need" "$MAX_GLIBC" | sort -V | tail -1)" != "$MAX_GLIBC" ]; then
    echo "    $bin requires GLIBC_$need" >&2
    exit 1
  fi
  syms=$(readelf -W --dyn-syms "$bin")
  grep -qE ' __[a-z0-9]+_chk@' <<< "$syms" || { echo "    $bin has no fortified calls" >&2; exit 1; }
  # on armv7 the stack protector symbols come from zig's compiler_rt, not from glibc
  if [ "$arch" != armv7 ]; then
    grep -q ' __stack_chk_fail@' <<< "$syms" || { echo "    $bin has no stack protector" >&2; exit 1; }
  fi
  echo "    $arch: GLIBC_$need"
done

echo "==> smoke tests"
for arch in $ARCHS; do
  run_bin "$arch" "/out/bin/$arch/sftpgo" -v >/dev/null
  db=$(mktemp -d)
  if ! out=$(run_bin "$arch" "/out/bin/$arch/sftpgo" initprovider --config-dir "$db" 2>&1) ||
    [ ! -s "$db/sftpgo.db" ]; then
    echo "$out" >&2
    echo "    $arch initprovider failed" >&2
    exit 1
  fi
  rm -rf "$db"
  echo "    $arch ok"
done

echo "==> completion, man pages and SQLite database"
GEN_ARCH=${ARCHS%% *}
GEN_BIN=/out/bin/$GEN_ARCH/sftpgo
mkdir -p output/bash_completion output/zsh_completion output/sqlite
run_bin "$GEN_ARCH" "$GEN_BIN" gen completion bash > output/bash_completion/sftpgo
run_bin "$GEN_ARCH" "$GEN_BIN" gen completion zsh > output/zsh_completion/_sftpgo
run_bin "$GEN_ARCH" "$GEN_BIN" gen man -d output/man/man1 >/dev/null
gzip -n output/man/man1/*
run_bin "$GEN_ARCH" "$GEN_BIN" initprovider --config-dir output/sqlite >/dev/null 2>&1
rm -f output/sqlite/sftpgo.db-*

echo "==> archives"
TAR="tar --sort=name --owner=0 --group=0 --numeric-owner -cJf"
for arch in $ARCHS; do
  dir=/tmp/archive/$arch
  rm -rf "$dir" && mkdir -p "$dir/init"
  printf 'For documentation please take a look here:\n\nhttps://github.com/drakkan/sftpgo/blob/%s/README.md\n' "$VERSION" > "$dir/README.txt"
  cp -r LICENSE NOTICE sftpgo.json templates static openapi \
    output/bash_completion output/zsh_completion output/man output/sqlite "$dir/"
  cp init/sftpgo.service "$dir/init/"
  install -m 755 "/out/bin/$arch/sftpgo" "$dir/sftpgo"
  (cd "$dir" && $TAR "$UPLOAD/sftpgo_${VERSION}_linux_${TAR_ARCH[$arch]}.tar.xz" *)
done
if [[ " $ARCHS " == *" amd64 "* ]]; then
  dir=/tmp/archive/bundle
  rm -rf "$dir" && cp -r /tmp/archive/amd64 "$dir"
  for arch in $ARCHS; do
    [ "$arch" = amd64 ] && continue
    install -D -m 755 "/out/bin/$arch/sftpgo" "$dir/${TAR_ARCH[$arch]}/sftpgo"
  done
  (cd "$dir" && $TAR "$UPLOAD/sftpgo_${VERSION}_linux_bundle.tar.xz" *)
fi

echo "==> packages"
for arch in $ARCHS; do
  install -m 755 "/out/bin/$arch/sftpgo" sftpgo
  (cd pkgs && rm -rf dist && NFPM=/usr/local/bin/nfpm NFPM_ARCH=${NFPM_ARCH[$arch]} \
    SFTPGO_VERSION=$VERSION ./build.sh >/dev/null)
  cp pkgs/dist/deb/*.deb pkgs/dist/rpm/*.rpm "$UPLOAD/"
  rm -f sftpgo
done

echo "==> done"
ls -1 "$UPLOAD"
