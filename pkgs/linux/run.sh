#!/bin/bash
# Builds the Linux archives and packages in the build image, on a workstation or
# in CI. Modules are downloaded and verified on the host, in a module cache used
# only by this script, so the container needs no network access.
#
#   VERSION   release version (vX.Y.Z), default: next patch version -dev.N
#   OUT       output directory, default: dist-linux
#   ARCHS     architectures, default: amd64 arm64 armv7

set -euo pipefail

ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$ROOT"

if [ -z "${VERSION:-}" ]; then
  LATEST_TAG=$(git describe --tags "$(git rev-list --tags --max-count=1)")
  NUM_COMMITS_FROM_TAG=$(git rev-list "${LATEST_TAG}.." --count)
  VERSION=$(echo "${LATEST_TAG}" | awk -F. -v OFS=. '{$NF+=1;print}')-dev.${NUM_COMMITS_FROM_TAG}
fi
OUT=${OUT:-$ROOT/dist-linux}
CACHE_DIR=${LINUX_BUILD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/sftpgo-linux-build}

if [ -n "$(git status --porcelain --untracked-files=no)" ] && [ -z "${ALLOW_DIRTY:-}" ]; then
  echo "the working tree has uncommitted changes (ALLOW_DIRTY=1 builds them)" >&2
  exit 1
fi

export GOWORK=off GOMODCACHE=$CACHE_DIR/mod
go mod download
go mod verify

IMAGE=sftpgo-linux-build:$(sha256sum pkgs/linux/Dockerfile | cut -c1-12)
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" pkgs/linux
fi

mkdir -p "$OUT" "$CACHE_DIR/build"

docker run --rm --network none --user "$(id -u):$(id -g)" \
  -e VERSION="$VERSION" -e ARCHS="${ARCHS:-amd64 arm64 armv7}" -e ALLOW_DIRTY="${ALLOW_DIRTY:-}" \
  -v "$ROOT:/src:ro" -v "$GOMODCACHE:/gomod:ro" -v "$CACHE_DIR/build:/gocache" -v "$OUT:/out" \
  "$IMAGE" bash /src/pkgs/linux/container-build.sh
