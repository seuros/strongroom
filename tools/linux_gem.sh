#!/bin/sh
# Builds and smoke-tests a Linux platform gem in the release image, locally,
# before a release does it in CI. Apple silicon builds aarch64 natively;
# x86_64 runs under emulation (slow). Toolchain, registry and target live in
# per-platform volumes, so reruns are incremental.
#   sh tools/linux_gem.sh [aarch64-linux-gnu|x86_64-linux-gnu]
# CONTAINER_ENGINE=podman to use podman.
set -eu
platform="${1:-aarch64-linux-gnu}"
case "$platform" in
  aarch64-linux-gnu) arch=linux/arm64 ;;
  x86_64-linux-gnu) arch=linux/amd64 ;;
  *) echo "unsupported platform: $platform" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
version="$(cat version.txt)"
exec "${CONTAINER_ENGINE:-docker}" run --rm --platform "$arch" \
  -v "$PWD:/src" -w /src \
  -v "strongroom-$platform-cargo:/root/.cargo" \
  -v "strongroom-$platform-rustup:/root/.rustup" \
  -v "strongroom-$platform-target:/target" \
  -e CARGO_TARGET_DIR=/target \
  ruby:4.0-trixie sh -euc "
    sh tools/build_native_gem.sh $platform
    # A fresh shell: the gem must run without the Rust toolchain on PATH.
    sh tools/smoke_gem.sh gems/strongroomd/pkg/strongroomd-$version-$platform.gem
  "
