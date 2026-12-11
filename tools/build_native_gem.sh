#!/bin/sh
# Builds the platform gem for one Linux platform inside a ruby:4.0 image, e.g.
#   docker run --rm -v "$PWD:/src" -w /src ruby:4.0-trixie sh tools/build_native_gem.sh x86_64-linux-gnu
set -eu
platform="$1"
upkg_setup="https://raw.githubusercontent.com/seuros/setup-upkg/master/setup.sh"

# setup.sh resolves the release with GITHUB_API_TOKEN when set; empty RUNNER_TEMP links upkg into /usr/local/bin.
if ! command -v upkg >/dev/null 2>&1; then
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o /tmp/setup-upkg.sh "$upkg_setup"
  else
    wget -qO /tmp/setup-upkg.sh "$upkg_setup"
  fi
  RUNNER_TEMP='' INPUT_UPDATE=true sh /tmp/setup-upkg.sh
fi

# A C toolchain links the binaries and builds the few C build scripts; libclang
# serves rama-dns, which binds the glibc resolver (res_nsearch) with bindgen;
# cmake builds aws-lc-sys, the TLS provider.
if [ -f /etc/alpine-release ]; then
  upkg install build-base clang-dev cmake curl
else
  upkg install build-essential libclang-dev cmake curl
fi

curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99
. "$HOME/.cargo/env"

gem install rake --no-document
cd gems/strongroomd
rake "gem:native[$platform]"
