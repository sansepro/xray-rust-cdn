#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset XRAY_RELEASE_VERSION
if (( $# )); then
    if [[ $# != 1 || ! $1 =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo 'Expected a version tag like v1.2.3' >&2
        exit 2
    fi
    export XRAY_RELEASE_VERSION="${1#v}"
fi
target=x86_64-unknown-linux-musl
cargo build --release --locked --target "$target"
mkdir -p dist
install -m 755 "${CARGO_TARGET_DIR:-target}/$target/release/xray" dist/xray
cd dist
file xray | grep -E 'x86-64.*(statically linked|static-pie linked)'
version=$(./xray version)
echo "$version"
if (( $# )); then
    [[ "$version" == "Xray $XRAY_RELEASE_VERSION "* ]]
fi
sha256sum xray > SHA256SUMS
sha256sum --check SHA256SUMS
