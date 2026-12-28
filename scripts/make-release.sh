#!/usr/bin/env bash
# Package a publishable binary release for the architecture of this machine.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
version=0.6.0
arch="$(uname -m)"
case "$arch" in x86_64|aarch64) ;; *) echo "Unsupported release architecture $arch";exit 1;;esac
cargo build --release --locked --bin rezmir-panel --bin rezmir-agent --bin rezmir-core
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
base="rezmir-$version-linux-$arch"
mkdir -p "$tmp/$base/"{bin,scripts,installer}
for x in rezmir-panel rezmir-agent rezmir-core;do
 [[ "$(target/release/$x --version)" == "$version" ]]
 install -m 0755 "target/release/$x" "$tmp/$base/bin/$x"
done
cp install.sh "$tmp/$base/"
cp installer/* "$tmp/$base/installer/"
cp scripts/{panel-init.sh,gen-certs.sh} "$tmp/$base/scripts/"
cp PHASE6-FA.md PANEL-FA.md "$tmp/$base/"
mkdir -p dist
tar -czf "dist/$base.tar.gz" -C "$tmp" "$base"
(cd dist;sha256sum "$base.tar.gz" > "$base.tar.gz.sha256")
echo "Upload dist/$base.tar.gz and its SHA-256 to a pinned GitHub Release."
