#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
cargo build --release --locked
printf 'Built %s\n' "$PWD/target/release/rezmir-core" "$PWD/target/release/rezmir-spoof-bridge" "$PWD/target/release/rezmir-panel" "$PWD/target/release/rezmir-agent"
