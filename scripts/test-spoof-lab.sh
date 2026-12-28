#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
cargo build --release --locked
cargo test --release --locked --bin rezmir-spoof-bridge
python3 tests/rust_bridge_config.py target/release/rezmir-spoof-bridge
python3 tests/spoof_profiles.py
for profile in double entry-only exit-only normal; do
  REZMIR_SPOOF_PROFILE="$profile" python3 tests/spoof_raw_lab.py target/release/rezmir-core
done
REZMIR_DENY_RAW=1 REZMIR_MODE=reverse REZMIR_PROTO=tcp python3 tests/spoof_raw_lab.py target/release/rezmir-core

REZMIR_SPOOF_PROFILE=double REZMIR_MODE=reverse REZMIR_PROTO=tcp REZMIR_DROP_EVERY=20 REZMIR_CONCURRENT=1 REZMIR_TEST_PAYLOAD=131072 REZMIR_TEST_FALLBACK=0 python3 tests/spoof_raw_lab.py target/release/rezmir-core
