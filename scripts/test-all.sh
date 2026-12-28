#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
cargo build --release --locked
for proto in tcp tcpmux ws wss quic kcp; do
  python3 tests/transports.py "$proto" target/release/rezmir-core
done

python3 tests/smart.py target/release/rezmir-core
python3 tests/smart_validation.py target/release/rezmir-core
python3 tests/external_config.py
REZMIR_PRIMARY=paqet python3 tests/smart.py target/release/rezmir-core
REZMIR_PRIMARY=provider_relay REZMIR_MODE=reverse REZMIR_PROTO=tcp python3 tests/smart.py target/release/rezmir-core
