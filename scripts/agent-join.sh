#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $EUID -eq 0 ]] || { echo 'Run with sudo; join code on stdin.' >&2; exit 1; }
command -v systemctl >/dev/null
for f in rezmir-agent rezmir-core; do [[ -x target/release/$f ]] || { echo "Build the release first: ./scripts/build.sh" >&2; exit 1; }; done
[[ ! -e /var/lib/rezmir-agent/agent.json ]] || { echo 'Already enrolled; refusing overwrite.' >&2; exit 1; }
id rezmir-agent >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/rezmir-agent --shell /usr/sbin/nologin rezmir-agent
install -d -m 0700 -o rezmir-agent -g rezmir-agent /var/lib/rezmir-agent
install -d -m 0750 -o root -g rezmir-agent /etc/rezmir-agent/tls
install -m 0755 target/release/rezmir-agent target/release/rezmir-core /usr/local/bin/
runuser -u rezmir-agent -- /usr/local/bin/rezmir-agent join /var/lib/rezmir-agent
install -m 0644 systemd/rezmir-agent.service /etc/systemd/system/rezmir-agent.service
systemctl daemon-reload
systemctl enable --now rezmir-agent.service
echo 'Enrollment and agent service complete. Provision data-plane TLS before enabling tunnels.'
