#!/usr/bin/env bash
# Local installation from verified source / a verified release archive.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
BASE=/opt/rezmir
VERSION=0.7.0
usage(){
 cat <<'HELP'
Rezmir 0.6 — Linux/systemd
  bash install.sh panel ADVERTISE_IP:PORT LISTEN_IP:PORT TLS_NAME
  bash install.sh agent                    # paste private join code on stdin when asked
  bash install.sh upgrade                  # from a newer verified Rezmir directory
  bash install.sh rollback                 # previous installed release, no data reset
  bash install.sh status
  bash install.sh check                    # check packaged/compiled binaries (no root)
Run as a normal sudo-enabled user; verified source builds with Cargo if bin/ is absent.
Prerequisites: Linux systemd, python3, openssl, curl, sudo, Rust >= project minimum (source only).
No firewall changes, remote shell download, or secret logging. Install PKI for the data plane separately.
HELP
}
mode="${1:-help}"
case "$mode" in help|-h|--help) usage; exit 0;; panel) [[ $# == 4 ]]||{ usage;exit 2; };; agent|upgrade|rollback|status|check) [[ $# == 1 ]]||{ usage;exit 2; };; *) usage;exit 2;; esac
for cmd in python3 openssl sha256sum; do command -v "$cmd" >/dev/null||{ echo "Missing prerequisite: $cmd" >&2;exit 1; };done
bin_dir="$ROOT/bin"
if [[ "$mode" =~ ^(panel|agent|upgrade|check)$ ]]; then
  if [[ ! -x "$bin_dir/rezmir-panel" || ! -x "$bin_dir/rezmir-agent" || ! -x "$bin_dir/rezmir-core" ]]; then
    bin_dir="$ROOT/target/release"
    if [[ ! -x "$bin_dir/rezmir-panel" || ! -x "$bin_dir/rezmir-agent" || ! -x "$bin_dir/rezmir-core" ]] ||
       [[ "$("$bin_dir/rezmir-panel" --version 2>/dev/null || true)" != "$VERSION" ]]; then
      command -v cargo >/dev/null||{ echo 'Rust/Cargo required for source install; use a verified binary release.' >&2;exit 1; }
      echo 'Building pinned Rust dependencies (may require Internet and build resources)...'
      (cd "$ROOT"; CARGO_TARGET_DIR="$ROOT/target" cargo build --release --locked --bin rezmir-panel --bin rezmir-agent --bin rezmir-core)
    fi
  fi
  for x in rezmir-panel rezmir-agent rezmir-core; do
    [[ "$("$bin_dir/$x" --version)" == "$VERSION" ]] || { echo "Invalid version or incompatible binary: $x" >&2;exit 1; }
  done
fi
if [[ "$mode" == check ]];then echo "PASS: three release binaries report $VERSION";exit 0;fi
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]||{ echo 'This installer requires a running systemd host.' >&2;exit 1; }
command -v curl >/dev/null||{ echo 'Install curl first (Telegram transport and release downloads).' >&2;exit 1; }
if (( EUID != 0 ));then exec sudo -- bash "$ROOT/install.sh" "$@";fi
source "$ROOT/installer/release.sh"
install -d -m 0755 "$BASE" "$BASE/releases"
exec 9>/run/lock/rezmir-install.lock
flock -n 9 || { echo "Another Rezmir installer is running." >&2;exit 1; }
stage_release(){
 local digest label tmp
 digest="$(cd "$bin_dir";sha256sum rezmir-panel rezmir-agent rezmir-core|sha256sum|cut -c1-16)"
 label="releases/$VERSION-$digest"
 if [[ ! -d "$BASE/$label" ]]; then
   tmp="$(mktemp -d "$BASE/releases/.stage.XXXXXXXX")"
   for x in rezmir-panel rezmir-agent rezmir-core;do install -m 0755 "$bin_dir/$x" "$tmp/$x";done
   chmod 0755 "$tmp";mv -T "$tmp" "$BASE/$label"
 fi
 # Validate any existing release directory rather than replacing it.
 for x in rezmir-panel rezmir-agent rezmir-core;do cmp -s "$bin_dir/$x" "$BASE/$label/$x"||{ echo 'Release identity mismatch' >&2;return 1; };done
 printf '%s\n' "$label"
}
managed(){
 [[ -f "/etc/systemd/system/rezmir-$1.service" ]]&&grep -qF '/opt/rezmir/current/' "/etc/systemd/system/rezmir-$1.service"
}
restart_check(){
 local v role attempt ok=0
 v="$("$BASE/current/rezmir-panel" --version)"||return 1
 for role in panel agent; do
   if managed "$role";then systemctl restart "rezmir-$role.service"||return 1;fi
 done
 if managed panel;then
   for attempt in {1..15};do
     if python3 "$ROOT/installer/check-panel.py" /etc/rezmir-panel/panel.json "$v" >/dev/null 2>&1;then ok=1;break;fi
     sleep 1
   done
   [[ "$ok" == 1 ]]||return 1
 fi
 if managed agent;then sleep 2;systemctl is-active --quiet rezmir-agent.service||return 1;fi
}
ensure_user(){
 local name=$1
 id "$name" >/dev/null 2>&1||useradd --system --user-group --home-dir "/var/lib/$name" --shell /usr/sbin/nologin "$name"
}
case "$mode" in
 status)
  if release_target "$BASE" current;then "$BASE/current/rezmir-panel" --version;else echo 'No managed release';fi
  for r in panel agent;do if managed "$r";then systemctl --no-pager status "rezmir-$r.service"||true;fi;done
  exit 0;;
 rollback)
  managed panel||managed agent||{ echo "No managed service";exit 1; }
  old="$(release_target "$BASE" previous)"||{ echo 'No previous release';exit 1; }
  release_activate "$BASE" "$old" restart_check || { echo 'Rollback failed; check systemd logs.' >&2;exit 1; }
  echo 'Previous release active (configuration unchanged).';exit 0;;
 upgrade)
  managed panel||managed agent||{ echo "No managed service; install first." >&2;exit 1; }
  release_target "$BASE" current >/dev/null||exit 1
  next="$(stage_release)"
  release_activate "$BASE" "$next" restart_check||{ echo 'Upgrade failed; previous release restoration attempted; check systemd.' >&2;exit 1; }
  echo "Upgrade OK: $VERSION";exit 0;;
esac
# Fresh installation refuses to overwrite an existing legacy or managed role.
[[ ! -e "/etc/systemd/system/rezmir-$mode.service" ]]||{ echo 'Role already installed. Use upgrade for a managed install, or migrate legacy installation manually.' >&2;exit 1; }
if [[ "$mode" == panel ]];then
 [[ ! -e /etc/rezmir-panel && ! -e /var/lib/rezmir-panel ]]||{ echo 'Existing panel configuration/state; refusing overwrite.' >&2;exit 1; }
else
 [[ ! -e /var/lib/rezmir-agent/agent.json && ! -e /var/lib/rezmir-agent/revoked ]]||{ echo 'Existing agent enrollment; refusing overwrite.' >&2;exit 1; }
fi
next="$(stage_release)"
old="$(release_target "$BASE" current)"||old=''
if [[ -n "$old" && "$old" != "$next" ]];then echo 'Another version already installed; upgrade it first.' >&2;exit 1;fi
release_link "$BASE" current "$next"
if [[ "$mode" == panel ]];then
 ensure_user rezmir-panel
 "$ROOT/scripts/panel-init.sh" /etc/rezmir-panel "$2" "$3" "$4"
 install -d -m 0700 -o rezmir-panel -g rezmir-panel /var/lib/rezmir-panel
 python3 - <<'PY'
import json,pathlib
p=pathlib.Path('/etc/rezmir-panel/panel.json')
x=json.loads(p.read_text());x['state_dir']='/var/lib/rezmir-panel';p.write_text(json.dumps(x,indent=2)+'\n')
PY
 rmdir /etc/rezmir-panel/state
 chown root:rezmir-panel /etc/rezmir-panel
 chmod 0750 /etc/rezmir-panel
 chgrp rezmir-panel /etc/rezmir-panel/{panel.json,ca.pem,server.pem,server.key}
 chmod 0640 /etc/rezmir-panel/{panel.json,ca.pem,server.pem,server.key}
 chown rezmir-panel:rezmir-panel /etc/rezmir-panel/admin-token
 chmod 0600 /etc/rezmir-panel/admin-token
 install -m 0644 "$ROOT/installer/rezmir-panel.service" /etc/systemd/system/
 systemctl daemon-reload
 systemctl enable --now rezmir-panel.service
 if ! restart_check;then systemctl stop rezmir-panel.service||true;echo 'Panel health failed; state retained for diagnosis.' >&2;exit 1;fi
 echo "Panel https://$2/ ; admin token: sudo cat /etc/rezmir-panel/admin-token"
 echo 'Import management CA securely; restrict management firewall; move CA private key offline.'
else
 ensure_user rezmir-agent
 install -d -m 0700 -o rezmir-agent -g rezmir-agent /var/lib/rezmir-agent
 install -d -m 0750 -o root -g rezmir-agent /etc/rezmir-agent/tls
 echo 'Paste one-use join code (stdin); if interactive, paste then Ctrl-D:' >&2
 runuser -u rezmir-agent -- "$BASE/current/rezmir-agent" join /var/lib/rezmir-agent
 install -m 0644 "$ROOT/installer/rezmir-agent.service" /etc/systemd/system/
 systemctl daemon-reload
 systemctl enable --now rezmir-agent.service
 sleep 2;systemctl is-active --quiet rezmir-agent.service
 echo 'Agent enrolled. Provision existing data-plane TLS in /etc/rezmir-agent/tls before creating tunnels.'
fi
