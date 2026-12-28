#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source installer/release.sh
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/releases/old" "$root/releases/new" "$root/releases/broken"
healthy(){ [[ "$(release_target "$root" current)" != releases/broken ]]; }
release_link "$root" current releases/old
release_activate "$root" releases/new healthy
[[ "$(release_target "$root" current)" == releases/new && "$(release_target "$root" previous)" == releases/old ]]
if release_activate "$root" releases/broken healthy;then echo 'unexpected success';exit 1;fi
[[ "$(release_target "$root" current)" == releases/new && "$(release_target "$root" previous)" == releases/old ]]
release_activate "$root" releases/old healthy
[[ "$(release_target "$root" current)" == releases/old && "$(release_target "$root" previous)" == releases/new ]]
if release_link "$root" current '../../etc';then exit 1;fi
echo 'PASS atomic release pointer, failed upgrade rollback, explicit rollback, path validation'
for f in install.sh installer/release.sh scripts/make-release.sh scripts/install-from-release.sh; do bash -n "$f"; done
bash install.sh --help >/dev/null
echo 'PASS shell syntax and help; systemd service deployment not executed in this test'
