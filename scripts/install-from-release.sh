#!/usr/bin/env bash
# Fetch a specific published binary release. The expected hash is from a trusted source, not downloaded blindly.
set -euo pipefail
umask 077
[[ $# -ge 3 ]]||{ echo 'Usage: bash scripts/install-from-release.sh HTTPS_URL EXPECTED_SHA256 panel IP:PORT LISTEN:PORT TLS_NAME | agent | upgrade';exit 2; }
url=$1; sha=$2; shift 2
[[ "$url" == https://github.com/*/releases/download/* && "$sha" =~ ^[0-9a-fA-F]{64}$ ]]||{ echo 'Pinned GitHub release URL and trusted SHA-256 required';exit 2; }
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
curl --disable --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --connect-timeout 10 --max-time 180 --max-filesize 67108864 "$url" -o "$tmp/release.tar.gz"
printf '%s  %s\n' "$sha" "$tmp/release.tar.gz" | sha256sum --check --status
python3 - "$tmp" <<'PY'
import pathlib,sys,tarfile
p=pathlib.Path(sys.argv[1])
with tarfile.open(p/'release.tar.gz','r:gz') as t:
    members=t.getmembers()
    if not members or len(members)>100 or sum(m.size for m in members)>128*1024*1024: raise SystemExit('archive size limit')
    roots=set()
    for m in members:
        q=pathlib.PurePosixPath(m.name)
        if q.is_absolute() or '..' in q.parts or not q.parts or not(m.isfile() or m.isdir()): raise SystemExit('unsafe archive member')
        roots.add(q.parts[0])
    if len(roots)!=1: raise SystemExit('invalid release structure')
    for m in members:
        # only regular files and directories; no symlinks, devices, owners or setuid bits
        dest=p/pathlib.PurePosixPath(m.name)
        if m.isdir(): dest.mkdir(parents=True,exist_ok=True)
        else:
            dest.parent.mkdir(parents=True,exist_ok=True)
            with t.extractfile(m) as src, dest.open('xb') as out:
                import shutil;shutil.copyfileobj(src,out)
            dest.chmod(0o755 if m.mode&0o111 else 0o644)
    root=p/next(iter(roots))
    (p/'root-name').write_text(root.name)
PY
release="$tmp/$(cat "$tmp/root-name")"
[[ -f "$release/install.sh" && -x "$release/bin/rezmir-panel" ]]||{ echo 'Incomplete release';exit 1; }
bash "$release/install.sh" "$@"
