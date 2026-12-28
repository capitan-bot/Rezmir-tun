#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="${1:?usage: panel-init.sh NEW_DIR ADVERTISE_IP:PORT LISTEN_IP:PORT TLS_NAME}"
advertise="${2:?advertised address required}"
listen="${3:?listen address required}"
name="${4:?TLS name required}"
[[ "$name" =~ ^[a-zA-Z0-9.-]+$ ]] || { echo "invalid TLS name" >&2; exit 1; }
ip="$(python3 - "$advertise" "$listen" <<'PY'
import sys,ipaddress
for i,s in enumerate(sys.argv[1:]):
 a,p=s.rsplit(':',1);ip=ipaddress.ip_address(a.strip('[]'));assert 1<=int(p)<=65535
 if i==0: print(ip)
PY
)"
mkdir -m 700 -- "$dir"
dir="$(realpath "$dir")"
mkdir -m 700 "$dir/state"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -sha256 -subj '/CN=Rezmir management CA' -keyout "$dir/ca.key" -out "$dir/ca.pem" -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$name" -keyout "$dir/server.key" -out "$dir/server.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,IP:%s\n' "$name" "$ip" > "$dir/ext"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 180 -sha256 -extfile "$dir/ext" -out "$dir/server.pem"
rm "$dir/server.csr" "$dir/ext"
openssl rand -hex 32 > "$dir/admin-token"
python3 - "$dir" "$advertise" "$listen" "$name" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);a,l,n=sys.argv[2:]
panel=dict(listen=l,advertise=a,tls_name=n,ca=str(p/'ca.pem'),cert=str(p/'server.pem'),key=str(p/'server.key'),admin_token_file=str(p/'admin-token'),state_dir=str(p/'state'))
client=dict(addr=a,name=n,ca=str(p/'ca.pem'),token_file=str(p/'admin-token'))
for file,obj in [('panel.json',panel),('client.json',client)]: (p/file).write_text(json.dumps(obj,indent=2)+'\n')
PY
echo "Panel initialized: $dir/panel.json ; keep admin-token and CA key private. Move CA key offline."
