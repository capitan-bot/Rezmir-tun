#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="${1:?usage: gen-certs.sh NEW_DIRECTORY}"
mkdir -- "$dir"
cd -- "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -sha256 -subj '/CN=Rezmir pair CA' -keyout ca.key -out ca.pem -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
for role in entry exit; do
 mkdir "$role"
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=rezmir-$role" -keyout "$role/key.pem" -out "$role/cert.csr"
 printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:rezmir-%s\n' "$role" > "$role/ext"
 openssl x509 -req -in "$role/cert.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 180 -sha256 -extfile "$role/ext" -out "$role/cert.pem"
 cp ca.pem "$role/ca.pem"
 rm "$role/cert.csr" "$role/ext"
done
echo 'Keep ca.key offline and private. Send only entry/* to entry, exit/* to exit, using SSH securely.'
