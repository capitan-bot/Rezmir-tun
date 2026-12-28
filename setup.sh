#!/usr/bin/env bash
# Interactive front-end to the verified phase 6 installer.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
printf 'Rezmir v0.6.0\n1) Panel (central)\n2) Agent (entry/exit)\n'
read -r -p 'Choose [1/2]: ' role
case "$role" in
  1)
    read -r -p 'Panel public IP (literal IPv4/IPv6): ' ip
    read -r -p 'Management port [8443]: ' port
    port="${port:-8443}"
    read -r -p 'TLS name [rezmir.local]: ' name
    name="${name:-rezmir.local}"
    read -r advertise listen < <(python3 - "$ip" "$port" <<'IP'
import ipaddress,sys
ip=ipaddress.ip_address(sys.argv[1].strip("[]")); port=int(sys.argv[2])
if not 1<=port<=65535: raise SystemExit("Invalid port")
if ip.is_unspecified or ip.is_multicast: raise SystemExit("Invalid advertised IP")
print(f"[{ip}]:{port} [::]:{port}" if ip.version==6 else f"{ip}:{port} 0.0.0.0:{port}")
IP
)
    if [[ "${1:-}" == --print ]]; then printf '%q ' bash install.sh panel "$advertise" "$listen" "$name"; printf '\n'; exit 0; fi
    exec bash install.sh panel "$advertise" "$listen" "$name"
    ;;
  2)
    if [[ "${1:-}" == --print ]]; then printf 'bash install.sh agent\n'; exit 0; fi
    exec bash install.sh agent
    ;;
  *) echo 'Invalid selection' >&2; exit 2;;
esac
