#!/usr/bin/env python3
"""Check the real local TLS health endpoint without bypassing certificate verification."""
import ipaddress,json, socket, ssl, sys
p=json.load(open(sys.argv[1])); expected=sys.argv[2]
host,port=p["listen"].rsplit(":",1);host=host.strip("[]")
a=ipaddress.ip_address(host)
if a.is_unspecified: host="127.0.0.1" if a.version==4 else "::1"
ctx=ssl.create_default_context(cafile=p["ca"]);ctx.minimum_version=ssl.TLSVersion.TLSv1_3
with socket.create_connection((host,int(port)),timeout=3) as raw:
    with ctx.wrap_socket(raw,server_hostname=p["tls_name"]) as s:
        s.settimeout(3)
        s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        response=b""
        while len(response)<65536:
            part=s.recv(4096)
            if not part:break
            response+=part
header,body=response.split(b"\r\n\r\n",1)
assert header.split(b"\r\n")[0].split()[1]==b"200"
data=json.loads(body)
assert data["ok"] is True and data["version"]==expected
