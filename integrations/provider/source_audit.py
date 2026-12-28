#!/usr/bin/env python3
"""One-shot authenticated source-address observation between your own servers.
Ordinary TCP, never raw injection. Not a test of a Paqet packet's outer address."""
import argparse, ipaddress, json, pathlib, secrets, socket, ssl

def context(role,cert_dir,server):
    d=pathlib.Path(cert_dir)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(d/'ca.pem'))
    ctx.load_cert_chain(str(d/'cert.pem'),str(d/'key.pem'))
    ctx.verify_mode=ssl.CERT_REQUIRED
    return ctx

def read_exact(s,n):
    result=bytearray()
    while len(result)<n:
        block=s.recv(n-len(result))
        if not block:raise ValueError('incomplete message')
        result.extend(block)
    return bytes(result)

def peer_name(role):return 'rezmir-'+('exit' if role=='entry' else 'entry')
def serve(a):
    ctx=context(a.role,a.cert_dir,True)
    family=socket.AF_INET6 if ipaddress.ip_address(a.address).version==6 else socket.AF_INET
    with socket.socket(family) as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((a.address,a.port));sock.listen(4);sock.settimeout(60)
        print('Waiting for one authenticated peer',flush=True)
        raw,peer=sock.accept()
        with raw:
            raw.settimeout(10)
            with ctx.wrap_socket(raw,server_side=True) as link:
                if ('DNS',peer_name(a.role)) not in link.getpeercert().get('subjectAltName',()):
                    raise ValueError('unexpected certificate role')
                challenge=read_exact(link,32)
                observed=str(ipaddress.ip_address(peer[0]))
                payload=json.dumps({'observed_source':observed,'nonce':challenge.hex()}).encode()
                link.sendall(len(payload).to_bytes(2,'big')+payload)
                print(json.dumps({'observed_source':observed}),flush=True)

def dial(a):
    ctx=context(a.role,a.cert_dir,False)
    source=(a.source,0) if a.source else None
    nonce=secrets.token_bytes(32)
    with socket.create_connection((a.address,a.port),timeout=10,source_address=source) as raw:
        with ctx.wrap_socket(raw,server_hostname=peer_name(a.role)) as link:
            link.sendall(nonce);n=int.from_bytes(read_exact(link,2),'big')
            if not 1<=n<=512:raise ValueError('invalid response length')
            response=json.loads(read_exact(link,n))
            if response.get('nonce')!=nonce.hex():raise ValueError('unexpected challenge')
            observed=str(ipaddress.ip_address(response['observed_source']))
            local=link.getsockname()[0]
    result={'local_source':local,'observed_source':observed,'expected':a.expect,
            'match':None if a.expect is None else ipaddress.ip_address(a.expect)==ipaddress.ip_address(observed)}
    print(json.dumps(result))
    if result['match'] is False:raise SystemExit(2)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    for mode in ('listen','connect'):
        x=sub.add_parser(mode);x.add_argument('--role',choices=['entry','exit'],required=True)
        x.add_argument('--cert-dir',required=True);x.add_argument('--address',required=True,type=str)
        x.add_argument('--port',required=True,type=int)
        if mode=='connect':
            x.add_argument('--source');x.add_argument('--expect')
    a=p.parse_args()
    if not 1024<=a.port<=65535:raise ValueError('use a dedicated high port')
    ipaddress.ip_address(a.address)
    if a.cmd=='listen':serve(a)
    else:
        if a.source:ipaddress.ip_address(a.source)
        if a.expect:ipaddress.ip_address(a.expect)
        dial(a)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError) as e:raise SystemExit(f'Error: {e}')
