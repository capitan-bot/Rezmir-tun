#!/usr/bin/env python3
"""Loopback integration test. No external network, no root, no real credentials."""
import json, pathlib, socket, subprocess, tempfile, time, threading, secrets, ssl, sys, concurrent.futures
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(sys.argv[2]).resolve() if len(sys.argv)>2 else ROOT/'target/release/rezmir-core'
TRANSPORT=sys.argv[1] if len(sys.argv)>1 else 'tcp'
assert TRANSPORT in ('tcp','tcpmux','ws','wss','quic','kcp')
def reserve(socktype):
    s=socket.socket(socket.AF_INET,socktype); s.bind(('127.0.0.1',0)); return s
def port(socktype):
    with reserve(socktype) as s:return s.getsockname()[1]
def tcp_echo(s):
    s.listen()
    while True:
        try:c,_=s.accept()
        except OSError:return
        def handle(c):
            with c:
                while True:
                    d=c.recv(65536)
                    if not d:return
                    c.sendall(d)
        threading.Thread(target=handle,args=(c,),daemon=True).start()
def udp_echo(s):
    while True:
        try:d,a=s.recvfrom(65535);s.sendto(d,a)
        except OSError:return
def check(p,proto):
    data=secrets.token_bytes(4096)
    if proto=='tcp':
        with socket.create_connection(('127.0.0.1',p),timeout=5) as c:
            c.settimeout(5);c.sendall(data);out=b''
            while len(out)<len(data):
                d=c.recv(8192)
                if not d:break
                out+=d
            assert out==data
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as c:
            c.settimeout(5);c.sendto(data,('127.0.0.1',p));assert c.recvfrom(65535)[0]==data
            c.sendto(b'',('127.0.0.1',p));assert c.recvfrom(65535)[0]==b''
def eventually(fn,seconds=25):
    end=time.monotonic()+seconds
    while True:
        try:return fn()
        except (OSError,AssertionError):
            if time.monotonic()>=end:raise
            time.sleep(.5)
def rss(p):
    return next(x.strip() for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if x.startswith('VmRSS:'))
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);cert=d/'cert'
    subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    cfg={}; sockets=[]; rules={'entry':[],'exit':[]}; ports=[]; allocated=set()
    for mode in ['direct','reverse']:
        for proto,kind,fn in [('tcp',socket.SOCK_STREAM,tcp_echo),('udp',socket.SOCK_DGRAM,udp_echo)]:
            target=reserve(kind);sockets.append(target)
            threading.Thread(target=fn,args=(target,),daemon=True).start()
            u=port(kind)
            while u in allocated:u=port(kind)
            allocated.add(u)
            linkkind=socket.SOCK_DGRAM if TRANSPORT in ('quic','kcp') else socket.SOCK_STREAM
            link=port(linkkind)
            while link in allocated:link=port(linkkind)
            allocated.add(link)
            name=mode+'-'+proto
            ports.append((u,proto,name))
            for role in rules:
                base=dict(name=name,mode=mode,protocol=proto,link=f'127.0.0.1:{link}',max_sessions=4,transport=TRANSPORT,bbr=(TRANSPORT=='quic'))
                base.update(dict(user_listen=f'127.0.0.1:{u}') if role=='entry' else dict(target=f'127.0.0.1:{target.getsockname()[1]}'))
                rules[role].append(base)
    for role in rules:
        cfg[role]=d/(role+'.json');cfg[role].write_text(json.dumps(dict(role=role,ca=str(cert/role/'ca.pem'),cert=str(cert/role/'cert.pem'),key=str(cert/role/'key.pem'),rules=rules[role])))
        subprocess.run([BIN,'check',cfg[role]],check=True)
    procs=[]
    def spawn(role):
        p=subprocess.Popen([BIN,'run',cfg[role]],stdout=subprocess.DEVNULL,stderr=(None if 'REZMIR_DEBUG' in __import__('os').environ else subprocess.DEVNULL))
        procs.append(p);return p
    try:
        a,b=spawn('entry'),spawn('exit')
        for u,proto,name in ports:
            eventually(lambda:check(u,proto));print('PASS',TRANSPORT,name,flush=True)
        if TRANSPORT=='tcp':
            # Probe a direct link without a client certificate. TLS must not yield a valid ACK.
            link=int(rules['exit'][0]['link'].rsplit(':',1)[1])
            context=ssl.create_default_context(cafile=str(cert/'ca.pem'))
            context.minimum_version=ssl.TLSVersion.TLSv1_3
            denied=False
            try:
                with socket.create_connection(('127.0.0.1',link),timeout=5) as raw:
                    with context.wrap_socket(raw,server_hostname='rezmir-exit') as unauth:
                        unauth.sendall(b'R\x01\x0adirect-tcp')
                        denied=unauth.recv(1)!=b'\x01'
            except OSError:
                denied=True
            assert denied, 'Unauthenticated client received ACK'
            print('PASS unauthenticated link rejected',flush=True)
        for u,proto,name in ports:
            if proto=='tcp':
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
                    fs=[ex.submit(lambda:eventually(lambda:check(u,proto))) for _ in range(3)]
                    for f in fs:f.result(timeout=30)
                print('PASS concurrent',TRANSPORT,name,flush=True)
        print('RSS after traffic:',rss(a),rss(b),flush=True)
        b.terminate();b.wait(timeout=5)
        # Entry must recover when the remote service returns.
        time.sleep(.5);b=spawn('exit')
        for u,proto,name in ports:
            eventually(lambda:check(u,proto),35);print('PASS reconnect',TRANSPORT,name,flush=True)
        # Blank/invalid config must fail
        bad=d/'bad.json';bad.write_text('{}');assert subprocess.run([BIN,'check',bad],capture_output=True).returncode!=0
        print('PASS invalid config')
    finally:
        for p in procs:
            if p.poll() is None:p.terminate()
        for p in procs:
            if p.poll() is None:p.wait(timeout=5)
        for s in sockets:s.close()
