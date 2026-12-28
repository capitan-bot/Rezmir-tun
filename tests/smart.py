#!/usr/bin/env python3
"""Controlled outage of primary relay, QUIC backup, recovery. External carriers use a TCP test double, not raw packets."""
import os, json, pathlib, socket, subprocess, tempfile, threading, time, secrets, sys, select
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'target/release/rezmir-core'
PRIMARY=os.environ.get("REZMIR_PRIMARY","wss")
assert PRIMARY in ("wss","paqet","provider_relay")
def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]
def addr(p): return f'127.0.0.1:{p}'
def connect(p): return socket.create_connection(('127.0.0.1',p),timeout=6)
def pump(a,b,stop):
    try:
        while not stop.is_set():
            for x in select.select([a,b],[],[],.1)[0]:
                data=x.recv(65536)
                if not data:return
                (b if x is a else a).sendall(data)
    except OSError:pass
    finally:
        a.close();b.close()
class Proxy:
    def __init__(self,p,d):
        self.p,self.d=p,d;self.stop=None;self.thread=None
    def start(self):
        self.stop=threading.Event();stop=self.stop
        listener=socket.socket();listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(('127.0.0.1',self.p));listener.listen();listener.settimeout(.1)
        def loop():
            with listener:
                while not stop.is_set():
                    try:a,_=listener.accept()
                    except TimeoutError:continue
                    try:b=connect(self.d)
                    except OSError:a.close();continue
                    threading.Thread(target=pump,args=(a,b,stop),daemon=True).start()
        self.thread=threading.Thread(target=loop,daemon=True);self.thread.start()
    def cut(self):
        if self.stop:self.stop.set();self.thread.join();time.sleep(.2)
def echo(sock,proto):
    def tcp(c):
        with c:
            try:
                while (d:=c.recv(65536)):c.sendall(d)
            except OSError:pass
    try:
        if proto=='tcp':
            sock.listen()
            while True:
                c,_=sock.accept();threading.Thread(target=tcp,args=(c,),daemon=True).start()
        else:
            while True:
                d,a=sock.recvfrom(65535);sock.sendto(d,a)
    except OSError:pass
def check(p,proto):
    data=secrets.token_bytes(2048)
    if proto=='tcp':
        with connect(p) as c:
            c.settimeout(9);c.sendall(data);out=b''
            while len(out)<len(data):
                d=c.recv(65536)
                if not d:break
                out+=d
            assert out==data
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(9);s.sendto(data,('127.0.0.1',p));assert s.recvfrom(65535)[0]==data
def eventually(f,secs=35):
    end=time.monotonic()+secs
    while True:
        try:return f()
        except (OSError,AssertionError,KeyError):
            if time.monotonic()>end:raise
            time.sleep(.5)
def rss(p):
    return next(x.strip() for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if x.startswith('VmRSS:'))
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);cert=d/'cert'
    subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for mode in os.environ.get('REZMIR_MODE','direct,reverse').split(','):
        for proto in os.environ.get('REZMIR_PROTO','tcp,udp').split(','):
            kind=socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM
            target=socket.socket(socket.AF_INET,kind);target.bind(('127.0.0.1',0))
            threading.Thread(target=echo,args=(target,proto),daemon=True).start()
            used=set()
            def uniq(kind=socket.SOCK_STREAM):
                p=port(kind)
                while p in used:p=port(kind)
                used.add(p);return p
            user,primary,proxy_port,backup=uniq(kind),uniq(),uniq(),uniq(socket.SOCK_DGRAM)
            proxy=Proxy(proxy_port,primary)
            procs=[];status=d/'status.json'
            status.unlink(missing_ok=True)
            try:
                for role in ['entry','exit']:
                    listener=(role=='entry')==(mode=='reverse')
                    paths=[dict(id='primary',transport=PRIMARY,link=addr(primary if listener else proxy_port)),dict(id='backup',transport='quic',link=addr(backup),bbr=True)]
                    if not listener:
                        for p in paths:
                            if p['transport'] not in ('paqet','provider_relay'):p['source_ip']='127.0.0.1'
                    rule=dict(name='smart-test',mode=mode,protocol=proto,transport='smart',paths=paths,max_sessions=16,retry_primary_secs=5)
                    cfg=dict(role=role,ca=str(cert/role/'ca.pem'),cert=str(cert/role/'cert.pem'),key=str(cert/role/'key.pem'),rules=[rule])
                    if role=='entry':
                        rule.update(user_listen=addr(user),health_interval_secs=5)
                        cfg['status_file']=str(status)
                    else:rule.update(target=addr(target.getsockname()[1]))
                    file=d/(role+'.json');file.write_text(json.dumps(cfg))
                    subprocess.run([BIN,'check',file],check=True)
                    procs.append(subprocess.Popen([BIN,'run',file],stderr=None if os.environ.get("REZMIR_DEBUG") else subprocess.DEVNULL))
                proxy.start()
                def selected(path):
                    r=json.loads(status.read_text())['rules']['smart-test']
                    assert r['selected']==path
                    assert r['paths']['primary']['carrier']==PRIMARY
                def verify(path):
                    check(user,proto);eventually(lambda:selected(path),3)
                eventually(lambda:selected('primary'),45)
                eventually(lambda:verify('primary'),20)
                print('PASS primary',mode,proto,flush=True)
                proxy.cut()
                eventually(lambda:selected('backup'),45)
                eventually(lambda:verify('backup'),20)
                print('PASS cut + fallback',mode,proto,flush=True)
                proxy.start()
                eventually(lambda:selected('primary'),60)
                eventually(lambda:verify('primary'),20)
                print('PASS recovery + failback',mode,proto,'RSS',*[rss(p) for p in procs],flush=True)
            except Exception:
                if status.exists(): print(status.read_text(),flush=True)
                raise
            finally:
                proxy.cut()
                for p in procs:
                    p.terminate();p.wait(timeout=5)
                target.close()
    subprocess.run([BIN,'check-source','127.0.0.1'],check=True)
    assert subprocess.run([BIN,'check-source','192.0.2.99'],capture_output=True).returncode != 0
    print('PASS source bind valid / unassigned rejected',flush=True)
