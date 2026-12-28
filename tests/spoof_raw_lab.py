#!/usr/bin/env python3
"""Real raw socket test, in a new Linux user/network namespace only.
Nothing is sent to public networks; no host interfaces are modified."""
import array, concurrent.futures, ctypes, fcntl, importlib.util, ipaddress, json, os, pathlib, secrets, socket, struct, subprocess, sys, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BRIDGE=ROOT/'integrations/spoof/bridge.py'
IMPLEMENTATION=os.environ.get('REZMIR_BRIDGE_IMPL','rust')
BIN=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 and sys.argv[1]!='--inside' else ROOT/'target/release/rezmir-core'

if '--inside' not in sys.argv:
    env=dict(os.environ,REZMIR_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    subprocess.run(['unshare','-Urn',sys.executable,__file__,str(BIN),'--inside'],env=env,check=True)
    sys.exit()

assert os.geteuid()==0 and os.environ.get('REZMIR_PARENT_NETNS') and os.readlink('/proc/self/ns/net')!=os.environ['REZMIR_PARENT_NETNS'], 'refuse host network'
# Use only ioctl on loopback inside the isolated network namespace.
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    flags=struct.unpack_from('H',fcntl.ioctl(s,0x8913,struct.pack('16sH14s',b'lo',0,b'')),16)[0]
    fcntl.ioctl(s,0x8914,struct.pack('16sH14s',b'lo',flags|1,b''))
    for name,ip in [(b'lo:1','10.77.1.10'),(b'lo:2','10.77.2.20')]:
        for op,x in [(0x8916,ip),(0x891c,'255.255.255.0')]:
            fcntl.ioctl(s,op,struct.pack('16sH2s4s8s',name,socket.AF_INET,b'\0\0',socket.inet_aton(x),b''))

spec=importlib.util.spec_from_file_location('bridge',BRIDGE);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
PROFILE=os.environ.get('REZMIR_SPOOF_PROFILE','double')
assert PROFILE in ('double','entry-only','exit-only','normal')
MODES={'entry':'spoof' if PROFILE in ('double','entry-only') else 'normal','exit':'spoof' if PROFILE in ('double','exit-only') else 'normal'}
CARRIER='bridge_quic' if PROFILE=='normal' else 'spoof_quic'
DENY_RAW=os.environ.get('REZMIR_DENY_RAW')=='1'
assert not DENY_RAW or PROFILE=='double','denial scenario uses the double raw profile'
A,B='10.77.1.10','10.77.2.20'
SA,SB='10.77.1.91','10.77.2.92'
# Enumerate explicitly configured IPv4 addresses; bind alone is not reliable
# on a loopback subnet (the kernel can consider its addresses local).
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    buf=array.array('B',bytes(4096))
    n,ptr=struct.unpack('iP',fcntl.ioctl(s,0x8912,struct.pack('iP',len(buf),buf.buffer_info()[0])))
    stride=40 if struct.calcsize('P')==8 else 32
    assigned={socket.inet_ntoa(buf[i+20:i+24].tobytes()) for i in range(0,n,stride)}
    assert A in assigned and B in assigned and SA not in assigned and SB not in assigned, assigned
    print('PASS spoof source IPs not explicitly assigned to lab interfaces',flush=True)
with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW) as raw, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx:
    raw.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)
    rx.bind((A,33991));rx.settimeout(2)
    payload=secrets.token_bytes(32);packet=b.raw_packet(SB,A,33992,33991,payload)
    assert b.parse_packet(packet)==(SB,A,33992,33991,payload)
    raw.sendto(packet,(A,0));data,peer=rx.recvfrom(256)
    assert data==payload and peer==(SB,33992)
    print('PASS actual raw IPv4: receiver observed non-assigned interface source',peer[0],flush=True)
key=secrets.token_bytes(32);a_codec=b.Codec(key,'listener');d_codec=b.Codec(key,'dialer')
sealed=d_codec.encode(b'valid')
assert a_codec.decode(sealed)==b'valid' and a_codec.decode(sealed) is None
assert a_codec.decode(sealed[:-1]+bytes([sealed[-1]^1])) is None
assert d_codec.decode(sealed) is None
print('PASS directional HMAC, replay and tamper rejection',flush=True)

def reserve(kind=socket.SOCK_DGRAM,ip='127.0.0.1'):
    s=socket.socket(socket.AF_INET,kind);s.bind((ip,0));return s
def port(kind=socket.SOCK_DGRAM,ip='127.0.0.1'):
    with reserve(kind,ip) as s:return s.getsockname()[1]
def echo(sock,proto):
    def tcp(c):
        with c:
            try:
                while (data:=c.recv(65536)):c.sendall(data)
            except OSError:pass
    try:
        if proto=='tcp':
            sock.listen()
            while True:
                c,_=sock.accept();threading.Thread(target=tcp,args=(c,),daemon=True).start()
        else:
            while True:
                data,peer=sock.recvfrom(65535);sock.sendto(data,peer)
    except OSError:pass
def check(p,proto):
    payload=secrets.token_bytes(int(os.environ.get('REZMIR_TEST_PAYLOAD','4096')))
    if proto=='tcp':
        with socket.create_connection(('127.0.0.1',p),timeout=8) as s:
            s.settimeout(8);s.sendall(payload);got=b''
            while len(got)<len(payload):
                part=s.recv(65536)
                if not part:break
                got+=part
            assert got==payload
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(8);s.sendto(payload,('127.0.0.1',p));assert s.recvfrom(65535)[0]==payload
def eventually(f,secs=35):
    end=time.monotonic()+secs
    while True:
        try:return f()
        except (AssertionError,OSError,KeyError,ValueError):
            if time.monotonic()>end:raise
            time.sleep(.5)
def rss(p):
    return next(x.strip() for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if x.startswith('VmRSS:'))

with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);cert=d/'cert';keyfile=d/'key.hex';keyfile.write_text(key.hex());keyfile.chmod(0o600)
    subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for mode in os.environ.get('REZMIR_MODE','direct,reverse').split(','):
        for proto in os.environ.get('REZMIR_PROTO','tcp,udp').split(','):
            kind=socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM
            target=reserve(kind);threading.Thread(target=echo,args=(target,proto),daemon=True).start()
            used=set()
            def uniq(kind=socket.SOCK_DGRAM,ip='127.0.0.1'):
                p=port(kind,ip)
                while p in used:p=port(kind,ip)
                used.add(p);return p
            user=uniq(kind);fallback=uniq(socket.SOCK_STREAM);core=uniq();shim_a=uniq();shim_b=uniq();wa=uniq(ip=A);wb=uniq(ip=B)
            cfgs={};procs=[];bridges={};status=d/'status.json';status.unlink(missing_ok=True)
            loss=int(os.environ.get('REZMIR_DROP_EVERY','0'))
            proxy=None;proxy_fail=[];drop_count=[0];proxy_stop=threading.Event()
            if loss:
                assert loss>=10
                dial_shim=shim_b if mode=='reverse' else shim_a
                proxy=reserve();proxy.settimeout(.1);proxyport=proxy.getsockname()[1]
                used.add(proxyport)
                def inject_loss():
                    client=None;count=0
                    while not proxy_stop.is_set():
                        try:data,src=proxy.recvfrom(2048)
                        except TimeoutError:continue
                        except OSError:break
                        if src==('127.0.0.1',dial_shim):
                            if client is None:continue
                            dst=client
                        else:
                            client=src;dst=('127.0.0.1',dial_shim)
                        count+=1
                        if count%loss==0:
                            drop_count[0]+=1;continue
                        try:proxy.sendto(data,dst)
                        except OSError:break
                threading.Thread(target=inject_loss,daemon=True).start()
            try:
                for role,receive,source,peer_recv,peer_source,wire,peer_wire,shim in [
                    ('entry',A,SA,B,SB,wa,wb,shim_a),('exit',B,SB,A,SA,wb,wa,shim_b)]:
                    listen=(role=='entry')==(mode=='reverse')
                    other='exit' if role=='entry' else 'entry'
                    bridge=dict(role='listener' if listen else 'dialer',receive_ip=receive,source_ip=source if MODES[role]=='spoof' else receive,peer_receive_ip=peer_recv,peer_source_ip=peer_source if MODES[other]=='spoof' else peer_recv,wire_port=wire,peer_wire_port=peer_wire,shim_port=shim,core_port=core,source_mode=MODES[role],peer_source_mode=MODES[other])
                    manifest=d/f'{role}-bridge.json';manifest.write_text(json.dumps(bridge))
                    cfgs[role]=manifest
                    paths=[dict(id='raw',transport=CARRIER,link=f'127.0.0.1:{core if listen else (proxyport if loss else shim)}'),dict(id='fallback',transport='wss',link=f'127.0.0.1:{fallback}')]
                    rule=dict(name='lab',mode=mode,protocol=proto,transport='smart',paths=paths,max_sessions=16,retry_primary_secs=5)
                    config=dict(role=role,ca=str(cert/role/'ca.pem'),cert=str(cert/role/'cert.pem'),key=str(cert/role/'key.pem'),rules=[rule])
                    if role=='entry':
                        rule.update(user_listen=f'127.0.0.1:{user}',health_interval_secs=5)
                        config['status_file']=str(status)
                    else:rule['target']=f'127.0.0.1:{target.getsockname()[1]}'
                    path=d/f'{role}-core.json';path.write_text(json.dumps(config))
                    subprocess.run([BIN,'check',path],check=True,stdout=subprocess.DEVNULL)
                    procs.append(subprocess.Popen([BIN,'run',path],stderr=None if os.environ.get('REZMIR_DEBUG') else subprocess.DEVNULL))
                def spawn(role):
                    cmd=([sys.executable,BRIDGE] if IMPLEMENTATION=='python' else [BIN.parent/'rezmir-spoof-bridge'])+['run',cfgs[role],keyfile]
                    if MODES[role]=='normal' or DENY_RAW:
                        cmd=['setpriv','--bounding-set=-net_raw','--inh-caps=-all','--ambient-caps=-all','--no-new-privs']+cmd
                    p=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=None if os.environ.get('REZMIR_DEBUG') else subprocess.DEVNULL);bridges[role]=p
                    return p
                spawn('entry');spawn('exit')
                def selected(name):
                    s=json.loads(status.read_text())['rules']['lab'];assert s['selected']==name and s['paths']['raw']['carrier']==CARRIER
                if DENY_RAW:
                    for p in bridges.values():assert p.wait(timeout=10)!=0
                    eventually(lambda:selected('fallback'),45)
                    eventually(lambda:check(user,proto),20)
                    print('PASS both raw capabilities denied: ordinary WSS fallback, no spoof',flush=True)
                    continue
                eventually(lambda:selected('raw'),45)
                eventually(lambda:check(user,proto),20)
                for role,p in bridges.items():
                    caps=next(x.split()[1] for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if x.startswith('CapEff:'))
                    assert bool(int(caps,16)&(1<<13))==(MODES[role]=='spoof'),(role,caps)
                print('PASS paired data',IMPLEMENTATION,PROFILE,mode,proto,'entry source',MODES['entry'],'exit source',MODES['exit'],'core RSS',*[rss(p) for p in procs],'bridge RSS',*[rss(p) for p in bridges.values()],flush=True)
                print('PASS normal sides have no CAP_NET_RAW',flush=True)
                if os.environ.get('REZMIR_CONCURRENT')=='1' and proto=='tcp':
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                        futures=[ex.submit(check,user,proto) for _ in range(4)]
                        for f in futures:f.result(timeout=30)
                    print('PASS four concurrent TCP sessions',flush=True)
                if loss:
                    assert drop_count[0]>0
                    print('PASS deterministic local UDP packet drops recovered:',drop_count[0],flush=True)
                # Test Smart fallback and restoration in one representative case.
                if mode=='reverse' and proto=='tcp' and os.environ.get('REZMIR_TEST_FALLBACK','1')=='1':
                    bridges['entry'].terminate();bridges['entry'].wait(timeout=5)
                    eventually(lambda:selected('fallback'),45);eventually(lambda:check(user,proto),20)
                    print('PASS bridge stopped: WSS fallback',flush=True)
                    spawn('entry')
                    eventually(lambda:selected('raw'),70);eventually(lambda:check(user,proto),20)
                    print('PASS bridge restored: failback',flush=True)
            except Exception:
                if status.exists():print(status.read_text(),flush=True)
                raise
            finally:
                for p in procs+list(bridges.values()):
                    if p.poll() is None:p.terminate()
                for p in procs+list(bridges.values()):
                    if p.poll() is None:p.wait(timeout=5)
                target.close()
                if proxy is not None:proxy_stop.set();proxy.close()
