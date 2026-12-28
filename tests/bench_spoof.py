#!/usr/bin/env python3
"""Serial local full-duplex-direction benchmark in a private network namespace.
One TCP session, actual raw packet path. Not a WAN benchmark."""
import fcntl,json,os,pathlib,socket,struct,subprocess,sys,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 and sys.argv[1]!='--inside' else ROOT/'target/release/rezmir-core'
if '--inside' not in sys.argv:
 env=dict(os.environ,REZMIR_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
 subprocess.run(['unshare','-Urn',sys.executable,__file__,str(BIN),'--inside'],env=env,check=True);sys.exit()
assert os.geteuid()==0 and os.environ.get('REZMIR_PARENT_NETNS') and os.readlink('/proc/self/ns/net')!=os.environ['REZMIR_PARENT_NETNS']
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 flags=struct.unpack_from('H',fcntl.ioctl(s,0x8913,struct.pack('16sH14s',b'lo',0,b'')),16)[0]
 fcntl.ioctl(s,0x8914,struct.pack('16sH14s',b'lo',flags|1,b''))
 for name,ip in [(b'lo:1','10.77.1.10'),(b'lo:2','10.77.2.20')]:
  for op,x in [(0x8916,ip),(0x891c,'255.255.255.0')]:
   fcntl.ioctl(s,op,struct.pack('16sH2s4s8s',name,socket.AF_INET,b'\0\0',socket.inet_aton(x),b''))
A,B='10.77.1.10','10.77.2.20';SA,SB='10.77.1.91','10.77.2.92'
SZ=int(os.environ.get('REZMIR_BENCH_MIB','16'))*1024*1024
assert 1*1024*1024<=SZ<=128*1024*1024
BLOCK=os.urandom(65536)
HZ=os.sysconf('SC_CLK_TCK')
def reserve(kind=socket.SOCK_DGRAM,ip='127.0.0.1'):
 s=socket.socket(socket.AF_INET,kind);s.bind((ip,0));return s
def unique_port(used,kind=socket.SOCK_DGRAM,ip='127.0.0.1'):
 while True:
  with reserve(kind,ip) as s:p=s.getsockname()[1]
  if p not in used:used.add(p);return p
def ticks(p):
 fields=pathlib.Path(f'/proc/{p.pid}/stat').read_text().rsplit(')',1)[1].split();return int(fields[11])+int(fields[12])
def mem(p):
 return {x.split(':')[0]:int(x.split()[1]) for x in pathlib.Path(f'/proc/{p.pid}/status').read_text().splitlines() if x.startswith(('VmRSS:','VmHWM:'))}
def send_n(s,n):
 while n:
  k=min(n,len(BLOCK));s.sendall(BLOCK[:k]);n-=k
def recv_n(s,n):
 off=0
 while off<n:
  d=s.recv(min(65536,n-off));assert d,'early EOF'
  # Check complete repeated random block, even on arbitrary TCP segmentation.
  ref=(BLOCK+BLOCK)[off%len(BLOCK):off%len(BLOCK)+len(d)]
  assert d==ref,'payload mismatch'
  off+=len(d)
def target_loop(sock,fail):
 try:
  sock.listen();sock.settimeout(60)
  while True:
   c,_=sock.accept()
   with c:
    c.settimeout(60)
    first=c.recv(1)
    if not first:continue
    assert first==b'B'
    recv_n(c,SZ);c.sendall(b'A');send_n(c,SZ)
    return
 except BaseException as e:fail.append(repr(e))
def experiment(d,cert,key,implementation,pps):
 used=set()
 target=reserve(socket.SOCK_STREAM);fail=[];threading.Thread(target=target_loop,args=(target,fail),daemon=True).start()
 user=unique_port(used,socket.SOCK_STREAM);core=unique_port(used);shim_a=unique_port(used);shim_b=unique_port(used);wa=unique_port(used,ip=A);wb=unique_port(used,ip=B)
 procs=[];bridges=[];cores=[]
 try:
  for role,receive,source,peer_recv,peer_source,wire,peer_wire,shim in [
   ('entry',A,SA,B,SB,wa,wb,shim_a),('exit',B,SB,A,SA,wb,wa,shim_b)]:
   listen=role=='exit'
   c=dict(role='listener' if listen else 'dialer',receive_ip=receive,source_ip=source,peer_receive_ip=peer_recv,peer_source_ip=peer_source,wire_port=wire,peer_wire_port=peer_wire,shim_port=shim,core_port=core,source_mode='spoof',peer_source_mode='spoof')
   if implementation=='rust':c['max_pps']=pps
   manifest=d/f'{role}-bridge.json';manifest.write_text(json.dumps(c))
   command=[BIN.parent/'rezmir-spoof-bridge'] if implementation=='rust' else [sys.executable,ROOT/'integrations/spoof/bridge.py']
   b=subprocess.Popen(command+['run',manifest,key],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);bridges.append(b);procs.append(b)
   rule=dict(name='bench',mode='direct',protocol='tcp',transport='spoof_quic',link=f'127.0.0.1:{core if listen else shim}',max_sessions=8)
   cfg=dict(role=role,ca=str(cert/role/'ca.pem'),cert=str(cert/role/'cert.pem'),key=str(cert/role/'key.pem'),rules=[rule])
   if role=='entry':rule['user_listen']=f'127.0.0.1:{user}'
   else:rule['target']=f'127.0.0.1:{target.getsockname()[1]}'
   path=d/f'{role}-core.json';path.write_text(json.dumps(cfg))
   p=subprocess.Popen([BIN,'run',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);cores.append(p);procs.append(p)
  time.sleep(1)
  for p in procs:assert p.poll() is None,'unexpected process exit'
  before=[ticks(p) for p in procs];t0=time.monotonic()
  with socket.create_connection(('127.0.0.1',user),timeout=60) as s:
   s.settimeout(60);s.sendall(b'B');send_n(s,SZ);assert s.recv(1)==b'A';t1=time.monotonic()
   recv_n(s,SZ);t2=time.monotonic()
  after=[ticks(p) for p in procs];elapsed=t2-t0
  assert not fail,fail
  result=dict(implementation=implementation,pps_limit=pps,mib_each_direction=SZ/1048576,
      upload_mbps=round(SZ*8/(t1-t0)/1e6,2),download_mbps=round(SZ*8/(t2-t1)/1e6,2),
      elapsed_s=round(elapsed,3),bridge_cpu_seconds=round(sum((after[procs.index(p)]-before[procs.index(p)])/HZ for p in bridges),3),
      core_cpu_seconds=round(sum((after[procs.index(p)]-before[procs.index(p)])/HZ for p in cores),3),
      bridge_rss_kib=[mem(p)['VmRSS'] for p in bridges],bridge_peak_kib=[mem(p)['VmHWM'] for p in bridges],
      core_rss_kib=[mem(p)['VmRSS'] for p in cores],core_peak_kib=[mem(p)['VmHWM'] for p in cores])
  print(json.dumps(result),flush=True)
 finally:
  for p in procs:
   if p.poll() is None:p.terminate()
  for p in procs:
   if p.poll() is None:p.wait(timeout=5)
  target.close()
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp);cert=d/'cert';key=d/'key.hex';key.write_text(os.urandom(32).hex());key.chmod(0o600)
 subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 cases=[('rust',25000)] if os.environ.get('REZMIR_BENCH_HIGH_ONLY')=='1' else [('python',2500),('rust',2500),('rust',25000)]
 for implementation,pps in cases:
  experiment(d,cert,key,implementation,pps)
