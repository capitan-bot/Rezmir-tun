#!/usr/bin/env python3
"""Bounded, opt-in performance tests through existing local tunnel ports."""
import argparse, concurrent.futures, hmac, http.server, ipaddress, json, math, os, pathlib, secrets, socket, statistics, struct, threading, time
MAX_BYTES=16*1024*1024
CHUNK=65536
MAGIC=b'RZB1'
CARRIERS=('tcp','tcpmux','ws','wss','quic','kcp','smart','paqet','provider_relay','spoof_quic','bridge_quic')
def secret(path):
    p=pathlib.Path(path)
    if p.stat().st_mode & 0o077: raise ValueError('key file must be private (0600)')
    k=bytes.fromhex(p.read_text().strip())
    if len(k)!=32: raise ValueError('expected 32-byte key')
    return k
def new_key(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32)+'\n')
def recv_exact(s,n,deadline):
    out=bytearray(n); view=memoryview(out)
    while view:
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError('deadline')
        s.settimeout(left); got=s.recv_into(view)
        if not got:raise EOFError('unexpected EOF')
        view=view[got:]
    return out
def send(s,buf,deadline):
    left=deadline-time.monotonic()
    if left<=0:raise TimeoutError('deadline')
    s.settimeout(left);s.sendall(buf)
def responder_client(s,key):
    with s:
        s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        end=time.monotonic()+120
        if not hmac.compare_digest(recv_exact(s,36,min(end,time.monotonic()+5)),MAGIC+key):return
        send(s,b'K',end)
        for _ in range(256):
            deadline=min(end,time.monotonic()+20)
            cmd=bytes(recv_exact(s,5,deadline)); op=cmd[:1]; n=struct.unpack('!I',cmd[1:])[0]
            if op==b'P' and n==16:send(s,recv_exact(s,n,deadline),deadline)
            elif op==b'U' and 1<=n<=MAX_BYTES:
                left=n
                while left:
                    size=min(left,CHUNK);recv_exact(s,size,deadline);left-=size
                send(s,b'K',deadline)
            elif op==b'D' and 1<=n<=MAX_BYTES:
                block=os.urandom(CHUNK);left=n
                while left:
                    size=min(left,CHUNK);send(s,block[:size],deadline);left-=size
            else:return
class Responder:
    def __init__(self,port,key,udp=False):
        self.key=key;self.s=socket.socket();self.s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);self.s.bind(('127.0.0.1',port));self.s.listen(8);self.s.settimeout(.5);self.port=self.s.getsockname()[1];self.stop=threading.Event();self.slots=threading.BoundedSemaphore(4);self.udp=None
        if udp:
            self.udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);self.udp.bind(('127.0.0.1',self.port));self.udp.settimeout(.5)
    def serve(self):
        def udp_echo():
            while not self.stop.is_set():
                try:
                    data,peer=self.udp.recvfrom(1024)
                    if len(data)==52 and hmac.compare_digest(data[:36],MAGIC+self.key):self.udp.sendto(data,peer)
                except socket.timeout:continue
                except OSError:break
        if self.udp:threading.Thread(target=udp_echo,daemon=True).start()
        def worker(c):
            try:responder_client(c,self.key)
            except (OSError,EOFError,ValueError):pass
            finally:self.slots.release()
        while not self.stop.is_set():
            try:c,_=self.s.accept()
            except socket.timeout:continue
            except OSError:break
            if not self.slots.acquire(False):c.close();continue
            threading.Thread(target=worker,args=(c,),daemon=True).start()
    def close(self):
        self.stop.set();self.s.close()
        if self.udp:self.udp.close()
def validate(config):
    routes=config['routes']; samples=config.get('samples',12); repeats=config.get('repeats',3); size=config.get('bytes',2*1024*1024); timeout=config.get('timeout_seconds',12)
    if not (isinstance(routes,list) and 1<=len(routes)<=32 and 3<=samples<=40 and 1<=repeats<=3 and 65536<=size<=MAX_BYTES and 2<=timeout<=20):raise ValueError('test limits exceeded')
    names=set();ports=set()
    for r in routes:
        if r['name'] in names or r['port'] in ports or not (isinstance(r['port'],int) and 1<=r['port']<=65535) or r['transport'] not in CARRIERS or r['mode'] not in ('direct','reverse'):raise ValueError('duplicate/invalid route')
        if not isinstance(r['name'],str) or not 1<=len(r['name'])<=80:raise ValueError('invalid route name')
        names.add(r['name']);ports.add(r['port'])
        if 'udp_port' in r:
            if not isinstance(r['udp_port'],int) or not 1<=r['udp_port']<=65535 or r['udp_port'] in ports:raise ValueError('invalid UDP test port')
            ports.add(r['udp_port'])
    return routes,samples,repeats,size,timeout
def connect(port,key,t):
    start=time.monotonic(); s=socket.create_connection(('127.0.0.1',port),timeout=t)
    try:
        s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); end=start+t; send(s,MAGIC+key,end)
        if recv_exact(s,1,end)!=b'K':raise ValueError('responder refused')
        return s,(time.monotonic()-start)*1000
    except BaseException:s.close();raise
def udp_probe(port,key,samples,t):
    times=[]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.connect(('127.0.0.1',port))
        def probe(timeout):
            data=MAGIC+key+secrets.token_bytes(16);start=time.monotonic();end=start+timeout
            s.send(data)
            while time.monotonic()<end:
                s.settimeout(max(.001,end-time.monotonic()))
                try:
                    if s.recv(1024)==data:return (time.monotonic()-start)*1000
                except OSError:break
            return None
        # First probe is tunnel setup/warmup; explicitly excluded from the sample count.
        try:probe(min(t,8))
        except OSError:pass
        for _ in range(samples):
            try:ms=probe(min(t,1.5))
            except OSError:ms=None
            if ms is not None:times.append(ms)
            time.sleep(.025)
    return {'udp_probe_success_pct':round(100*len(times)/samples,2),'udp_missed_probes':samples-len(times),'udp_samples':samples,'udp_rtt_ms':round(statistics.median(times),3) if times else None,'udp_p95_ms':round(sorted(times)[math.ceil(.95*len(times))-1],3) if times else None,'udp_jitter_ms':round(statistics.median(abs(a-z) for a,z in zip(times,times[1:])),3) if len(times)>1 else None}

def bulk(s,op,size,t,block):
    start=time.monotonic();end=start+t;send(s,op+struct.pack('!I',size),end);left=size
    while left:
        n=min(left,CHUNK)
        if op==b'U':send(s,block[:n],end)
        else:recv_exact(s,n,end)
        left-=n
    if op==b'U' and recv_exact(s,1,end)!=b'K':raise ValueError('upload not acknowledged')
    finish=time.monotonic()
    return size*8/max(finish-start,1e-6)/1e6,start,finish

def measure(route,key,samples,repeats,size,t):
    latency=[];variation=[];loaded=[];setup=[];ups=[];downs=[];sizes_up=[];sizes_down=[]; failures=0; error=None; block=os.urandom(CHUNK)
    for _ in range(repeats):
        s=None
        try:
            s,ms=connect(route['port'],key,t);setup.append(ms);round_latency=[]
            for i in range(samples):
                stamp=time.monotonic();end=stamp+t; nonce=secrets.token_bytes(16);send(s,b'P'+struct.pack('!I',16)+nonce,end)
                if recv_exact(s,16,end)!=nonce:raise ValueError('invalid probe echo')
                sample=(time.monotonic()-stamp)*1000;latency.append(sample);round_latency.append(sample)
                if len(round_latency)>1:variation.append(abs(round_latency[-1]-round_latency[-2]))
                time.sleep(.025)
            # A small pilot limits the test size for slower links, without assuming failure
            # merely because a large fixed transfer cannot finish. Rates are never estimated
            # from the pilot: the following measured transfers produce the reported goodput.
            pilot={op:bulk(s,op,CHUNK,t,block)[0] for op in (b'U',b'D')}
            chosen_sizes={op:min(size,max(CHUNK,int(rate*1e6/8*min(4,t/3)))) for op,rate in pilot.items()}
            # A separate, already connected probe stream measures RTT while bulk traffic flows.
            # Never score a loaded sample unless its time interval overlaps a bulk transfer.
            load_socket=None; load_samples=[]; intervals=[]; done=threading.Event(); probe_thread=None
            try:
                load_socket,_=connect(route['port'],key,t)
                def load_probe():
                    while not done.is_set() and len(load_samples)<256:
                        begin=time.monotonic();end=begin+t;nonce=secrets.token_bytes(16)
                        try:
                            send(load_socket,b'P'+struct.pack('!I',16)+nonce,end)
                            if recv_exact(load_socket,16,end)!=nonce:break
                            finish=time.monotonic();load_samples.append((begin,finish,(finish-begin)*1000))
                        except (OSError,EOFError,ValueError):break
                        done.wait(.025)
                probe_thread=threading.Thread(target=load_probe,daemon=True);probe_thread.start()
            except (OSError,EOFError,ValueError):pass
            try:
                for op,values in [(b'U',ups),(b'D',downs)]:
                    n=chosen_sizes[op];mbps,stamp,finish=bulk(s,op,n,t,block);intervals.append((stamp,finish));values.append(mbps)
                    (sizes_up if op==b'U' else sizes_down).append(n)
            finally:
                done.set()
                if probe_thread:probe_thread.join(timeout=t+.5)
                if load_socket:load_socket.close()
                loaded.extend(ms for a,z,ms in load_samples if any(a<end and z>start for start,end in intervals))
            failures+=0
        except (OSError,EOFError,ValueError) as e:failures+=1;error=str(e)[:160]
        finally:
            if s:s.close()
        time.sleep(.25)
    med=lambda a:round(statistics.median(a),3) if a else None
    p95=lambda a:round(sorted(a)[math.ceil(.95*len(a))-1],3) if a else None
    # Adjacent completed probe variation; TCP retries are not physical packet loss.
    jitter=variation
    return {**route,'rtt_ms':med(latency),'p95_ms':p95(latency),'jitter_ms':med(jitter),'loaded_p95_ms':p95(loaded),'loaded_samples':len(loaded),'setup_ms':med(setup),'upload_mbps':med(ups),'download_mbps':med(downs),'probe_success_pct':round(100*len(latency)/(samples*repeats),2),'round_success_pct':round(100*(repeats-failures)/repeats,2),'error':error,'repeats':repeats,'max_bytes_per_direction':size,'upload_test_bytes':sizes_up,'download_test_bytes':sizes_down}
def rank(rows):
    valid=[r for r in rows if r['round_success_pct']==100 and r['probe_success_pct']==100 and r['upload_mbps'] is not None and r['download_mbps'] is not None]
    if not valid:return {k:None for k in ('balanced','speed','gaming','upload','download','under_load')}
    # Profiles rank only fully successful routes. Balanced normalizes against the measured set.
    max_speed=max(min(r['upload_mbps'],r['download_mbps']) for r in valid) or 1
    min_rtt=min(max(r['p95_ms'],.01) for r in valid)
    for r in valid:r['balanced_score']=round(100*(.55*min(r['upload_mbps'],r['download_mbps'])/max_speed+.30*min_rtt/max(r['p95_ms'],.01)+.15/(1+r['jitter_ms'])),2)
    loaded=[r for r in valid if r.get('loaded_samples',0)>=3]
    use_udp=all('udp_probe_success_pct' in r for r in valid)
    gaming=[r for r in valid if r['udp_probe_success_pct']==100] if use_udp else valid
    game_winner=min(gaming,key=lambda r:(r['udp_p95_ms']+(r['udp_jitter_ms'] or 0)) if use_udp else r['p95_ms']+r['jitter_ms'])['name'] if gaming else None
    return {'balanced':max(valid,key=lambda r:r['balanced_score'])['name'],'speed':max(valid,key=lambda r:min(r['upload_mbps'],r['download_mbps']))['name'],'gaming':game_winner,'upload':max(valid,key=lambda r:r['upload_mbps'])['name'],'download':max(valid,key=lambda r:r['download_mbps'])['name'],'under_load':min(loaded,key=lambda r:r['loaded_p95_ms'])['name'] if len(loaded)>=2 else None}
def run_tests(config,key,progress=lambda *_:None):
    routes,samples,repeats,size,t=validate(config); rows=[]
    for i,r in enumerate(routes):
        progress(i,len(routes),r['name']);row=measure(r,key,samples,repeats,size,t)
        if 'udp_port' in r:row.update(udp_probe(r['udp_port'],key,samples,t))
        rows.append(row)
    winners=rank(rows)
    hints={profile:next(({'transport':r['transport'],'mode':r['mode'],'bbr':r.get('bbr',False),'profile':r.get('profile','balanced')} for r in rows if r['name']==name),None) for profile,name in winners.items()}
    return {'schema':1,'measured_unix':int(time.time()),'method':'TCP application payload through preconfigured local tunnel; not physical packet loss','results':rows,'recommended':winners,'settings_hints':hints}
def prepare(args):
    entry=str(ipaddress.IPv4Address(args.entry_ip));exit=str(ipaddress.IPv4Address(args.exit_ip));out=pathlib.Path(args.output);out.mkdir(mode=0o700)
    variants=[(k,False) for k in CARRIERS[:6]]+[('quic',True)]; rules={'entry':[],'exit':[]};routes=[]
    count=28 if args.udp else 14
    if not (1024<=args.user_base<=65536-count and 1024<=args.link_base<=65536-count and 1024<=args.target_port<=65535):raise ValueError('port range invalid')
    if set(range(args.user_base,args.user_base+count))&set(range(args.link_base,args.link_base+count)) or args.target_port in range(args.user_base,args.user_base+count) or args.target_port in range(args.link_base,args.link_base+count):raise ValueError('test port overlap')
    for mode in ('direct','reverse'):
        for k,bbr in variants:
            i=len(routes); name=f'bench-{k}'+('-bbr' if bbr else '')+'-'+mode; u=args.user_base+i;l=args.link_base+i
            routes.append({'name':name,'mode':mode,'transport':k,'bbr':bbr,'profile':args.profile,'port':u})
            for role in rules:
                r={'name':name,'mode':mode,'protocol':'tcp','transport':k,'bbr':bbr,'profile':args.profile,'max_sessions':2,'link':f'{exit if mode=="direct" else entry}:{l}'}
                r.update({'user_listen':f'127.0.0.1:{u}'} if role=='entry' else {'target':f'127.0.0.1:{args.target_port}'})
                rules[role].append(r)
                if args.udp:
                    udp_r=dict(r,name=name+'-udp',protocol='udp',link=f'{exit if mode=="direct" else entry}:{l+14}')
                    if role=='entry':udp_r['user_listen']=f'127.0.0.1:{u+14}'
                    rules[role].append(udp_r)
            if args.udp:routes[-1]['udp_port']=u+14
    for role in rules:
        tls=pathlib.Path(args.entry_tls if role=='entry' else args.exit_tls)
        cfg={'role':role,'ca':str(tls/'ca.pem'),'cert':str(tls/'cert.pem'),'key':str(tls/'key.pem'),'rules':rules[role]}
        (out/(role+'.json')).write_text(json.dumps(cfg,indent=2)+'\n')
    (out/'benchmark.json').write_text(json.dumps({'routes':routes,'samples':12,'repeats':3,'bytes':2097152,'timeout_seconds':12},indent=2)+'\n')
    print('Created isolated configs; check port availability and firewall before starting both test cores.')
def dashboard(config,key,port):
    validate(config); nonce=secrets.token_urlsafe(24); lock=threading.Lock(); state={'running':False,'progress':'آماده','report':None,'error':None}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def allowed(self):return self.headers.get('Host') in (f'127.0.0.1:{port}',f'localhost:{port}')
        def reply(self,status,data,typ='application/json'):
            if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False).encode()
            self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'");self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if not self.allowed():return self.reply(403,{'error':'host rejected'})
            if self.path=='/':return self.reply(200,(pathlib.Path(__file__).with_name('benchmark.html').read_text().replace('__NONCE__',nonce)).encode(),'text/html; charset=utf-8')
            if self.path=='/status':
                with lock:body=dict(state)
                return self.reply(200,body)
            self.reply(404,{'error':'not found'})
        def do_POST(self):
            if not self.allowed() or self.headers.get('X-Rezmir-Nonce')!=nonce:return self.reply(403,{'error':'request rejected'})
            if self.path not in ('/run','/run?profile=deep') or self.headers.get('Content-Length','0')!='0':return self.reply(400,{'error':'invalid request'})
            with lock:
                if state['running']:return self.reply(409,{'error':'test already running'})
                state.update(running=True,progress='در حال شروع',error=None,report=None)
            chosen=dict(config)
            if self.path.endswith('profile=deep'):chosen.update(samples=24,repeats=3,bytes=8*1024*1024,timeout_seconds=20)
            def progress(i,n,name):
                with lock:state['progress']=f'{i+1}/{n} · {name}'
            def worker():
                try:
                    report=run_tests(chosen,key,progress)
                    with lock:state.update(report=report,progress='پایان آزمایش')
                except Exception as e:
                    with lock:state.update(error=str(e),progress='خطا')
                finally:
                    with lock:state['running']=False
            threading.Thread(target=worker,daemon=True).start();self.reply(202,{'ok':True})
    # Single HTTP worker + one bounded benchmark job. Local only; use SSH forwarding.
    with http.server.HTTPServer(('127.0.0.1',port),Handler) as server:
        print(f'http://127.0.0.1:{port}/',flush=True);server.serve_forever()
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('keygen');q.add_argument('key')
    q=sub.add_parser('responder');q.add_argument('--key',required=True);q.add_argument('--port',type=int,default=9191);q.add_argument('--udp',action='store_true')
    for cmd in ('run','dashboard'):
        q=sub.add_parser(cmd);q.add_argument('config');q.add_argument('--key',required=True)
        if cmd=='run':q.add_argument('--output')
        else:q.add_argument('--port',type=int,default=8765)
    q=sub.add_parser('prepare');q.add_argument('--entry-ip',required=True);q.add_argument('--exit-ip',required=True);q.add_argument('--entry-tls',required=True);q.add_argument('--exit-tls',required=True);q.add_argument('--output',required=True);q.add_argument('--user-base',type=int,default=19000);q.add_argument('--link-base',type=int,default=19100);q.add_argument('--target-port',type=int,default=9191);q.add_argument('--udp',action='store_true');q.add_argument('--profile',choices=('eco','balanced','speed','latency','legacy'),default='balanced')
    a=p.parse_args()
    if a.command=='keygen':new_key(a.key)
    elif a.command=='prepare':prepare(a)
    elif a.command=='responder':
        r=Responder(a.port,secret(a.key),a.udp);print(f'Responder listening on loopback {r.port}',flush=True)
        try:r.serve()
        finally:r.close()
    elif a.command=='dashboard':dashboard(json.loads(pathlib.Path(a.config).read_text()),secret(a.key),a.port)
    else:
        result=run_tests(json.loads(pathlib.Path(a.config).read_text()),secret(a.key),lambda i,n,name:print(f'[{i+1}/{n}] {name}',file=__import__('sys').stderr,flush=True)); data=json.dumps(result,indent=2)
        if a.output:pathlib.Path(a.output).write_text(data+'\n')
        print(data)
if __name__=='__main__':main()
