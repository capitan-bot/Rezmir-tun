#!/usr/bin/env python3
"""A/B benchmark of normal carriers over an in-process delayed loopback proxy.
No raw sockets, no route changes, no root. This is a synthetic link, not WAN proof.
"""
import argparse,asyncio,importlib.util,json,os,pathlib,socket,subprocess,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('bench',ROOT/'tools/rezmir-bench.py'); bench=importlib.util.module_from_spec(spec);spec.loader.exec_module(bench)
class Relay:
    def __init__(self,delay,loss_every=0):
        self.delay=delay;self.loss_every=loss_every;self.loop=asyncio.new_event_loop();self.thread=threading.Thread(target=self.loop.run_forever,daemon=True);self.thread.start();self.objects=[]
    def add(self,udp,target):
        async def make():
            if not udp:
                async def connection(reader,writer):
                    try:remote_r,remote_w=await asyncio.open_connection('127.0.0.1',target)
                    except OSError:writer.close();return
                    async def pump(r,w):
                        # Pipeline a bounded queue: delay bytes without sleeping once per chunk
                        # in the read loop, so BDP/window comparisons remain meaningful.
                        q=asyncio.Queue(64)
                        async def read():
                            while True:
                                data=await r.read(65536);await q.put((self.loop.time()+self.delay,data))
                                if not data:return
                        async def write():
                            while True:
                                deadline,data=await q.get();await asyncio.sleep(max(0,deadline-self.loop.time()))
                                if not data:
                                    if w.can_write_eof():w.write_eof()
                                    return
                                w.write(data);await w.drain()
                        tasks=[asyncio.create_task(read()),asyncio.create_task(write())]
                        try:await asyncio.gather(*tasks)
                        finally:
                            for t in tasks:t.cancel()
                    tasks=[asyncio.create_task(pump(reader,remote_w)),asyncio.create_task(pump(remote_r,writer))]
                    try:await asyncio.gather(*tasks)
                    except (OSError,ConnectionError):pass
                    finally:
                        for t in tasks:t.cancel()
                        writer.close();remote_w.close()
                server=await asyncio.start_server(connection,'127.0.0.1',0);self.objects.append(server);return server.sockets[0].getsockname()[1]
            parent=self; ports={};pending={}; seen=[0,0]
            def drop(direction):
                seen[direction]+=1;return parent.loss_every>0 and seen[direction]%parent.loss_every==0
            class Back(asyncio.DatagramProtocol):
                def __init__(self,peer):self.peer=peer
                def datagram_received(self,data,addr):
                    if not drop(1):parent.loop.call_later(parent.delay,front.sendto,data,self.peer)
            class Front(asyncio.DatagramProtocol):
                def datagram_received(self,data,peer):
                    if drop(0):return
                    if peer in ports:parent.loop.call_later(parent.delay,ports[peer].sendto,data);return
                    if peer in pending:
                        if len(pending[peer])<64:pending[peer].append(data)
                        return
                    if len(ports)+len(pending)>=128:return
                    pending[peer]=[data]
                    async def open_peer():
                        try:
                            tr,_=await parent.loop.create_datagram_endpoint(lambda:Back(peer),remote_addr=('127.0.0.1',target));ports[peer]=tr;parent.objects.append(tr)
                            for x in pending.pop(peer):parent.loop.call_later(parent.delay,tr.sendto,x)
                        except OSError:pending.pop(peer,None)
                    parent.loop.create_task(open_peer())
            front,_=await self.loop.create_datagram_endpoint(Front,local_addr=('127.0.0.1',0));self.objects.append(front);return front.get_extra_info('sockname')[1]
        return asyncio.run_coroutine_threadsafe(make(),self.loop).result(10)
    def close(self):
        async def done():
            for x in self.objects:x.close()
            tasks=[t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
        asyncio.run_coroutine_threadsafe(done(),self.loop).result(10);self.loop.call_soon_threadsafe(self.loop.stop);self.thread.join(3);self.loop.close()
def stats(pid):
    proc=pathlib.Path('/proc')/str(pid); lines=(proc/'status').read_text().splitlines();stat=(proc/'stat').read_text().rsplit(')',1)[1].split();return int(next(x.split()[1] for x in lines if x.startswith('VmRSS:'))),(int(stat[11])+int(stat[12]))/os.sysconf('SC_CLK_TCK')
def run(binary,delay,profile,label,only=None,loss_every=0):
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td);key=os.urandom(32);responder=bench.Responder(0,key);threading.Thread(target=responder.serve,daemon=True).start();relay=Relay(delay,loss_every);cert=d/'cert';subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,capture_output=True)
        allocated=set();routes=[];rules={'entry':[],'exit':[]};ps=[];logs=[]
        def port(udp=False):
            while True:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));p=s.getsockname()[1]
                if p not in allocated:allocated.add(p);return p
        try:
            for mode in ('direct','reverse'):
                for k,bbr in [(x,False) for x in bench.CARRIERS[:6]]+[('quic',True)]:
                    if only and k not in only:continue
                    name=k+('-bbr' if bbr else '')+'-'+mode;u=port();link=port(k in ('quic','kcp'));dial=relay.add(k in ('quic','kcp'),link);allocated.add(dial);routes.append(dict(name=name,mode=mode,transport=k,bbr=bbr,port=u))
                    for role in rules:
                        listen=(role=='entry')==(mode=='reverse');r=dict(name=name,mode=mode,transport=k,bbr=bbr,protocol='tcp',link=f'127.0.0.1:{link if listen else dial}',max_sessions=2)
                        if profile:r['profile']=profile
                        r.update(dict(user_listen=f'127.0.0.1:{u}') if role=='entry' else dict(target=f'127.0.0.1:{responder.port}'));rules[role].append(r)
            for role,rs in rules.items():
                tls=cert/role;cfg=d/(role+'.json');cfg.write_text(json.dumps(dict(role=role,ca=str(tls/'ca.pem'),cert=str(tls/'cert.pem'),key=str(tls/'key.pem'),rules=rs)));subprocess.run([binary,'check',cfg],check=True,capture_output=True)
                log=open(d/(role+'.log'),'w+');logs.append(log);ps.append(subprocess.Popen([binary,'run',cfg],stdout=log,stderr=log))
            time.sleep(3);before=[stats(p.pid) for p in ps];started=time.monotonic()
            result=bench.run_tests(dict(routes=routes,samples=6,repeats=1,bytes=1048576,timeout_seconds=15),key,lambda i,n,name:print(f'{label} [{i+1}/{n}] {name}',flush=True))
            elapsed=time.monotonic()-started;after=[stats(p.pid) for p in ps];result['resource']={'rss_kib_before': [r[0] for r in before],'rss_kib_after':[r[0] for r in after],'cpu_seconds':round(sum(z[1]-a[1] for a,z in zip(before,after)),3),'elapsed_seconds':round(elapsed,3)}
            for r in result['results']:print(label,r['name'],'rtt',r['rtt_ms'],'jitter',r['jitter_ms'],'up',r['upload_mbps'],'down',r['download_mbps'],'success',r['round_success_pct'],r['error'],flush=True)
            print(label,'resource',result['resource'],flush=True)
            return result
        finally:
            for p in ps:p.terminate()
            for p in ps:p.wait(timeout=10)
            for f in logs:f.close()
            relay.close();responder.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--old');p.add_argument('--new',required=True);p.add_argument('--delay-ms',type=float,default=25);p.add_argument('--output',required=True);p.add_argument('--only',nargs='+',choices=bench.CARRIERS[:6]);p.add_argument('--loss-every',type=int,default=0);p.add_argument('--profile',choices=('eco','balanced','speed','latency','legacy'),default='balanced');a=p.parse_args();out=pathlib.Path(a.output)
    results={}
    if a.old:
        results['before']=run(pathlib.Path(a.old).resolve(),a.delay_ms/1000,None,'before',a.only,a.loss_every);out.write_text(json.dumps(results,indent=2))
    results['after']=run(pathlib.Path(a.new).resolve(),a.delay_ms/1000,a.profile,'after',a.only,a.loss_every);out.write_text(json.dumps(results,indent=2));
    assert all(r['round_success_pct']==100 for r in results['after']['results']), 'new core did not finish all routes'
