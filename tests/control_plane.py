#!/usr/bin/env python3
"""Loopback integration tests; no root, no public IPs, no systemd required."""
import http.client,json,os,pathlib,socket,ssl,subprocess,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(os.environ.get('REZMIR_BIN',ROOT/'target/release')).resolve()
PANEL=BIN/'rezmir-panel'; AGENT=BIN/'rezmir-agent'; CORE=BIN/'rezmir-core'
def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def wait(f,timeout=40):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        try:
            if f(): return
        except (OSError,ValueError,KeyError): pass
        time.sleep(.25)
    raise AssertionError('condition timed out')
def run(*a,**kw): return subprocess.run([str(x) for x in a],check=True,capture_output=True,text=True,**kw)
def stats(p):
    s=pathlib.Path(f'/proc/{p.pid}/status').read_text(); rss=int(next(l.split()[1] for l in s.splitlines() if l.startswith('VmRSS:')))
    a=pathlib.Path(f'/proc/{p.pid}/stat').read_text().rsplit(')',1)[1].split(); return rss,int(a[11])+int(a[12])
with tempfile.TemporaryDirectory() as d:
    base=pathlib.Path(d); mg=base/'panel'; pair=base/'pair'; pp=port(); addr=f'127.0.0.1:{pp}'
    run(ROOT/'scripts/panel-init.sh',mg,addr,addr,'localhost'); run(ROOT/'scripts/gen-certs.sh',pair)
    token=(mg/'admin-token').read_text().strip(); ctx=ssl.create_default_context(cafile=str(mg/'ca.pem')); ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    procs=[]; logs=[]
    def start(*args):
        fp=open(base/f'process-{len(procs)}.log','w+'); logs.append(fp)
        p=subprocess.Popen([str(x) for x in args],stdout=fp,stderr=fp); procs.append(p); return p
    def stop(p):
        if p.poll() is None: p.terminate(); p.wait(timeout=10)
    def rpc(method,path,body=None,key=token,expected=200,raw=False):
        conn=http.client.HTTPSConnection('127.0.0.1',pp,context=ctx,timeout=3)
        try:
            data=None if body is None else json.dumps(body)
            headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'}
            conn.request(method,path,body=data,headers=headers); r=conn.getresponse(); out=r.read(); assert r.status==expected,(path,r.status,out); return out if raw else json.loads(out)
        finally: conn.close()
    def nodes(): return {n['name']:n for n in rpc('GET','/api/v1/admin/nodes')['nodes']}
    try:
        p=start(PANEL,'serve',mg/'panel.json'); wait(lambda:rpc('GET','/health')['ok']); assert rpc('GET','/health')['version']=='0.7.0'; print('PASS TLS 1.3 health and version 0.7.0',flush=True)
        rpc('GET','/api/v1/admin/nodes',key='wrong',expected=401)
        try:
            conn=http.client.HTTPSConnection('127.0.0.1',pp,timeout=3); conn.request('GET','/health'); raise AssertionError('untrusted certificate accepted')
        except ssl.SSLCertVerificationError: pass
        finally: conn.close()
        assert b'REZMIR' in rpc('GET','/',raw=True) and b'profile' in rpc('GET','/app.js',raw=True); assert len(rpc('GET','/app.js',raw=True))>100
        print('PASS admin authentication, untrusted TLS rejected, HTML/JS',flush=True)
        for role,name in [('entry','respina'),('exit','germany')]:
            # Use CLI for real invite command; one-use bundle transferred via stdin.
            out=run(PANEL,'admin',mg/'client.json','invite',name,role).stdout
            bundle=out.splitlines()[1]; state=base/role
            run(AGENT,'join',state,input=bundle+'\n')
            fail=subprocess.run([AGENT,'join',base/(role+'-reuse')],input=bundle+'\n',text=True,capture_output=True)
            assert fail.returncode!=0
            assert (state/'agent.json').stat().st_mode&0o777==0o600
        a=start(AGENT,'run',base/'entry',CORE,pair/'entry'); b=start(AGENT,'run',base/'exit',CORE,pair/'exit')
        wait(lambda:len(nodes())==2 and all(n['online'] for n in nodes().values()))
        ns=nodes(); entry=ns['respina']['id']; exit=ns['germany']['id']; rpc('POST','/api/v1/agent/poll',{'id':entry,'telemetry':ns['respina']['telemetry']},key='0'*64,expected=401)
        print('PASS two roles, CLI invite, enrollment, one-time token, heartbeat',flush=True)
        before=[stats(x) for x in (p,a,b)]; t=time.monotonic(); time.sleep(11); after=[stats(x) for x in (p,a,b)]; elapsed=time.monotonic()-t
        for label,x,y in zip(('panel','entry agent','exit agent'),before,after): print(f'IDLE {label}: RSS {y[0]/1024:.2f} MiB, CPU {(y[1]-x[1])/os.sysconf("SC_CLK_TCK")/elapsed*100:.3f}% of one logical CPU',flush=True)
        server=socket.socket(); server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); server.bind(('127.0.0.1',0)); server.listen(16)
        def echo():
            while True:
                try:
                    c,_=server.accept()
                    with c: c.settimeout(3); data=c.recv(4096); c.sendall(data)
                except OSError: continue
        threading.Thread(target=echo,daemon=True).start()
        up,lp=port(),port(); target=server.getsockname()[1]
        spec=dict(entry=entry,exit=exit,name='phase4-test',mode='reverse',protocol='tcp',transport='tcp',profile='latency',bbr=False,user_listen=f'127.0.0.1:{up}',link_listen=f'127.0.0.1:{lp}',link_dial=f'127.0.0.1:{lp}',target=f'127.0.0.1:{target}',max_sessions=4)
        rpc('POST','/api/v1/admin/tunnel',spec)
        def live():
            with socket.create_connection(('127.0.0.1',up),timeout=2) as c:
                c.sendall(b'rezmir-phase4'); return c.recv(64)==b'rezmir-phase4'
        wait(lambda:all(n['telemetry']['core_running'] and n['telemetry']['applied_revision']==1 for n in nodes().values())); wait(live)
        print('PASS panel provisions both cores and TCP reverse echo',flush=True)
        def counted():
            sample=nodes()['respina']['telemetry'].get('rule_sample') or {}
            r=sample.get('rules',{}).get('phase4-test',{})
            return r.get('upload_bytes',0)>=13 and r.get('download_bytes',0)>=13
        wait(counted)
        print('PASS actual application-byte counters delivered via Agent heartbeat',flush=True)
        invalid=dict(name='phase4-test',mode='reverse',protocol='tcp',transport='NOT_SUPPORTED',link=spec['link_listen'],user_listen=spec['user_listen'])
        rpc('POST','/api/v1/admin/rules',{'id':entry,'enabled':True,'rules':[invalid]})
        wait(lambda:bool(nodes()['respina']['telemetry']['error']))
        assert nodes()['respina']['telemetry']['applied_revision']==1 and live()
        print('PASS invalid configuration rejected, previous tunnel still carries data',flush=True)
        stop(p); assert live(); print('PASS data plane survives panel outage',flush=True)
        stop(a); time.sleep(.5); a=start(AGENT,'run',base/'entry',CORE,pair/'entry'); wait(live); print('PASS cached config restores while panel offline',flush=True)
        p=start(PANEL,'serve',mg/'panel.json'); wait(lambda:rpc('GET','/health')['ok']); wait(lambda:all(n['online'] and n['telemetry']['core_running'] for n in nodes().values())); assert live(); print('PASS panel persistence and reconnect',flush=True)
        rpc('POST','/api/v1/admin/stop',{'id':entry}); wait(lambda:not nodes()['respina']['telemetry']['core_running'] and nodes()['respina']['telemetry']['applied_revision']==3)
        try: socket.create_connection(('127.0.0.1',up),timeout=1).close(); raise AssertionError('port still open')
        except ConnectionRefusedError: pass
        rpc('POST','/api/v1/admin/revoke',{'id':exit}); wait(lambda:b.poll() is not None and (base/'exit'/'revoked').exists()); print('PASS stop and revoke',flush=True)
    except BaseException:
        for f in logs:
            f.seek(0); print(f.read()[-3000:])
        raise
    finally:
        for p in reversed(procs): stop(p)
        for f in logs: f.close()
