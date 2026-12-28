#!/usr/bin/env python3
import argparse, importlib.util, json, os, pathlib, socket, subprocess, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(os.environ.get('REZMIR_BIN',ROOT/'target/release')).resolve()/'rezmir-core'
PROFILE=os.environ.get('REZMIR_PROFILE','balanced')
spec=importlib.util.spec_from_file_location('bench',ROOT/'tools/rezmir-bench.py'); b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);key=os.urandom(32);responder=b.Responder(0,key,udp=True);threading.Thread(target=responder.serve,daemon=True).start()
    try:
        b.connect(responder.port,b'0'*32,2)
        raise AssertionError('bad key accepted')
    except (OSError,EOFError,ValueError):pass
    print('PASS responder rejects wrong key',flush=True)
    cert=d/'cert';subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,capture_output=True)
    rules={'entry':[],'exit':[]};routes=[];used=set()
    def allocate(udp=False):
        while True:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:s.bind(('127.0.0.1',0));p=s.getsockname()[1]
            if p not in used:used.add(p);return p
    for mode in ('direct','reverse'):
        for k,bbr in [(k,False) for k in b.CARRIERS[:6]]+[('quic',True)]:
            name=f'{k}'+('-bbr' if bbr else '')+'-'+mode;u=allocate();l=allocate(k in ('quic','kcp'));udp_u=allocate(True);udp_l=allocate(k in ('quic','kcp'));routes.append(dict(name=name,mode=mode,transport=k,bbr=bbr,port=u,udp_port=udp_u))
            for role in rules:
                r=dict(name=name,mode=mode,transport=k,bbr=bbr,profile=PROFILE,protocol='tcp',link=f'127.0.0.1:{l}',max_sessions=2)
                r.update(dict(user_listen=f'127.0.0.1:{u}') if role=='entry' else dict(target=f'127.0.0.1:{responder.port}'));rules[role].append(r)
                udp_r=dict(r,name=name+'-udp',protocol='udp',link=f'127.0.0.1:{udp_l}')
                if role=='entry':udp_r['user_listen']=f'127.0.0.1:{udp_u}'
                rules[role].append(udp_r)
    ps=[];logs=[]
    try:
        for role,rs in rules.items():
            tls=cert/role;cfg=d/(role+'.json');cfg.write_text(json.dumps(dict(role=role,ca=str(tls/'ca.pem'),cert=str(tls/'cert.pem'),key=str(tls/'key.pem'),rules=rs)))
            subprocess.run([BIN,'check',cfg],check=True,capture_output=True)
            log=open(d/(role+'.log'),'w+');logs.append(log);ps.append(subprocess.Popen([BIN,'run',cfg],stdout=log,stderr=log))
        time.sleep(2)
        config=dict(routes=routes,samples=6,repeats=1,bytes=262144,timeout_seconds=12)
        result=b.run_tests(config,key,lambda i,n,name:print(f'Run {i+1}/{n}: {name}',flush=True))
        for r in result['results']:
            print('RESULT',r['name'],'RTT',r['rtt_ms'],'jitter',r['jitter_ms'],'up',r['upload_mbps'],'down',r['download_mbps'],'success',r['round_success_pct'],'loaded_p95',r['loaded_p95_ms'],'udp_success',r['udp_probe_success_pct'],r['error'],flush=True)
        print('RECOMMENDED',result['recommended'],flush=True)
        assert all(r['round_success_pct']==100 and r['probe_success_pct']==100 and r['upload_mbps']>0 and r['download_mbps']>0 and r['udp_probe_success_pct']==100 for r in result['results'])
        failed=b.measure(dict(name='unavailable',mode='direct',transport='tcp',port=allocate()),key,3,1,65536,2)
        assert failed['round_success_pct']==0 and failed['upload_mbps'] is None and b.rank([failed])['speed'] is None
        print('PASS unavailable path excluded',flush=True)
        print('PASS 14 direct/reverse variants',PROFILE,flush=True)
    except BaseException:
        for f in logs:f.seek(0); print(f.read()[-6000:])
        raise
    finally:
        for p in ps:p.terminate()
        for p in ps:p.wait(timeout=10)
        for f in logs:f.close()
        responder.close()
