#!/usr/bin/env python3
import json, pathlib, tempfile, subprocess, time, socket, http.client, re, threading, importlib.util, os
ROOT=pathlib.Path(__file__).resolve().parents[1]; tool=ROOT/'tools/rezmir-bench.py'
spec=importlib.util.spec_from_file_location('bench',tool);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td);key=d/'key';b.new_key(key);assert key.stat().st_mode&0o777==0o600
    r=b.Responder(0,b.secret(key));threading.Thread(target=r.serve,daemon=True).start()
    cfg=d/'config.json';cfg.write_text(json.dumps(dict(routes=[dict(name='test-local',transport='tcp',mode='direct',port=r.port)],samples=3,repeats=1,bytes=65536,timeout_seconds=3)))
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    p=subprocess.Popen(['python3',tool,'dashboard',cfg,'--key',key,'--port',str(port)],stdout=subprocess.PIPE,text=True)
    def request(method,path,headers={}):
        c=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
        try:c.request(method,path,headers=headers);q=c.getresponse();return q.status,q.read()
        finally:c.close()
    try:
        assert p.stdout.readline().strip()==f'http://127.0.0.1:{port}/'
        code,html=request('GET','/');assert code==200 and b'REZMIR' in html
        nonce=re.search(rb"'X-Rezmir-Nonce':'([^']+)'",html)[1].decode();assert request('POST','/run')[0]==403
        assert request('GET','/',{'Host':'evil.example'})[0]==403
        assert request('POST','/run',{'X-Rezmir-Nonce':nonce})[0]==202
        assert request('POST','/run',{'X-Rezmir-Nonce':nonce})[0]==409
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            status=json.loads(request('GET','/status')[1])
            if not status['running']:break
            time.sleep(.15)
        assert status['report'] and status['report']['recommended']['speed']=='test-local';assert status['report']['results'][0]['round_success_pct']==100
        print('PASS dashboard GET, local Host guard, nonce, concurrent-test guard, real run and recommendation')
        subprocess.run(['python3',tool,'prepare','--entry-ip','127.0.0.1','--exit-ip','127.0.0.1','--entry-tls','/tmp/entry','--exit-tls','/tmp/exit','--output',d/'generated','--udp'],check=True,capture_output=True)
        entry=json.loads((d/'generated/entry.json').read_text());ex=json.loads((d/'generated/exit.json').read_text());cfg=json.loads((d/'generated/benchmark.json').read_text());assert len(b.validate(cfg)[0])==14 and len(entry['rules'])==len(ex['rules'])==28
        assert all(x['user_listen'].startswith('127.0.0.1:') for x in entry['rules']);assert all(x['target'].startswith('127.0.0.1:') for x in ex['rules']);print('PASS generated isolated direct/reverse configs and bounded local addresses')
    finally:p.terminate();p.wait(timeout=5);r.close()
