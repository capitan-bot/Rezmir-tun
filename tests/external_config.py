#!/usr/bin/env python3
import json, pathlib, socket, subprocess, sys, tempfile, os
ROOT=pathlib.Path(__file__).resolve().parents[1]
PAIR=ROOT/'integrations/paqet/pair.py'
AUDIT=ROOT/'integrations/provider/source_audit.py'
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);secret=d/'secret';secret.write_text('unit-test-only-secret-not-for-production');secret.chmod(0o600)
    m=json.loads((ROOT/'integrations/paqet/pair.example.json').read_text());manifest=d/'manifest.json'
    for mode in ('direct','reverse'):
        m['mode']=mode;manifest.write_text(json.dumps(m));out=d/mode
        subprocess.run([sys.executable,PAIR,'generate',manifest,secret,out],check=True)
        links=json.loads((out/'core-links.json').read_text())
        client='entry' if mode=='direct' else 'exit';server='exit' if mode=='direct' else 'entry'
        c=json.loads((out/f'{client}.yaml').read_text());s=json.loads((out/f'{server}.yaml').read_text())
        assert c['role']=='client' and s['role']=='server' and not c['socks5']
        assert c['forward'][0]['listen']==links[client]['link']
        assert c['forward'][0]['target']==links[server]['link']
        assert c['server']['addr']==f"{m[server]['ipv4']}:{m['wire_port']}"
        assert c['transport']['kcp']['key']==s['transport']['kcp']['key']==secret.read_text()
        assert all((p.stat().st_mode&0o777)==0o600 for p in out.iterdir())
        assert subprocess.run([sys.executable,PAIR,'generate',manifest,secret,out],capture_output=True).returncode!=0
        print('PASS paired secure config',mode)
    m['wire_port']=443;manifest.write_text(json.dumps(m))
    assert subprocess.run([sys.executable,PAIR,'generate',manifest,secret,d/'bad'],capture_output=True).returncode!=0
    print('PASS invalid wire port rejected')
    cert=d/'cert';subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    server=subprocess.Popen([sys.executable,AUDIT,'listen','--role','entry','--cert-dir',str(cert/'entry'),'--address','127.0.0.1','--port',str(port)],stdout=subprocess.PIPE,text=True)
    try:
        assert server.stdout.readline().startswith('Waiting')
        out=subprocess.check_output([sys.executable,AUDIT,'connect','--role','exit','--cert-dir',str(cert/'exit'),'--address','127.0.0.1','--port',str(port),'--source','127.0.0.2','--expect','127.0.0.2'],text=True)
        result=json.loads(out);assert result['match'] and result['observed_source']=='127.0.0.2'
        assert server.wait(timeout=10)==0
        print('PASS authenticated source observation 127.0.0.2')
    finally:
        if server.poll() is None:server.terminate();server.wait(timeout=5)
