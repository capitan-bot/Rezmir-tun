#!/usr/bin/env python3
"""Actual locally authenticated API and data plane. Telegram transport is mocked only in this test."""
import copy,http.client,json,os,pathlib,socket,ssl,subprocess,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(os.environ.get('REZMIR_BIN',ROOT/'target/release')).resolve()
def run(*a,**kw): return subprocess.run([str(x) for x in a],check=True,capture_output=True,text=True,**kw)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def wait(fn,timeout=50):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            if fn():return
        except (OSError,ValueError,KeyError):pass
        time.sleep(.25)
    raise AssertionError('condition timeout')
def echo_server(prefix):
    s=socket.socket();s.bind(('127.0.0.1',0));s.listen(16)
    def loop():
        while True:
            try:
                c,_=s.accept()
                with c:c.settimeout(3);c.sendall(prefix+c.recv(100))
            except OSError:continue
    threading.Thread(target=loop,daemon=True).start()
    return s
with tempfile.TemporaryDirectory() as d:
    base=pathlib.Path(d); mg=base/'panel'; pair=base/'tls'; pp=port();addr=f'127.0.0.1:{pp}'
    run(ROOT/'scripts/panel-init.sh',mg,addr,addr,'localhost');run(ROOT/'scripts/gen-certs.sh',pair)
    token=(mg/'admin-token').read_text().strip();ctx=ssl.create_default_context(cafile=str(mg/'ca.pem'))
    # Mock external Telegram receipt by an isolated executable. Real network is never contacted.
    mock=base/'mock-bin';mock.mkdir();curl=mock/'curl';curl.write_text('''#!/usr/bin/env python3
import sys,json,pathlib
cfg=sys.stdin.read()
assert "--config" in sys.argv and "https://api.telegram.org/bot" in cfg
assert not any("abcdefghijklmnopqrstuvwxyz" in a for a in sys.argv)
if "1234567:abcdefghijklmnopqrstuvwxyz_AB-9" in cfg:
 print(json.dumps({"ok":True,"result":{"chat":{"id":12345}}}))
else:
 sys.exit(22)
''');curl.chmod(0o755)
    env=dict(os.environ,PATH=str(mock)+os.pathsep+os.environ['PATH'])
    procs=[];logs=[]
    def start(*args,environment=None):
        f=open(base/f'process-{len(procs)}.log','w+');logs.append(f)
        p=subprocess.Popen([str(x) for x in args],stdout=f,stderr=f,env=environment);procs.append(p);return p
    def rpc(method,path,body=None,expected=200,key=token):
        c=http.client.HTTPSConnection('127.0.0.1',pp,context=ctx,timeout=10)
        try:
            c.request(method,path,body=None if body is None else json.dumps(body),headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
            res=c.getresponse();raw=res.read();assert res.status==expected,(res.status,raw);return json.loads(raw)
        finally:c.close()
    def get(x,**kw):return rpc('GET','/api/v1/admin/'+x,**kw)
    def post(x,v,**kw):return rpc('POST','/api/v1/admin/'+x,v,**kw)
    def ws():return get('workspace')
    def ops():return get('ops/status')
    def ready():
        return all(n['online'] and n['telemetry']['core_running'] and n['telemetry']['applied_revision']==n['desired_revision'] for n in ws()['nodes'])
    try:
        p=start(BIN/'rezmir-panel','serve',mg/'panel.json',environment=env);wait(lambda:rpc('GET','/health')['ok'])
        run('python3',ROOT/'installer/check-panel.py',mg/'panel.json','0.6.0')
        get('ops/status',key='wrong',expected=401);post('ops/backup-now',{},key='wrong',expected=401)
        wait(lambda:len(ops()['backups'])>=1)
        assert ops()['schedule']=='daily';print('PASS verified TLS installer health check, authenticated operations, automatic initial daily backup',flush=True)
        for role,name in [('entry','respina'),('exit','germany')]:
            b=post('invites',{'role':role,'name':name,'ttl_secs':600})['bundle']
            run(BIN/'rezmir-agent','join',base/role,input=b+'\n')
        for role in ['entry','exit']:start(BIN/'rezmir-agent','run',base/role,BIN/'rezmir-core',pair/role)
        wait(lambda:len(ws()['nodes'])==2 and all(n['online'] for n in ws()['nodes']))
        external=[line for line in pathlib.Path('/proc/net/dev').read_text().splitlines() if ':' in line and line.split(':')[0].strip()!='lo']
        if external:
            assert all('host_rx_bytes' in n['telemetry'] and 'host_tx_bytes' in n['telemetry'] for n in ws()['nodes'])
        else:
            assert all('host_rx_bytes' not in n['telemetry'] for n in ws()['nodes'])
            print('PASS host telemetry correctly unavailable on loopback-only test environment',flush=True)
        n={n['role']:n for n in ws()['nodes']}
        s1=echo_server(b'one:');s2=echo_server(b'two:');up,lp,lp2=port(),port(),port()
        spec=dict(entry=n['entry']['id'],exit=n['exit']['id'],name='main',mode='reverse',protocol='tcp',transport='tcp',profile='balanced',bbr=False,user_listen=f'127.0.0.1:{up}',link_listen=f'127.0.0.1:{lp}',link_dial=f'127.0.0.1:{lp}',target=f'127.0.0.1:{s1.getsockname()[1]}',max_sessions=4)
        one=post('tunnel',spec)['id'];two=post('tunnel',dict(spec,name='standby',standby=True,link_listen=f'127.0.0.1:{lp2}',link_dial=f'127.0.0.1:{lp2}',target=f'127.0.0.1:{s2.getsockname()[1]}'))['id']
        def live(prefix):
            with socket.create_connection(('127.0.0.1',up),timeout=2) as c:
                c.sendall(b'test');return c.recv(64)==prefix+b'test'
        wait(ready);wait(lambda:live(b'one:'))
        w=ws();assert all(len(n['rules'])==1 and len(n['paused'])==1 for n in w['nodes'])
        post('fallback-switch',{'active':one,'standby':two,'expected_revision':w['revision']-1},expected=400)
        assert ws()['revision']==w['revision']
        post('fallback-switch',{'active':one,'standby':two,'expected_revision':w['revision']})
        wait(ready);wait(lambda:live(b'two:'))
        w=ws();post('fallback-switch',{'active':two,'standby':one,'expected_revision':w['revision']})
        wait(ready);wait(lambda:live(b'one:'))
        print('PASS real TCP traffic through primary, standby switch, return to primary; stale revision rejected',flush=True)
        post('ops/backup-settings',{'schedule':'weekly','retention':2})
        for i in range(3):post('ops/backup-now',{})
        status=ops();assert status['retention']==2 and status['schedule']=='weekly' and len(status['backups'])==2
        filename=status['backups'][0]['name'];snapshot=post('ops/backup-read',{'name':filename})
        assert snapshot['schema']==1 and len(snapshot['pairs'])==2 and token not in json.dumps(snapshot)
        post('ops/backup-read',{'name':'../settings.json'},expected=400)
        post('ops/backup-settings',{'schedule':'daily','retention':0},expected=400)
        assert (mg/'state/operations/settings.json').stat().st_mode&0o777==0o600
        print('PASS backup retention, schedule, private permissions, read, path traversal rejection',flush=True)
        fake='1234567:abcdefghijklmnopqrstuvwxyz_AB-9'
        post('ops/telegram-enable',{'token':'bad\nurl = file:///etc/passwd','chat_id':'12345'},expected=400)
        post('ops/telegram-enable',{'token':fake,'chat_id':'12345'})
        result=ops();assert result['telegram_enabled'] and result['last_alert_ok'] and fake not in json.dumps(result)
        assert fake not in json.dumps(get('backup')) and fake not in json.dumps(ws())
        post('ops/telegram-disable',{});assert not ops()['telegram_enabled'];assert fake not in (mg/'state/operations/settings.json').read_text()
        print('PASS Telegram with MOCK receipt only: test-before-enable, redaction, invalid token rejection, delete credentials',flush=True)
        p.terminate();p.wait(timeout=10)
        p=start(BIN/'rezmir-panel','serve',mg/'panel.json',environment=env);wait(lambda:rpc('GET','/health')['ok'])
        assert ops()['schedule']=='weekly' and len(ops()['backups'])==2 and not ops()['telegram_enabled']
        assert len(ws()['pairs'])==2
        post('ops/telegram-enable',{'token':'1234567:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx','chat_id':'12345'},expected=400)
        assert not ops()['telegram_enabled']
        print('PASS failed MOCK Telegram transport does not enable alerts',flush=True)
        print('PASS operations settings/backup and pair persistence after restart',flush=True)
    except BaseException:
        for f in logs:f.seek(0);print(f.read()[-2000:])
        raise
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=10)
        for f in logs:f.close()
