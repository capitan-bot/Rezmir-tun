#!/usr/bin/env python3
"""Real local TLS control plane; no public network, no fake telemetry."""
import copy, http.client, json, os, pathlib, socket, ssl, subprocess, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(os.environ.get('REZMIR_BIN',ROOT/'target/release')).resolve()
def run(*a,**kw): return subprocess.run([str(x) for x in a],check=True,capture_output=True,text=True,**kw)
def port():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
with tempfile.TemporaryDirectory() as d:
    base=pathlib.Path(d); mg=base/'panel'; pp=port(); addr=f'127.0.0.1:{pp}'
    run(ROOT/'scripts/panel-init.sh',mg,addr,addr,'localhost')
    token=(mg/'admin-token').read_text().strip(); ctx=ssl.create_default_context(cafile=str(mg/'ca.pem'))
    def rpc(method,path,body=None,expected=200,key=token):
        c=http.client.HTTPSConnection('127.0.0.1',pp,context=ctx,timeout=4)
        try:
            c.request(method,path,body=None if body is None else json.dumps(body),headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'})
            res=c.getresponse(); raw=res.read(); assert res.status==expected,(res.status,raw); return json.loads(raw)
        finally: c.close()
    def get(x,**kw): return rpc('GET','/api/v1/admin/'+x,**kw)
    def post(x,v,**kw): return rpc('POST','/api/v1/admin/'+x,v,**kw)
    def start():
        proc=subprocess.Popen([BIN/'rezmir-panel','serve',mg/'panel.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                if rpc('GET','/health')['ok']: return proc
            except OSError: time.sleep(.1)
        proc.terminate(); raise RuntimeError('panel start failed')
    p=start()
    try:
        get('workspace',key='wrong',expected=401); get('backup',key='wrong',expected=401)
        for role,name in [('entry','respina'),('exit','germany')]:
            b=post('invites',{'role':role,'name':name,'ttl_secs':600})['bundle']
            run(BIN/'rezmir-agent','join',base/role,input=b+'\n')
        w=get('workspace'); n={n['role']:n for n in w['nodes']}; assert len(n)==2
        spec=dict(entry=n['entry']['id'],exit=n['exit']['id'],name='rezmir-primary',mode='reverse',protocol='tcp',transport='tcp',profile='balanced',bbr=False,user_listen='127.0.0.1:11111',link_listen='127.0.0.1:22222',link_dial='127.0.0.1:22222',target='127.0.0.1:33333',max_sessions=4)
        pair=post('tunnel',spec)['id']; before=get('workspace'); assert len(before['pairs'])==1 and all(len(n['rules'])==1 for n in before['nodes'])
        snap=get('backup'); assert snap['schema']==1 and len(snap['pairs'])==1
        for secret in [token]+[json.loads((base/r/'agent.json').read_text()).get('token','') for r in ('entry','exit')]:
            if secret: assert secret not in json.dumps(snap)
        assert all(set(n)=={'id','role','enabled','rules','paused'} for n in snap['nodes'])
        print('PASS authenticated paired creation and credential-free settings backup',flush=True)
        post('tunnel-action',{'id':pair,'action':'pause'}); w=get('workspace'); assert all(not n['rules'] and len(n['paused'])==1 for n in w['nodes'])
        post('restore',{'backup':snap,'confirm':'RESTORE','expected_revision':before['revision']},expected=400)
        bad=copy.deepcopy(snap); bad['nodes'][0]['id']='missing'
        post('restore',{'backup':bad,'confirm':'RESTORE','expected_revision':w['revision']},expected=400); assert get('workspace')['revision']==w['revision']
        post('tunnel-action',{'id':pair,'action':'resume'}); assert all(len(n['rules'])==1 and not n['paused'] for n in get('workspace')['nodes'])
        post('tunnel',dict(spec,id=pair,name='renamed',profile='eco')); assert get('workspace')['pairs'][0]['name']=='renamed'
        post('tunnel-action',{'id':pair,'action':'restart'})
        w=get('workspace'); post('restore',{'backup':snap,'confirm':'RESTORE','expected_revision':w['revision']})
        w=get('workspace'); assert w['pairs'][0]['name']=='rezmir-primary'
        print('PASS pause/resume/edit/restart/restore, reject stale revision and bad node without mutation',flush=True)
        p.terminate(); p.wait(); p=start(); assert get('workspace')['pairs'][0]['name']=='rezmir-primary'
        print('PASS persisted pair registry after restart',flush=True)
        if os.environ.get('REZMIR_BROWSER_TEST'):
            subprocess.run(['node',str(ROOT/'tests/phase5_browser.cjs'),str(pp),str(mg/'admin-token')],check=True)
            print('PASS browser checks (desktop/mobile, light/dark, wizard, backup)',flush=True)
        post('tunnel-action',{'id':pair,'action':'delete'}); w=get('workspace'); assert not w['pairs'] and all(not n['rules'] for n in w['nodes'])
        print('PASS delete and bounded audit',flush=True); assert len(w['audit'])<=128
    finally:
        p.terminate(); p.wait(timeout=10)
