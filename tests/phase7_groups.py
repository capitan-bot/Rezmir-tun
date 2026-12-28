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
        ids={k:v['id'] for k,v in n.items()}
        for k in ('entry','exit'):
            post('groups/endpoint',{'id':ids[k],'expected_revision':get('workspace')['revision'],'endpoint':{'host':'127.0.0.1','base':30000}})
        req=dict(entry=ids['entry'],exit=ids['exit'],name='rezmir-multi',mode='reverse',protocol='both',transport='tcp',profile='balanced',ports=[18080,18081],turbo=False)
        def save(**kw): return post('groups/save',dict(req,expected_revision=get('workspace')['revision'],**kw))
        gid=save()['id']; w=get('workspace'); g=w['groups'][0]
        assert g['id']==gid and g['ports']==[18080,18081] and g['protocol']=='both' and len(g['members'])==4
        assert all(len(n['rules'])==4 for n in w['nodes']); assert len({r['link'] for r in g['members']})==4
        before=w['revision']
        post('groups/save',dict(req,name='collision',expected_revision=before),expected=400)
        post('groups/save',dict(req,name='stale',expected_revision=before-1),expected=400)
        post('groups/save',dict(req,name='spoof',transport='ip-spoof',expected_revision=before),expected=400)
        assert get('workspace')['revision']==before
        post('tunnel-action',{'id':g['members'][0]['id'],'action':'delete'},expected=400)
        print('PASS atomic multi-port TCP+UDP creation, conflict, stale revision, unsupported transport and child mutation rejection',flush=True)
        def act(action,confirm='',expected=200): return post('groups/action',dict(id=gid,action=action,confirm=confirm,expected_revision=get('workspace')['revision']),expected=expected)
        act('pause'); w=get('workspace'); assert w['groups'][0]['status']=='paused' and all(len(n['paused'])==4 for n in w['nodes'])
        act('resume'); assert all(len(n['rules'])==4 for n in get('workspace')['nodes'])
        post('groups/save',dict(req,id=gid,ports=[18082],mode='direct',transport='quic',turbo=True,protocol='udp',expected_revision=get('workspace')['revision']))
        w=get('workspace'); g=w['groups'][0]; assert g['id']==gid and g['ports']==[18082] and g['turbo'] and len(g['members'])==1
        snap=get('backup'); assert all(n.get('endpoint') for n in snap['nodes'])
        act('delete','incorrect',400); assert get('workspace')['groups'][0]['id']==gid
        act('delete','rezmir-multi'); assert not get('workspace')['groups']
        post('restore',{'backup':snap,'confirm':'RESTORE','expected_revision':get('workspace')['revision']})
        assert get('workspace')['groups'][0]['id']==gid
        p.terminate(); p.wait(); p=start(); assert get('workspace')['groups'][0]['ports']==[18082]
        act('delete','rezmir-multi'); assert not get('workspace')['groups']
        print('PASS group lifecycle, edit, typed confirmation, backup/restore and persistence',flush=True)
        if os.environ.get('REZMIR_BROWSER_TEST'):
            run_browser=subprocess.run(['node',str(ROOT/'tests/phase7_browser.cjs'),str(pp),str(mg/'admin-token')],check=True)
    finally:
        p.terminate(); p.wait(timeout=10)
