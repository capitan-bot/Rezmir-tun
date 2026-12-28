#!/usr/bin/env python3
"""Generate one of four private lab profiles, not an ISP-spoof enabler."""
import argparse,json,os,pathlib
import bridge

PROFILES={'double':('spoof','spoof'),'entry-only':('spoof','normal'),'exit-only':('normal','spoof'),'normal':('normal','normal')}
BASE=pathlib.Path(__file__).resolve().parent

def generate(profile,mode,out):
    modes=dict(zip(('entry','exit'),PROFILES[profile]))
    a=json.loads((BASE/'listener.example.json').read_text())
    b=json.loads((BASE/'dialer.example.json').read_text())
    configs={'entry':a,'exit':b};links={}
    out.mkdir(mode=0o700,exist_ok=False)
    for role,c in configs.items():
        peer='exit' if role=='entry' else 'entry'
        listener=(role=='entry')==(mode=='reverse')
        c['role']='listener' if listener else 'dialer'
        c['source_mode']=modes[role];c['peer_source_mode']=modes[peer]
        if modes[role]=='normal':c['source_ip']=c['receive_ip']
        if modes[peer]=='normal':c['peer_source_ip']=c['peer_receive_ip']
        file=out/f'{role}-bridge.json'
        with os.fdopen(os.open(file,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as f:
            json.dump(c,f,indent=2);f.write('\n')
        bridge.config(file)
        links[role]={'transport':'bridge_quic' if profile=='normal' else 'spoof_quic',
                     'link':f"127.0.0.1:{c['core_port'] if listener else c['shim_port']}"}
    with os.fdopen(os.open(out/'core-links.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'w') as f:
        json.dump(links,f,indent=2);f.write('\n')
    print('Generated isolated private lab config:',profile,mode)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=PROFILES);p.add_argument('mode',choices=['reverse','direct']);p.add_argument('out',type=pathlib.Path)
    a=p.parse_args();generate(a.profile,a.mode,a.out)
