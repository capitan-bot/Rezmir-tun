#!/usr/bin/env python3
"""Generate fresh, paired Paqet configs, with loopback-only Rezmir handoff.
Paqet is a separately installed upstream release. No privilege or firewall changes."""
import argparse, ipaddress, json, os, pathlib, re, stat, subprocess

def require(ok, message):
    if not ok: raise ValueError(message)

def read_manifest(path):
    m=json.loads(pathlib.Path(path).read_text())
    require(set(m)=={'mode','wire_port','dial_port','listen_port','entry','exit'},'unexpected/missing manifest fields')
    require(m['mode'] in ('direct','reverse'),'mode must be direct/reverse')
    ports=[m[k] for k in ('wire_port','dial_port','listen_port')]
    require(all(type(p) is int and 1024<=p<=65535 for p in ports) and len(set(ports))==3,'three distinct high ports required')
    for role in ('entry','exit'):
        node=m[role]
        require(set(node)=={'interface','ipv4','gateway_mac'},f'invalid {role} fields')
        require(isinstance(node['interface'],str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',node['interface']),'invalid interface')
        ip=ipaddress.IPv4Address(node['ipv4'])
        require(not(ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved),'use a provisioned unicast IPv4')
        require(isinstance(node['gateway_mac'],str) and re.fullmatch(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}',node['gateway_mac']),'invalid gateway MAC')
        raw=bytes.fromhex(node['gateway_mac'].replace(':',''))
        require(raw!=bytes(6) and not raw[0]&1,'gateway MAC must be unicast')
    require(m['entry']['ipv4']!=m['exit']['ipv4'],'peer IPv4 addresses must differ')
    return m

def local_check(m,role):
    """Reject missing/unassigned addresses; not proof of provider authorization or reachability."""
    n=m[role]
    data=json.loads(subprocess.check_output(['ip','-j','-4','addr','show','dev',n['interface']],text=True))
    require(any(a.get('local')==n['ipv4'] for dev in data for a in dev.get('addr_info',[])), 'IPv4 is not assigned on this interface; ask provider to provision it')
    return True

def config_pair(m,key):
    require(isinstance(key,str) and 16<=len(key)<=512 and not any(c.isspace() or ord(c)<32 for c in key),'invalid key; use official paqet secret command')
    client='entry' if m['mode']=='direct' else 'exit'
    server='exit' if client=='entry' else 'entry'
    result={};links={}
    for role in ('entry','exit'):
        n=m[role];is_client=(role==client)
        c={'role':'client' if is_client else 'server',
           'log':{'level':'warn'},
           'network':{'interface':n['interface'],'ipv4':{'addr':f"{n['ipv4']}:{0 if is_client else m['wire_port']}",'router_mac':n['gateway_mac']}},
           'transport':{'protocol':'kcp','conn':1,'kcp':{'mode':'fast','block':'aes','key':key}}}
        if is_client:
            c.update(socks5=[],forward=[{'listen':f"127.0.0.1:{m['dial_port']}",'target':f"127.0.0.1:{m['listen_port']}",'protocol':'tcp'}],
                     server={'addr':f"{m[server]['ipv4']}:{m['wire_port']}"})
        else:
            c['listen']={'addr':f":{m['wire_port']}"}
        result[role]=c
        links[role]={'transport':'paqet','link':f"127.0.0.1:{m['dial_port'] if is_client else m['listen_port']}"}
    return result,links

def write_new(path,obj):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:
        # JSON is a YAML-compatible document; avoid interpolating untrusted strings.
        json.dump(obj,f,indent=2);f.write('\n')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    g=sub.add_parser('generate');g.add_argument('manifest');g.add_argument('key_file');g.add_argument('out_dir')
    c=sub.add_parser('check-local');c.add_argument('manifest');c.add_argument('role',choices=['entry','exit'])
    a=p.parse_args();m=read_manifest(a.manifest)
    if a.cmd=='check-local':
        local_check(m,a.role);print('Configured address is assigned locally; WAN still unverified');return
    key_path=pathlib.Path(a.key_file)
    require(key_path.is_file() and not key_path.is_symlink() and stat.S_IMODE(key_path.stat().st_mode)&0o077==0,'secret file must be regular, private (chmod 600)')
    key=key_path.read_text().strip()
    configs,links=config_pair(m,key)
    output=pathlib.Path(a.out_dir)
    output.mkdir(mode=0o700,exist_ok=False)
    for role,cfg in configs.items():write_new(output/f'{role}.yaml',cfg)
    write_new(output/'core-links.json',links)
    print('Created private pair configs. Transfer each side separately. No live network test performed.')

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as e:raise SystemExit(f'Error: {e}')
