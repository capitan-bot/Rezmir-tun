#!/usr/bin/env python3
import json,pathlib,subprocess,tempfile,os,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'target/release/rezmir-spoof-bridge'
sys.path.insert(0,str(ROOT/'integrations/spoof'))
import profiles
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp);key=d/'key.hex';key.write_text(os.urandom(32).hex());key.chmod(0o600)
 for profile in profiles.PROFILES:
  for direction in ('direct','reverse'):
   out=d/f'{profile}-{direction}';profiles.generate(profile,direction,out)
   for role in ('entry','exit'):
    subprocess.run([BIN,'check',out/f'{role}-bridge.json',key],check=True,stdout=subprocess.DEVNULL)
   print('PASS Rust check pair',profile,direction)
 good=json.loads((d/'double-reverse'/'entry-bridge.json').read_text());bad=d/'bad.json'
 for label,patch in [('public source',{'source_ip':'203.0.113.1'}),('source mismatch',{'source_mode':'normal'}),('rate zero',{'max_pps':0}),('rate excess',{'max_pps':50001}),('unknown field',{'unexpected':1}),('peer overlap',{'peer_receive_ip':good['receive_ip']})]:
  bad.write_text(json.dumps(good|patch))
  assert subprocess.run([BIN,'check',bad,key],capture_output=True).returncode!=0,label
  print('PASS reject',label)
 key.chmod(0o644)
 assert subprocess.run([BIN,'check',d/'double-reverse'/'entry-bridge.json',key],capture_output=True).returncode!=0
 print('PASS reject publicly readable key')
