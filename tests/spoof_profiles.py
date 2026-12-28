#!/usr/bin/env python3
"""Validate generated profiles and fail-closed source mode constraints."""
import json,pathlib,sys,tempfile,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'integrations/spoof'))
import bridge,profiles
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp)
 for profile,modes in profiles.PROFILES.items():
  for direction in ('direct','reverse'):
   out=d/f'{profile}-{direction}';profiles.generate(profile,direction,out)
   a=bridge.config(out/'entry-bridge.json');b=bridge.config(out/'exit-bridge.json')
   assert (a['source_mode'],b['source_mode'])==modes
   for x,y in [(a,b),(b,a)]:
    assert x['peer_source_mode']==y['source_mode'] and x['peer_source_ip']==y['source_ip'] and x['peer_receive_ip']==y['receive_ip']
    assert x['peer_wire_port']==y['wire_port']
    assert (x['source_ip']==x['receive_ip'])==(x['source_mode']=='normal')
   assert a['role']==('listener' if direction=='reverse' else 'dialer')
   assert a['role']!=b['role']
   links=json.loads((out/'core-links.json').read_text())
   for role,x in [('entry',a),('exit',b)]:
    assert links[role]['transport']==('bridge_quic' if profile=='normal' else 'spoof_quic')
    assert links[role]['link']==f"127.0.0.1:{x['core_port'] if x['role']=='listener' else x['shim_port']}"
   assert all(f.stat().st_mode&0o777==0o600 for f in out.iterdir())
   print('PASS profile pair',profile,direction)
 good=bridge.config(d/'entry-only-reverse'/'entry-bridge.json')
 for name,changes in [('normal source mismatch',{'source_mode':'normal'}),('invalid peer mode',{'peer_source_mode':'spoof'}),('public source rejected',{'source_ip':'203.0.113.8'}),('unknown mode',{'source_mode':'auto'}),('peer overlap',{'peer_receive_ip':good['receive_ip']})]:
  bad=d/'bad.json';bad.write_text(json.dumps(good|changes))
  try:bridge.config(bad)
  except ValueError:print('PASS reject',name)
  else:raise AssertionError(name)
