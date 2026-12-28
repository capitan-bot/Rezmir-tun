#!/usr/bin/env python3
"""Invalid Smart configurations must fail before running listeners."""
import copy,json,pathlib,subprocess,tempfile,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'target/release/rezmir-core'
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp);cert=d/'cert'
    subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    config=json.loads((ROOT/'examples/smart-entry.json').read_text())
    for key in ['ca','cert','key']:config[key]=str(cert/'entry'/(key+'.pem'))
    def check(c,expected,label):
        file=d/'cfg.json';file.write_text(json.dumps(c))
        got=subprocess.run([BIN,'check',file],capture_output=True)
        assert (got.returncode==0)==expected, (label,got.stderr)
        print('PASS',label)
    check(config,True,'valid smart config')
    cases=[
      ('only one path',lambda r:r['paths'].pop()),
      ('duplicate path ID',lambda r:r['paths'][1].update(id=r['paths'][0]['id'])),
      ('nested smart',lambda r:r['paths'][1].update(transport='smart')),
      ('too few sessions',lambda r:r.update(max_sessions=1)),
      ('wrong BBR carrier',lambda r:r['paths'][0].update(bbr=True)),
      ('listener source IP',lambda r:r['paths'][0].update(source_ip='127.0.0.1')),
      ('duplicate listener',lambda r:r['paths'][1].update(transport='wss',link=r['paths'][0]['link'],bbr=False)),
      ('top-level link',lambda r:r.update(link='127.0.0.1:3333')),
      ('health below minimum',lambda r:r.update(health_interval_secs=1)),
      ('invalid retry',lambda r:r.update(retry_primary_secs=0)),
      ('invalid path ID',lambda r:r['paths'][0].update(id='bad:ID')),
      ('external nonloopback',lambda r:r['paths'][0].update(transport='paqet',link='192.0.2.1:9999')),
      ('external zero port',lambda r:r['paths'][0].update(transport='provider_relay',link='127.0.0.1:0')),
      ('external source IP',lambda r:r['paths'][0].update(transport='paqet',link='127.0.0.1:9999',source_ip='127.0.0.1')),
      ('unknown transport',lambda r:r['paths'][0].update(transport='nonexistent')),
    ]
    for label,mutate in cases:
        c=copy.deepcopy(config);mutate(c['rules'][0]);check(c,False,label)
