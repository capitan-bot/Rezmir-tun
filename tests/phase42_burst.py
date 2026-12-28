#!/usr/bin/env python3
"""Measure reverse slot refill on repeated short sessions (one slot)."""
import argparse,importlib.util,json,os,pathlib,socket,statistics,subprocess,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('bench',ROOT/'tools/rezmir-bench.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def test(binary,profile):
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td);key=os.urandom(32);responder=b.Responder(0,key);threading.Thread(target=responder.serve,daemon=True).start();cert=d/'cert';subprocess.run([ROOT/'scripts/gen-certs.sh',cert],check=True,capture_output=True);u=port();l=port();ps=[]
        try:
            for role in ('entry','exit'):
                tls=cert/role;r=dict(name='burst',mode='reverse',protocol='tcp',transport='tcp',link=f'127.0.0.1:{l}',max_sessions=1)
                if profile:r['profile']=profile
                r.update(dict(user_listen=f'127.0.0.1:{u}') if role=='entry' else dict(target=f'127.0.0.1:{responder.port}'));cfg=d/(role+'.json');cfg.write_text(json.dumps(dict(role=role,ca=str(tls/'ca.pem'),cert=str(tls/'cert.pem'),key=str(tls/'key.pem'),rules=[r])));ps.append(subprocess.Popen([binary,'run',cfg],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
            time.sleep(.8);samples=[]
            for i in range(8):
                s,ms=b.connect(u,key,7);s.shutdown(socket.SHUT_WR);s.settimeout(7);assert s.recv(1)==b'';s.close();samples.append(ms);time.sleep(.10)
            print('profile',profile or 'old','8 short connections','median ms',round(statistics.median(samples),2),'max ms',round(max(samples),2),'all connected',flush=True)
            return statistics.median(samples)
        finally:
            for p in ps:p.terminate()
            for p in ps:p.wait(timeout=5)
            responder.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--old',required=True);p.add_argument('--new',required=True);a=p.parse_args();old=test(a.old,None);new=test(a.new,'balanced');print('Observed median change',round(100*(new/old-1),2),'percent (local synthetic burst)',flush=True)
