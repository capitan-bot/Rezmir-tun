#!/usr/bin/env python3
"""Experimental IPv4 source-address rewriting for an isolated, owned lab only.
One fixed peer, private RFC1918 IPs only; authenticated, bounded datagrams.
Not a public-WAN spoof relay. The core uses QUIC/mTLS via loopback."""
import argparse, contextlib, collections, hashlib, hmac, ipaddress, json, os, pathlib, secrets, select, socket, stat, struct, time

MAX_INNER=1200
MAGIC=b'RZ32'
HEADER=struct.Struct('!4sQ12s')
TAG_LEN=16
MAX_AGE=10
PPS=2500
PRIVATE=tuple(ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))

def require(ok,message):
    if not ok:raise ValueError(message)

def private_ip(value):
    x=ipaddress.IPv4Address(value)
    require(any(x in subnet for subnet in PRIVATE),'lab transport restricted to RFC1918 private IPv4')
    require(int(x)&255 not in (0,255),'use unicast host IP')
    return str(x)

def port(x):
    require(type(x) is int and 1024<=x<=65535,'use a dedicated high port')
    return x

def config(path):
    c=json.loads(pathlib.Path(path).read_text())
    required={'role','receive_ip','source_ip','peer_receive_ip','peer_source_ip','wire_port','peer_wire_port','shim_port','core_port'}
    require(required<=set(c) and set(c)<=required|{'source_mode','peer_source_mode'},'invalid manifest fields')
    c.setdefault('source_mode','spoof');c.setdefault('peer_source_mode','spoof')
    require(c['source_mode'] in ('spoof','normal') and c['peer_source_mode'] in ('spoof','normal'),'invalid source mode')
    require(c['role'] in ('listener','dialer'),'role must be listener/dialer')
    for k in ('receive_ip','source_ip','peer_receive_ip','peer_source_ip'):c[k]=private_ip(c[k])
    require(c['receive_ip']!=c['peer_receive_ip'],'two receiving addresses required')
    require((c['source_ip']==c['receive_ip'])==(c['source_mode']=='normal'),'normal must use receive_ip; spoof must use a different source')
    require((c['peer_source_ip']==c['peer_receive_ip'])==(c['peer_source_mode']=='normal'),'peer source mode/address mismatch')
    require(not ({c['source_ip'],c['receive_ip']} & {c['peer_source_ip'],c['peer_receive_ip']}),'local/peer addresses must not overlap')
    for k in ('wire_port','peer_wire_port','shim_port','core_port'):port(c[k])
    require(c['shim_port']!=c['core_port'] and c['wire_port']!=c['shim_port'],'local port overlap')
    return c

def checksum(data):
    if len(data)%2:data+=b'\0'
    n=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while n>>16:n=(n&65535)+(n>>16)
    return (~n)&65535

def raw_packet(src,dst,sport,dport,payload,ident=0):
    """Serialize actual IPv4 + UDP header with explicit, nonzero source IP."""
    src=socket.inet_aton(private_ip(src));dst=socket.inet_aton(private_ip(dst))
    port(sport);port(dport)
    require(len(payload)<=HEADER.size+MAX_INNER+TAG_LEN,'oversize packet')
    udp_len=8+len(payload)
    udp=struct.pack('!HHHH',sport,dport,udp_len,0)
    pseudo=src+dst+struct.pack('!BBH',0,17,udp_len)
    ucheck=checksum(pseudo+udp+payload) or 65535
    udp=struct.pack('!HHHH',sport,dport,udp_len,ucheck)
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+udp_len,ident&65535,0x4000,64,17,0,src,dst)
    ipcheck=checksum(header)
    header=header[:10]+struct.pack('!H',ipcheck)+header[12:]
    return header+udp+payload

def parse_packet(packet):
    """Strict parser for packet-build unit tests, not used on production input."""
    require(len(packet)>=28 and packet[0]==0x45 and packet[9]==17,'invalid ipv4/udp')
    require(checksum(packet[:20])==0 and int.from_bytes(packet[2:4],'big')==len(packet),'invalid IP checksum/length')
    src,dst=packet[12:16],packet[16:20];sport,dport,n,check=struct.unpack('!HHHH',packet[20:28])
    require(n==len(packet)-20 and check!=0,'invalid UDP header')
    require(checksum(src+dst+struct.pack('!BBH',0,17,n)+packet[20:])==0,'invalid UDP checksum')
    return socket.inet_ntoa(src),socket.inet_ntoa(dst),sport,dport,packet[28:]

class Codec:
    def __init__(self,key,role):
        require(len(key)==32,'32-byte secret required')
        self.out=hmac.digest(key,b'rezmir-spoof:'+role.encode(),'sha256')
        other='listener' if role=='dialer' else 'dialer'
        self.inc=hmac.digest(key,b'rezmir-spoof:'+other.encode(),'sha256')
        self.seen=collections.OrderedDict()

    def encode(self,data):
        require(1<=len(data)<=MAX_INNER,'inner MTU exceeded')
        payload=HEADER.pack(MAGIC,int(time.time()),secrets.token_bytes(12))+data
        return payload+hmac.digest(self.out,payload,'sha256')[:TAG_LEN]

    def decode(self,packet):
        if not HEADER.size+TAG_LEN+1<=len(packet)<=HEADER.size+TAG_LEN+MAX_INNER:return None
        msg,tag=packet[:-TAG_LEN],packet[-TAG_LEN:]
        if not hmac.compare_digest(tag,hmac.digest(self.inc,msg,'sha256')[:TAG_LEN]):return None
        magic,stamp,nonce=HEADER.unpack(msg[:HEADER.size]);now=int(time.time())
        if magic!=MAGIC or abs(now-stamp)>MAX_AGE:return None
        while self.seen and next(iter(self.seen.values()))<now-2*MAX_AGE:self.seen.popitem(last=False)
        if nonce in self.seen or len(self.seen)>=PPS*(2*MAX_AGE+2):return None
        self.seen[nonce]=now
        return msg[HEADER.size:]

class Rate:
    def __init__(self):
        self.tokens=float(PPS);self.last=time.monotonic()
    def allow(self):
        now=time.monotonic();self.tokens=min(PPS,self.tokens+(now-self.last)*PPS);self.last=now
        if self.tokens<1:return False
        self.tokens-=1;return True

def load_key(path):
    p=pathlib.Path(path)
    require(p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)&0o077==0,'key must be private regular file, chmod 600')
    k=bytes.fromhex(p.read_text().strip());require(len(k)==32,'key must be 32 bytes in hex');return k

def run(c,key):
    codec=Codec(key,c['role']);rate=Rate();incoming_rate=Rate()
    raw_enabled=c['source_mode']=='spoof'
    with contextlib.ExitStack() as stack:
        local=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        wire=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        raw=None
        if raw_enabled:
            raw=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW))
            raw.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)
            raw.setblocking(False)
        local.bind(('127.0.0.1',c['shim_port']));wire.bind((c['receive_ip'],c['wire_port']))
        local.setblocking(False);wire.setblocking(False)
        endpoint=('127.0.0.1',c['core_port']) if c['role']=='listener' else None
        last_local=0.0
        print(f'Private lab bridge ready, source_mode={c["source_mode"]}; live link not yet verified',flush=True)
        while True:
            for sock in select.select([local,wire],[],[],1)[0]:
                try:
                    packet,peer=sock.recvfrom(2048)
                    if sock is local:
                        if peer[0]!='127.0.0.1' or not 1<=len(packet)<=MAX_INNER or not rate.allow():continue
                        if c['role']=='dialer':
                            now=time.monotonic()
                            if endpoint is None or (endpoint!=peer and now-last_local>15):endpoint=peer
                            if endpoint!=peer:continue
                            last_local=now
                        elif endpoint!=peer:continue
                        frame=codec.encode(packet)
                        if raw_enabled:
                            blob=raw_packet(c['source_ip'],c['peer_receive_ip'],c['wire_port'],c['peer_wire_port'],frame,secrets.randbits(16))
                            raw.sendto(blob,(c['peer_receive_ip'],0))
                        else:
                            # Ordinary UDP; no raw socket is opened in this mode.
                            wire.sendto(frame,(c['peer_receive_ip'],c['peer_wire_port']))
                    else:
                        if peer!=(c['peer_source_ip'],c['peer_wire_port']) or not incoming_rate.allow():continue
                        data=codec.decode(packet)
                        if data is not None and endpoint is not None:local.sendto(data,endpoint)
                except BlockingIOError:pass
                except OSError as exc:
                    # Recover from a bounded send error; do not loop printing packet contents.
                    print('socket send/receive error:',exc,flush=True);time.sleep(.1)

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for name in ('check','run'):
        x=sub.add_parser(name);x.add_argument('config');x.add_argument('key_file')
    a=p.parse_args();c=config(a.config);key=load_key(a.key_file)
    if a.cmd=='check':
        print('Manifest and key valid; no raw socket or WAN test performed');return
    run(c,key)
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError) as e:raise SystemExit(f'Error: {e}')
