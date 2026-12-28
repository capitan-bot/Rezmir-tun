//! Private RFC1918 laboratory bridge. Fixed peers, no public-WAN use.
//! RZ34 framing: bounded replay windows, directional HMAC, fixed packet buffers.
use anyhow::{bail, ensure, Context, Result};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use std::{
    env, fs, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::PermissionsExt,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const INNER: usize = 1200;
const HEADER: usize = 24;
const TAG: usize = 16;
const FRAME: usize = HEADER + INNER + TAG;
const WINDOW: usize = 32768;
const EPOCHS: usize = 8;
const MAX_AGE: u64 = 10;
const BATCH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Normal,
    Spoof,
}
fn spoof() -> Mode {
    Mode::Spoof
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Listener,
    Dialer,
}
impl Role {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Listener => b"rezmir-spoof-rz34:listener",
            Self::Dialer => b"rezmir-spoof-rz34:dialer",
        }
    }
    fn other(self) -> Self {
        match self {
            Self::Listener => Self::Dialer,
            Self::Dialer => Self::Listener,
        }
    }
}
fn default_pps() -> u32 {
    25000
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    role: Role,
    receive_ip: Ipv4Addr,
    source_ip: Ipv4Addr,
    peer_receive_ip: Ipv4Addr,
    peer_source_ip: Ipv4Addr,
    wire_port: u16,
    peer_wire_port: u16,
    shim_port: u16,
    core_port: u16,
    #[serde(default = "spoof")]
    source_mode: Mode,
    #[serde(default = "spoof")]
    peer_source_mode: Mode,
    #[serde(default = "default_pps")]
    max_pps: u32,
}
impl Config {
    fn validate(&self) -> Result<()> {
        for a in [
            self.receive_ip,
            self.source_ip,
            self.peer_receive_ip,
            self.peer_source_ip,
        ] {
            ensure!(
                a.is_private() && !matches!(a.octets()[3], 0 | 255),
                "private RFC1918 host addresses only"
            );
        }
        for p in [
            self.wire_port,
            self.peer_wire_port,
            self.shim_port,
            self.core_port,
        ] {
            ensure!(p >= 1024, "high ports only")
        }
        ensure!(
            self.shim_port != self.core_port && self.shim_port != self.wire_port,
            "overlapping ports"
        );
        ensure!(
            (self.source_ip == self.receive_ip) == (self.source_mode == Mode::Normal),
            "local source mode mismatch"
        );
        ensure!(
            (self.peer_source_ip == self.peer_receive_ip)
                == (self.peer_source_mode == Mode::Normal),
            "peer source mode mismatch"
        );
        for a in [self.receive_ip, self.source_ip] {
            ensure!(
                a != self.peer_receive_ip && a != self.peer_source_ip,
                "peer overlap"
            )
        }
        ensure!(
            (100..=50000).contains(&self.max_pps),
            "max_pps must be 100..50000"
        );
        Ok(())
    }
}
fn load_key(path: &str) -> Result<[u8; 32]> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o077 == 0,
        "key file must be private regular file"
    );
    let raw = fs::read_to_string(path)?;
    let b = raw.trim().as_bytes();
    ensure!(
        b.len() == 64 && b.iter().all(u8::is_ascii_hexdigit),
        "expected 32 byte hexadecimal key"
    );
    let mut out = [0; 32];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(std::str::from_utf8(&b[2 * i..2 * i + 2])?, 16)?;
    }
    Ok(out)
}
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// Each authenticated process epoch gets a bounded circular sequence bitmap.
// Reordered packets are accepted once within WINDOW; old packets are refused.
struct Replay {
    epoch: u64,
    max: u32,
    bits: Box<[u64; WINDOW / 64]>,
    last: Instant,
}
impl Replay {
    fn new(epoch: u64, seq: u32, now: Instant) -> Self {
        let mut r = Self {
            epoch,
            max: seq,
            bits: Box::new([0; WINDOW / 64]),
            last: now,
        };
        r.set(seq);
        r
    }
    fn idx(seq: u32) -> (usize, u64) {
        let n = seq as usize % WINDOW;
        (n / 64, 1u64 << (n % 64))
    }
    fn set(&mut self, s: u32) {
        let (i, b) = Self::idx(s);
        self.bits[i] |= b;
    }
    fn clear(&mut self, s: u32) {
        let (i, b) = Self::idx(s);
        self.bits[i] &= !b;
    }
    fn accept(&mut self, s: u32, now: Instant) -> bool {
        if s > self.max {
            let gap = s - self.max;
            if gap as usize >= WINDOW {
                self.bits.fill(0);
            } else {
                for n in self.max + 1..=s {
                    self.clear(n)
                }
            }
            self.max = s;
        } else if (self.max - s) as usize >= WINDOW {
            return false;
        }
        let (i, b) = Self::idx(s);
        if self.bits[i] & b != 0 {
            return false;
        }
        self.bits[i] |= b;
        self.last = now;
        true
    }
}
struct Codec {
    out: hmac::Key,
    inc: hmac::Key,
    epoch: u64,
    seq: u32,
    seen: Vec<Replay>,
    rng: SystemRandom,
}
impl Codec {
    fn new(key: &[u8; 32], role: Role) -> Result<Self> {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let out = hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&k, role.label()).as_ref());
        let inc = hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&k, role.other().label()).as_ref(),
        );
        let rng = SystemRandom::new();
        let mut e = [0; 8];
        rng.fill(&mut e)
            .map_err(|_| anyhow::anyhow!("random epoch failed"))?;
        Ok(Self {
            out,
            inc,
            epoch: u64::from_be_bytes(e),
            seq: 0,
            seen: Vec::with_capacity(EPOCHS),
            rng,
        })
    }
    fn encode(&mut self, data: &[u8], buf: &mut [u8]) -> Result<usize> {
        ensure!(
            (1..=INNER).contains(&data.len()),
            "invalid inner packet size"
        );
        if self.seq == u32::MAX {
            let mut b = [0; 8];
            self.rng
                .fill(&mut b)
                .map_err(|_| anyhow::anyhow!("random epoch failed"))?;
            self.epoch = u64::from_be_bytes(b);
            self.seq = 0;
        }
        let seq = self.seq;
        self.seq += 1;
        buf[..4].copy_from_slice(b"RZ34");
        buf[4..12].copy_from_slice(&now_seconds().to_be_bytes());
        buf[12..20].copy_from_slice(&self.epoch.to_be_bytes());
        buf[20..24].copy_from_slice(&seq.to_be_bytes());
        let n = HEADER + data.len();
        buf[HEADER..n].copy_from_slice(data);
        let tag = hmac::sign(&self.out, &buf[..n]);
        buf[n..n + TAG].copy_from_slice(&tag.as_ref()[..TAG]);
        Ok(n + TAG)
    }
    fn decode<'a>(&mut self, buf: &'a [u8]) -> Option<&'a [u8]> {
        if !(HEADER + TAG + 1..=FRAME).contains(&buf.len()) || &buf[..4] != b"RZ34" {
            return None;
        }
        let n = buf.len() - TAG;
        let tag = hmac::sign(&self.inc, &buf[..n]);
        #[allow(deprecated)]
        if ring::constant_time::verify_slices_are_equal(&tag.as_ref()[..TAG], &buf[n..]).is_err() {
            return None;
        }
        let stamp = u64::from_be_bytes(buf[4..12].try_into().ok()?);
        if now_seconds().abs_diff(stamp) > MAX_AGE {
            return None;
        }
        let epoch = u64::from_be_bytes(buf[12..20].try_into().ok()?);
        let seq = u32::from_be_bytes(buf[20..24].try_into().ok()?);
        let now = Instant::now();
        self.seen
            .retain(|r| now.duration_since(r.last) < Duration::from_secs(2 * MAX_AGE + 2));
        if let Some(r) = self.seen.iter_mut().find(|r| r.epoch == epoch) {
            if !r.accept(seq, now) {
                return None;
            }
        } else {
            if self.seen.len() >= EPOCHS {
                return None;
            }
            self.seen.push(Replay::new(epoch, seq, now))
        }
        Some(&buf[HEADER..n])
    }
}
fn sum_words(data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    let mut s = 0u32;
    for c in &mut chunks {
        s += u16::from_be_bytes([c[0], c[1]]) as u32
    }
    if let Some(&x) = chunks.remainder().first() {
        s += (x as u32) << 8
    }
    s
}
fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 65535) + (s >> 16)
    }
    !(s as u16)
}
fn raw_header(c: &Config, frame_len: usize, ident: u16, p: &mut [u8]) {
    let len = 28 + frame_len;
    let udp_len = (8 + frame_len) as u16;
    p[..28].fill(0);
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[4..6].copy_from_slice(&ident.to_be_bytes());
    p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&c.source_ip.octets());
    p[16..20].copy_from_slice(&c.peer_receive_ip.octets());
    p[20..22].copy_from_slice(&c.wire_port.to_be_bytes());
    p[22..24].copy_from_slice(&c.peer_wire_port.to_be_bytes());
    p[24..26].copy_from_slice(&udp_len.to_be_bytes());
    let u = fold(sum_words(&p[12..20]) + 17 + udp_len as u32 + sum_words(&p[20..len]));
    p[26..28].copy_from_slice(&(if u == 0 { 65535 } else { u }).to_be_bytes());
    let ip = fold(sum_words(&p[..20]));
    p[10..12].copy_from_slice(&ip.to_be_bytes());
}
struct Rate {
    tokens: f64,
    last: Instant,
    pps: f64,
}
impl Rate {
    fn new(pps: u32) -> Self {
        Self {
            tokens: pps as f64,
            last: Instant::now(),
            pps: pps as f64,
        }
    }
    fn allow(&mut self) -> bool {
        let n = Instant::now();
        self.tokens =
            (self.tokens + n.duration_since(self.last).as_secs_f64() * self.pps).min(self.pps);
        self.last = n;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}
fn socket_raw() -> Result<OwnedFd> {
    // Linux raw socket, only for the validated private fixed peer.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("raw socket unavailable");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &one as *const _ as *const _,
            std::mem::size_of_val(&one) as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("IP_HDRINCL");
    }
    Ok(fd)
}
fn send_raw(fd: &OwnedFd, peer: Ipv4Addr, buf: &[u8]) -> io::Result<usize> {
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(peer.octets()),
        },
        sin_zero: [0; 8],
    };
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            buf.as_ptr() as *const _,
            buf.len(),
            0,
            &sa as *const _ as *const _,
            std::mem::size_of_val(&sa) as _,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}
fn tune(s: &UdpSocket) {
    let n: libc::c_int = 262144;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                &n as *const _ as *const _,
                std::mem::size_of_val(&n) as _,
            );
        }
    }
}
fn run(c: Config, key: [u8; 32]) -> Result<()> {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, c.shim_port))?;
    let wire = UdpSocket::bind((c.receive_ip, c.wire_port))?;
    let raw = if c.source_mode == Mode::Spoof {
        Some(socket_raw()?)
    } else {
        None
    };
    local.set_nonblocking(true)?;
    wire.set_nonblocking(true)?;
    tune(&local);
    tune(&wire);
    let peer = SocketAddr::V4(SocketAddrV4::new(c.peer_source_ip, c.peer_wire_port));
    let remote = SocketAddrV4::new(c.peer_receive_ip, c.peer_wire_port);
    let mut codec = Codec::new(&key, c.role)?;
    let mut send_rate = Rate::new(c.max_pps);
    let mut recv_rate = Rate::new(c.max_pps);
    let mut endpoint = if c.role == Role::Listener {
        Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            c.core_port,
        )))
    } else {
        None
    };
    let mut last_local = Instant::now();
    let mut rx = [0u8; 2048];
    let mut tx = [0u8; 28 + FRAME];
    let mut ident = 0u16;
    let mut fds = [
        libc::pollfd {
            fd: local.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wire.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    println!(
        "RZ34 lab bridge ready, source_mode={:?}, max_pps={}; WAN unverified",
        c.source_mode, c.max_pps
    );
    loop {
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            continue;
        }
        for (idx, s) in [&local, &wire].into_iter().enumerate() {
            if fds[idx].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!("socket poll failure")
            }
            if fds[idx].revents & libc::POLLIN == 0 {
                continue;
            }
            // Drain a bounded burst with reused buffers; alternate sockets for fairness.
            for _ in 0..BATCH {
                let (len, src) = match s.recv_from(&mut rx) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                if idx == 0 {
                    if src.ip() != Ipv4Addr::LOCALHOST
                        || !(1..=INNER).contains(&len)
                        || !send_rate.allow()
                    {
                        continue;
                    }
                    if c.role == Role::Dialer {
                        if endpoint.is_none()
                            || (endpoint != Some(src)
                                && last_local.elapsed() > Duration::from_secs(15))
                        {
                            endpoint = Some(src)
                        }
                        if endpoint != Some(src) {
                            continue;
                        }
                        last_local = Instant::now()
                    } else if endpoint != Some(src) {
                        continue;
                    }
                    if let Some(fd) = &raw {
                        let n = codec.encode(&rx[..len], &mut tx[28..])?;
                        ident = ident.wrapping_add(1);
                        raw_header(&c, n, ident, &mut tx);
                        let _ = send_raw(fd, c.peer_receive_ip, &tx[..28 + n]);
                    } else {
                        let n = codec.encode(&rx[..len], &mut tx)?;
                        let _ = wire.send_to(&tx[..n], remote);
                    }
                } else {
                    if src != peer || !recv_rate.allow() {
                        continue;
                    }
                    if let (Some(dst), Some(data)) = (endpoint, codec.decode(&rx[..len])) {
                        let _ = local.send_to(data, dst);
                    }
                }
            }
        }
    }
}
fn main() -> Result<()> {
    let a: Vec<String> = env::args().collect();
    ensure!(
        a.len() == 4 && matches!(a[1].as_str(), "check" | "run"),
        "usage: rezmir-spoof-bridge check|run manifest.json key.hex"
    );
    let c: Config = serde_json::from_slice(&fs::read(&a[2])?)?;
    c.validate()?;
    let key = load_key(&a[3])?;
    if a[1] == "check" {
        println!("manifest and private key valid; no network test");
        return Ok(());
    }
    run(c, key)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directional_auth_replay() {
        let key = [7; 32];
        let mut a = Codec::new(&key, Role::Listener).unwrap();
        let mut b = Codec::new(&key, Role::Dialer).unwrap();
        let mut buf = [0; FRAME];
        let n = a.encode(b"hello", &mut buf).unwrap();
        assert_eq!(b.decode(&buf[..n]), Some(b"hello".as_slice()));
        assert!(b.decode(&buf[..n]).is_none());
        assert!(a.decode(&buf[..n]).is_none());
        buf[n - 1] ^= 1;
        assert!(b.decode(&buf[..n]).is_none());
    }
    #[test]
    fn replay_reordering_wrap() {
        let t = Instant::now();
        let mut r = Replay::new(1, 100, t);
        assert!(r.accept(99, t));
        assert!(!r.accept(99, t));
        assert!(r.accept(101, t));
        assert!(!r.accept(100, t));
        assert!(r.accept(40000, t));
        assert!(!r.accept(100, t));
        assert!(r.accept(39999, t));
        assert!(!r.accept(39999, t));
    }
    #[test]
    fn header_checksums() {
        let c:Config=serde_json::from_str(r#"{"role":"listener","receive_ip":"10.77.1.10","source_ip":"10.77.1.91","peer_receive_ip":"10.77.2.20","peer_source_ip":"10.77.2.92","wire_port":33991,"peer_wire_port":33992,"shim_port":33981,"core_port":33980}"#).unwrap();
        let mut p = [0u8; 100];
        p[28..31].copy_from_slice(b"abc");
        raw_header(&c, 3, 1, &mut p);
        assert_eq!(fold(sum_words(&p[..20])), 0);
        assert_eq!(
            fold(sum_words(&p[12..20]) + 17 + 11 + sum_words(&p[20..31])),
            0
        );
        assert_eq!(&p[12..16], &[10, 77, 1, 91]);
    }
}
