mod smart;
mod transport;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::BufReader,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, Mutex, Notify, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsAcceptor, TlsConnector,
};
use transport::{Dialer, Kind};

const START: u8 = 0x52;
const ACK: u8 = 0x01;
const MAX_DGRAM: usize = 65507;
const UDP_IDLE: Duration = Duration::from_secs(90);
const WAIT: Duration = Duration::from_secs(7);
const SLOT_IDLE: Duration = Duration::from_secs(60);

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
enum Role {
    Entry,
    Exit,
}
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Direct,
    Reverse,
}
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
enum Proto {
    Tcp,
    Udp,
}
/// Bounded, opt-in performance envelope. No wire-format changes.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Profile {
    Eco,
    #[default]
    Balanced,
    Speed,
    Latency,
    Legacy,
}
impl Profile {
    fn copy_buffer(self) -> usize {
        match self {
            Self::Speed => 32 * 1024,
            Self::Balanced => 16 * 1024,
            _ => 8 * 1024,
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    mode: Mode,
    protocol: Proto,
    #[serde(default)]
    link: String,
    user_listen: Option<SocketAddr>,
    target: Option<String>,
    #[serde(default = "slots")]
    max_sessions: usize,
    #[serde(default)]
    transport: Kind,
    #[serde(default)]
    bbr: bool,
    #[serde(default)]
    profile: Profile,
    #[serde(default)]
    source_ip: Option<IpAddr>,
    #[serde(default)]
    paths: Vec<smart::PathConfig>,
    #[serde(default)]
    health_interval_secs: u64,
    #[serde(default = "retry_secs")]
    retry_primary_secs: u64,
}
fn retry_secs() -> u64 {
    20
}
fn slots() -> usize {
    16
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    role: Role,
    ca: String,
    cert: String,
    key: String,
    rules: Vec<Rule>,
    status_file: Option<String>,
}
#[derive(Clone)]
struct Tls {
    server: TlsAcceptor,
    client: TlsConnector,
    peer: ServerName<'static>,
    server_config: Arc<rustls::ServerConfig>,
    client_config: Arc<rustls::ClientConfig>,
}
fn cfg(path: &str) -> Result<Config> {
    let c: Config = serde_json::from_slice(&fs::read(path)?)?;
    if c.rules.is_empty() || c.rules.len() > 64 {
        bail!("1..64 rules required")
    }
    if c.rules.iter().any(|r| r.max_sessions > 512)
        || c.rules.iter().map(|r| r.max_sessions).sum::<usize>() > 512
    {
        bail!("total max_sessions must not exceed 512 in this release")
    }
    let mut names = HashSet::new();
    let mut user = HashSet::new();
    let mut links = HashSet::new();
    for r in &c.rules {
        if r.name.is_empty()
            || r.name.len() > 64
            || !r
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !names.insert(&r.name)
        {
            bail!("invalid or duplicate rule name")
        }
        if !(1..=512).contains(&r.max_sessions) {
            bail!("max_sessions must be 1..512")
        }
        smart::validate(r)?;
        let listen = (c.role == Role::Entry) == (r.mode == Mode::Reverse);
        for path in smart::expand(r) {
            if listen {
                if path.source_ip.is_some() {
                    bail!("source_ip is dial-side only")
                }
                let a: SocketAddr = path.link.parse().context("listener link must be IP:port")?;
                if a.port() == 0 || !links.insert((path.transport.udp(), a)) {
                    bail!("invalid or duplicate link listener")
                }
            } else if let Some(ip) = path.source_ip {
                smart::check_source(ip)?;
            }
        }
        if c.role == Role::Entry {
            let a = r.user_listen.context("entry requires user_listen")?;
            if r.target.is_some() || a.port() == 0 || !user.insert((r.protocol, a)) {
                bail!("invalid/duplicate entry rule")
            }
        } else if r.user_listen.is_some() || r.target.as_ref().is_none_or(|t| t.trim().is_empty()) {
            bail!("exit requires a fixed target")
        }
    }
    for (p, a) in user {
        if links.contains(&(p == Proto::Udp, a)) {
            bail!("user port overlaps link listener")
        }
    }
    Ok(c)
}
fn tls(c: &Config) -> Result<Tls> {
    let mut ca = rustls::RootCertStore::empty();
    for x in rustls_pemfile::certs(&mut BufReader::new(fs::File::open(&c.ca)?)) {
        ca.add(x?)?;
    }
    if ca.is_empty() {
        bail!("empty CA")
    }
    let certs = rustls_pemfile::certs(&mut BufReader::new(fs::File::open(&c.cert)?))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(&c.key)?))?
        .context("private key missing")?;
    // Classical TLS 1.3 with the small ring provider; no post-quantum claim.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(ca.clone()),
        provider.clone(),
    )
    .build()?;
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs.clone(), key.clone_key())?;
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(ca)
        .with_client_auth_cert(certs, key)?;
    client.enable_early_data = false;
    let peer = ServerName::try_from(if c.role == Role::Entry {
        "rezmir-exit"
    } else {
        "rezmir-entry"
    })?
    .to_owned();
    let server_config = Arc::new(server);
    let client_config = Arc::new(client);
    Ok(Tls {
        server: TlsAcceptor::from(server_config.clone()),
        client: TlsConnector::from(client_config.clone()),
        peer,
        server_config,
        client_config,
    })
}
trait AsyncLink: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncLink for T {}
type Link = Box<dyn AsyncLink>;
#[derive(Default)]
struct ReversePool {
    queue: Mutex<VecDeque<(tokio::time::Instant, Link)>>,
    ready: Notify,
}
type Pool = Arc<ReversePool>;
async fn acquire(r: &Rule, t: &Dialer, pool: &Option<Pool>) -> Result<Link> {
    if let Some(p) = pool {
        let end = tokio::time::Instant::now() + WAIT;
        loop {
            // Register before examining queue: avoids a lost notification when
            // producer inserts between empty check and waiting.
            let notice = p.ready.notified();
            tokio::pin!(notice);
            notice.as_mut().enable();
            let item = {
                let mut q = p.queue.lock().await;
                q.retain(|(at, _)| at.elapsed() < Duration::from_secs(58));
                q.pop_front()
            };
            let Some((_, mut link)) = item else {
                if tokio::time::timeout_at(end, notice).await.is_err() {
                    bail!("no reverse slots")
                }
                continue;
            };
            if matches!(
                tokio::time::timeout_at(end, begin(r, &mut link)).await,
                Ok(Ok(()))
            ) {
                return Ok(link);
            }
            if tokio::time::Instant::now() >= end {
                bail!("no responsive reverse slot")
            }
        }
    } else {
        let mut link = t.open().await?;
        begin(r, &mut link).await?;
        Ok(link)
    }
}
async fn begin(r: &Rule, l: &mut Link) -> Result<()> {
    timeout(WAIT, async {
        let name = r.name.as_bytes();
        let mut header = [0u8; 3 + u8::MAX as usize];
        header[0] = START;
        header[1] = if r.protocol == Proto::Tcp { 1 } else { 2 };
        header[2] = name.len() as u8;
        header[3..3 + name.len()].copy_from_slice(name);
        l.write_all(&header[..3 + name.len()]).await?;
        l.flush().await?;
        if l.read_u8().await? != ACK {
            bail!("target unavailable")
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
async fn frame_read<R: AsyncRead + Unpin>(r: &mut R, b: &mut [u8]) -> Result<usize> {
    let n = r.read_u16().await? as usize;
    if n > b.len() {
        bail!("oversize UDP frame")
    }
    r.read_exact(&mut b[..n]).await?;
    Ok(n)
}
// A single write per framed datagram. The caller reserves the two-byte prefix
// in its existing receive buffer rather than allocating another full datagram.
async fn frame_write<W: AsyncWrite + Unpin>(w: &mut W, b: &mut [u8], n: usize) -> Result<()> {
    if n > MAX_DGRAM || n + 2 > b.len() {
        bail!("oversize UDP frame")
    }
    b[..2].copy_from_slice(&(n as u16).to_be_bytes());
    w.write_all(&b[..n + 2]).await?;
    w.flush().await?;
    Ok(())
}
async fn serve_exit(r: &Rule, mut l: Link, wait: Duration) -> Result<()> {
    let request = match timeout(wait, l.read_u8()).await {
        Ok(r) => r?,
        Err(_) if wait == SLOT_IDLE => return Ok(()),
        Err(_) => bail!("start timeout"),
    };
    if request != START {
        bail!("invalid message")
    }
    let mut header = [0u8; 2];
    timeout(WAIT, l.read_exact(&mut header)).await??;
    let mut name = vec![0; header[1] as usize];
    timeout(WAIT, l.read_exact(&mut name)).await??;
    if header[0] != (if r.protocol == Proto::Tcp { 1 } else { 2 }) || name != r.name.as_bytes() {
        bail!("rule name or protocol mismatch")
    }

    let target = r.target.as_deref().context("target missing")?;
    match r.protocol {
        Proto::Tcp => {
            let mut s = timeout(WAIT, TcpStream::connect(target)).await??;
            s.set_nodelay(true)?;
            l.write_u8(ACK).await?;
            l.flush().await?;
            let n = r.profile.copy_buffer();
            tokio::io::copy_bidirectional_with_sizes(&mut l, &mut s, n, n).await?;
        }
        Proto::Udp => {
            let dst = timeout(WAIT, tokio::net::lookup_host(target))
                .await??
                .next()
                .context("target DNS failed")?;
            let s = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
            s.connect(dst).await?;
            l.write_u8(ACK).await?;
            l.flush().await?;
            let (mut rd, mut wr) = tokio::io::split(l);
            let (mut a, mut b) = (vec![0; MAX_DGRAM], vec![0; MAX_DGRAM + 2]);
            return udp_exit_pumps(&s, &mut rd, &mut wr, &mut a, &mut b).await;
        }
    }
    Ok(())
}
async fn udp_exit_pumps<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    s: &UdpSocket,
    rd: &mut R,
    wr: &mut W,
    a: &mut [u8],
    b: &mut [u8],
) -> Result<()> {
    let up = async {
        loop {
            let n = timeout(UDP_IDLE, frame_read(rd, a)).await??;
            s.send(&a[..n]).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let down = async {
        loop {
            let n = timeout(UDP_IDLE, s.recv(&mut b[2..])).await??;
            frame_write(wr, b, n).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {r=up=>r,r=down=>r}
}
// Count application bytes without additional payload buffers or locks.
struct Metered<T> {
    inner: T,
    c: Arc<smart::Counters>,
}
impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, std::task::Poll::Ready(Ok(()))) {
            self.c.upload_bytes.fetch_add(
                (buf.filled().len() - before) as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = result {
            self.c
                .download_bytes
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
async fn entry_udp_session(
    group: smart::Group,
    s: Arc<UdpSocket>,
    peer: SocketAddr,
    mut q: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let start = std::time::Instant::now();
    let l = group.acquire().await?;
    let c = group.counters();
    let _session = c.session(start.elapsed());
    let (mut rd, mut wr) = tokio::io::split(l);
    let mut b = vec![0; MAX_DGRAM];
    let up = async {
        while let Ok(Some(p)) = timeout(UDP_IDLE, q.recv()).await {
            wr.write_all(&p).await?;
            wr.flush().await?;
            c.upload_bytes.fetch_add(
                p.len().saturating_sub(2) as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        Ok::<(), anyhow::Error>(())
    };
    let down = async {
        loop {
            let n = timeout(UDP_IDLE, frame_read(&mut rd, &mut b)).await??;
            let sent = s.send_to(&b[..n], peer).await?;
            c.download_bytes
                .fetch_add(sent as u64, std::sync::atomic::Ordering::Relaxed);
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {r=up=>r,r=down=>r}
}
async fn run_entry(r: Rule, t: Tls, state: smart::State) -> Result<()> {
    let group = smart::Group::new(&r, t, state).await?;
    let limit = Arc::new(Semaphore::new(r.max_sessions));
    group.start_health(r.health_interval_secs, limit.clone());
    let addr = r.user_listen.unwrap();
    match r.protocol {
        Proto::Tcp => {
            let listener = TcpListener::bind(addr).await?;
            eprintln!("{} ready TCP {}", r.name, addr);
            loop {
                let (s, _) = listener.accept().await?;
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    continue;
                };
                let (r, group) = (r.clone(), group.clone());
                tokio::spawn(async move {
                    let _p = permit;
                    let result = async {
                        s.set_nodelay(true)?;
                        let start = std::time::Instant::now();
                        let mut l = group.acquire().await?;
                        let c = group.counters();
                        let _session = c.session(start.elapsed());
                        let mut s = Metered { inner: s, c };
                        let n = r.profile.copy_buffer();
                        tokio::io::copy_bidirectional_with_sizes(&mut s, &mut l, n, n).await?;
                        Ok::<(), anyhow::Error>(())
                    }
                    .await;
                    if let Err(e) = result {
                        eprintln!("{}: {e:#}", r.name)
                    }
                });
            }
        }
        Proto::Udp => {
            let s = Arc::new(UdpSocket::bind(addr).await?);
            eprintln!("{} ready UDP {}", r.name, addr);
            let mut peers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut buf = vec![0; MAX_DGRAM + 2];
            loop {
                let (n, peer) = s.recv_from(&mut buf[2..]).await?;
                buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
                if let Some(q) = peers.get(&peer).filter(|q| !q.is_closed()) {
                    // Reserve space first; no allocation on a full UDP queue.
                    if let Ok(permit) = q.try_reserve() {
                        permit.send(buf[..n + 2].to_vec());
                    }
                    continue;
                }
                // Bound the peer map, without traversing it on every packet.
                peers.retain(|_, q| !q.is_closed());
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    continue;
                };
                let (tx, rx) = mpsc::channel(8);
                let _ = tx.try_send(buf[..n + 2].to_vec());
                peers.insert(peer, tx);
                let (r, group, s) = (r.clone(), group.clone(), s.clone());
                tokio::spawn(async move {
                    let _p = permit;
                    if let Err(e) = entry_udp_session(group, s, peer, rx).await {
                        eprintln!("{}: {e:#}", r.name)
                    }
                });
            }
        }
    }
}
async fn run_exit(r: Rule, t: Tls) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for path in smart::expand(&r) {
        tasks.spawn(run_exit_path(path, t.clone()));
    }
    tasks.join_next().await.context("no exit path")??
}
async fn run_exit_path(r: Rule, t: Tls) -> Result<()> {
    if r.mode == Mode::Direct {
        let mut listener = transport::listen(r.clone(), t).await?;
        let sem = Arc::new(Semaphore::new(r.max_sessions));
        eprintln!("{} ready on {} {:?}", r.name, r.link, r.transport);
        while let Some(l) = listener.recv().await {
            let Ok(p) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let r = r.clone();
            tokio::spawn(async move {
                let _p = p;
                if let Err(e) = serve_exit(&r, l, WAIT).await {
                    eprintln!("{}: {e:#}", r.name)
                }
            });
        }
        bail!("transport listener stopped")
    } else {
        // Fixed upper limit on concurrent reverse slots. Backoff also prevents busy loops.
        eprintln!("{} reverse {} slots", r.name, r.max_sessions);
        let mut tasks = tokio::task::JoinSet::new();
        let t = Dialer::new(r.clone(), t);
        for i in 0..r.max_sessions {
            let (r, t) = (r.clone(), t.clone());
            tasks.spawn(async move {
                sleep(Duration::from_millis((i as u64 % 32) * 25)).await;
                let mut delay = 1;
                loop {
                    let res = async {
                        let l = t.open().await?;
                        serve_exit(&r, l, SLOT_IDLE).await
                    }
                    .await;
                    if res.is_ok() {
                        delay = 1
                    } else {
                        delay = (delay * 2).min(15)
                    }
                    if res.is_ok() {
                        // Replenish promptly after a completed session, not one second later.
                        // A small floor prevents a busy loop on rapid short sessions.
                        sleep(Duration::from_millis(
                            if r.profile == Profile::Eco || r.profile == Profile::Legacy {
                                1000
                            } else {
                                50
                            },
                        ))
                        .await;
                    } else {
                        sleep(Duration::from_secs(delay)).await;
                    }
                }
            });
        }
        tasks.join_next().await.context("no reverse workers")??;
        bail!("reverse worker exited")
    }
}
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() == 2 && a[1] == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if a.len() != 3 {
        bail!("usage: rezmir-core check|run config.json | status status.json | check-source IP")
    }
    if a[1] == "status" {
        println!("{}", fs::read_to_string(&a[2])?);
        return Ok(());
    }
    if a[1] == "check-source" {
        smart::check_source(a[2].parse()?)?;
        println!("Local bind accepted (not proof of end-to-end reachability or IP spoofing)");
        return Ok(());
    }
    if !matches!(a[1].as_str(), "check" | "run") {
        bail!("unknown command")
    }

    let c = cfg(&a[2])?;
    let t = tls(&c)?;
    if a[1] == "check" {
        println!("configuration and TLS files valid");
        return Ok(());
    }
    let state = smart::State::default();
    if let Some(file) = c.status_file {
        if c.role != Role::Entry {
            bail!("status_file is entry-side only")
        }
        smart::start_status(file, state.clone());
    }
    let mut tasks = tokio::task::JoinSet::new();
    for r in c.rules {
        let t = t.clone();
        let role = c.role;
        let state = state.clone();
        tasks.spawn(async move {
            if role == Role::Entry {
                run_entry(r, t, state).await
            } else {
                run_exit(r, t).await
            }
        });
    }
    tokio::select! {r=tasks.join_next()=>{r.context("no rule tasks")???;bail!("rule stopped unexpectedly")},_=tokio::signal::ctrl_c()=>Ok(())}
}

#[cfg(test)]
mod framing_tests {
    use super::*;
    #[tokio::test]
    async fn framed_datagram_boundaries() {
        for n in [0, 1, 1200, MAX_DGRAM] {
            let (mut a, mut b) = tokio::io::duplex(MAX_DGRAM + 2);
            let mut input = vec![0xab; n + 2];
            frame_write(&mut a, &mut input, n).await.unwrap();
            let mut output = vec![0; MAX_DGRAM];
            assert_eq!(frame_read(&mut b, &mut output).await.unwrap(), n);
            assert!(output[..n].iter().all(|v| *v == 0xab));
        }
        let (mut a, _) = tokio::io::duplex(16);
        assert!(frame_write(&mut a, &mut [0; 16], MAX_DGRAM + 1)
            .await
            .is_err());
    }
}
