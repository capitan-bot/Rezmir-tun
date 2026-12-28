//! Independent transport adapters. Application framing and fixed targets are shared.
use super::{Link, Profile, Rule, Tls, WAIT};
use anyhow::{bail, Context, Result};
use async_tungstenite::tungstenite::protocol::WebSocketConfig;
use futures::future::poll_fn;
use std::{net::SocketAddr, sync::Arc, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{mpsc, oneshot, Mutex, Semaphore},
    time::timeout,
};
use tokio_kcp::{KcpConfig, KcpListener, KcpNoDelayConfig, KcpStream};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use ws_stream_tungstenite::WsStream;

#[derive(serde::Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Tcp,
    Tcpmux,
    Ws,
    Wss,
    Quic,
    Kcp,
    Smart,
    Paqet,
    #[serde(rename = "provider_relay")]
    ProviderRelay,
    #[serde(rename = "spoof_quic")]
    SpoofQuic,
    #[serde(rename = "bridge_quic")]
    BridgeQuic,
}
impl Kind {
    pub fn external_relay(self) -> bool {
        matches!(
            self,
            Self::Paqet | Self::ProviderRelay | Self::SpoofQuic | Self::BridgeQuic
        )
    }
    pub fn udp(self) -> bool {
        matches!(
            self,
            Self::Quic | Self::Kcp | Self::SpoofQuic | Self::BridgeQuic
        )
    }
}
const READY: u8 = 0xa7;
type Request = oneshot::Sender<yamux::Stream>;
type MuxTx = mpsc::Sender<Request>;
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(128 * 1024)
        .max_message_size(Some(64 * 1024))
        .max_frame_size(Some(64 * 1024))
}
async fn ws_client(s: Link) -> Result<Link> {
    let ws = timeout(
        WAIT,
        async_tungstenite::client_async_with_config(
            "ws://rezmir.invalid/rezmir",
            s.compat(),
            Some(ws_config()),
        ),
    )
    .await??
    .0;
    Ok(Box::new(WsStream::new(ws).compat()))
}
async fn ws_server(s: Link) -> Result<Link> {
    let callback =
        |request: &async_tungstenite::tungstenite::handshake::server::Request,
         response: async_tungstenite::tungstenite::handshake::server::Response| {
            if request.uri().path() != "/rezmir" {
                let mut r = async_tungstenite::tungstenite::http::Response::new(Some(
                    "Not found".to_string(),
                ));
                *r.status_mut() = async_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
                Err(r)
            } else {
                Ok(response)
            }
        };
    let ws = timeout(
        WAIT,
        async_tungstenite::accept_hdr_async_with_config(s.compat(), callback, Some(ws_config())),
    )
    .await??;
    Ok(Box::new(WsStream::new(ws).compat()))
}
async fn tls_client(t: &Tls, s: Link) -> Result<Link> {
    Ok(Box::new(
        timeout(WAIT, t.client.connect(t.peer.clone(), s)).await??,
    ))
}
async fn tls_server(t: &Tls, s: Link) -> Result<Link> {
    Ok(Box::new(timeout(WAIT, t.server.accept(s)).await??))
}
async fn tcp(r: &Rule) -> Result<Link> {
    let s = if let Some(ip) = r.source_ip {
        let dst = addr(r).await?;
        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(SocketAddr::new(ip, 0))?;
        timeout(WAIT, socket.connect(dst)).await??
    } else {
        timeout(WAIT, TcpStream::connect(&r.link)).await??
    };
    s.set_nodelay(true)?;
    Ok(Box::new(s))
}
fn kcp_config(profile: Profile) -> KcpConfig {
    // Keep congestion control enabled in EVERY profile (nc = false).
    // Do not disable congestion control just to inflate a benchmark result.
    let (window, interval, fast, flush_ack) = match profile {
        Profile::Legacy | Profile::Eco => (64, 40, false, false),
        Profile::Balanced => (128, 20, true, false),
        Profile::Speed => (256, 15, true, false),
        Profile::Latency => (64, 10, true, true),
    };
    KcpConfig {
        stream: true,
        mtu: 1200,
        wnd_size: (window, window),
        nodelay: KcpNoDelayConfig {
            nodelay: fast,
            interval,
            resend: if fast { 2 } else { 0 },
            nc: false,
        },
        flush_acks_input: flush_ack,
        session_expire: Duration::from_secs(120),
        flush_write: true,
        ..Default::default()
    }
}
async fn addr(r: &Rule) -> Result<SocketAddr> {
    timeout(WAIT, tokio::net::lookup_host(&r.link))
        .await??
        .find(|a| r.source_ip.is_none_or(|ip| ip.is_ipv4() == a.is_ipv4()))
        .context("no compatible link address")
}
async fn dial_single(r: &Rule, t: &Tls) -> Result<Link> {
    let s = if r.transport == Kind::Kcp {
        {
            let dst = addr(r).await?;
            if let Some(ip) = r.source_ip {
                let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
                Box::new(
                    timeout(
                        WAIT,
                        KcpStream::connect_with_socket(&kcp_config(r.profile), socket, dst),
                    )
                    .await??,
                ) as Link
            } else {
                Box::new(timeout(WAIT, KcpStream::connect(&kcp_config(r.profile), dst)).await??)
                    as Link
            }
        }
    } else {
        tcp(r).await?
    };
    match r.transport {
        Kind::Ws => tls_client(t, ws_client(s).await?).await,
        Kind::Wss => ws_client(tls_client(t, s).await?).await,
        _ => tls_client(t, s).await,
    }
}
async fn accept_single(r: &Rule, t: &Tls, s: Link) -> Result<Link> {
    match r.transport {
        Kind::Ws => tls_server(t, ws_server(s).await?).await,
        Kind::Wss => ws_server(tls_server(t, s).await?).await,
        _ => tls_server(t, s).await,
    }
}
fn mux_config(n: usize, profile: Profile) -> yamux::Config {
    let mut c = yamux::Config::default();
    let n = if profile == Profile::Legacy {
        n * 2 + 4
    } else {
        n + 4
    };
    let extra = match profile {
        Profile::Speed => 8 * 1024 * 1024,
        Profile::Balanced => 2 * 1024 * 1024,
        _ => 0,
    };
    c.set_max_num_streams(n);
    c.set_max_connection_receive_window(Some(n * 256 * 1024 + extra));
    c
}
fn mux_dial(s: Link, n: usize, profile: Profile) -> MuxTx {
    let (tx, mut rx) = mpsc::channel::<Request>(n);
    let mut conn = yamux::Connection::new(s.compat(), mux_config(n, profile), yamux::Mode::Client);
    tokio::spawn(async move {
        let mut pending: Option<Request> = None;
        let _: Result<()> = poll_fn(|cx| {
            // Drive the underlying connection even if no new requests arrive.
            match conn.poll_next_inbound(cx) {
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Some(Ok(_unexpected))) => {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending => {}
            }
            if pending.as_ref().is_some_and(|p| p.is_closed()) {
                pending.take();
            }
            if pending.is_none() {
                match rx.poll_recv(cx) {
                    Poll::Ready(Some(req)) => pending = Some(req),
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Pending => {}
                }
            }
            if pending.is_some() {
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(Ok(stream)) => {
                        let _ = pending.take().unwrap().send(stream);
                        cx.waker().wake_by_ref();
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => {}
                }
            }
            Poll::Pending
        })
        .await;
    });
    tx
}
async fn mux_accept(s: Link, n: usize, tx: mpsc::Sender<Link>, profile: Profile) -> Result<()> {
    let mut conn = yamux::Connection::new(s.compat(), mux_config(n, profile), yamux::Mode::Server);
    // Read readiness in a separate task, so the mux driver cannot deadlock.
    let limit = Arc::new(Semaphore::new(n));
    while let Some(stream) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        let s: Link = Box::new(stream?.compat());
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let _p = permit;
            let _ = ready_receive(s, tx).await;
        });
    }
    Ok(())
}
async fn ready_receive(mut s: Link, tx: mpsc::Sender<Link>) -> Result<()> {
    if timeout(WAIT, s.read_u8()).await?? != READY {
        bail!("transport readiness mismatch")
    }
    tx.try_send(s)
        .map_err(|_| anyhow::anyhow!("listener session queue full"))?;
    Ok(())
}
async fn ready_send(mut s: Link) -> Result<Link> {
    timeout(WAIT, async {
        s.write_u8(READY).await?;
        s.flush().await
    })
    .await??;
    Ok(s)
}
fn quic_transport(
    n: usize,
    bbr: bool,
    spoof: bool,
    profile: Profile,
) -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    // Preserve external carrier tuning. Native QUIC gets bounded flow-control
    // headroom; limits are credit, not preallocated buffers.
    let (stream_kib, aggregate_kib, send_kib) = if spoof || profile == Profile::Legacy {
        (128u32, (n as u32 + 4) * 128, 4096u64)
    } else {
        match profile {
            Profile::Eco => (128, 2048, 2048),
            Profile::Latency => (256, 4096, 4096),
            Profile::Balanced => (512, 8192, 8192),
            Profile::Speed => (1024, 16384, 16384),
            Profile::Legacy => unreachable!(),
        }
    };
    let receive_kib = ((n as u32 + 4) * stream_kib).min(aggregate_kib);
    cfg.max_concurrent_bidi_streams((n as u32 + 4).into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window((stream_kib * 1024).into())
        .receive_window((receive_kib * 1024).into())
        .send_window(send_kib * 1024)
        .max_idle_timeout(Some(Duration::from_secs(12).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(4)));
    if spoof {
        cfg.initial_mtu(1200)
            .min_mtu(1200)
            .mtu_discovery_config(None);
    }
    if bbr {
        cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    Arc::new(cfg)
}
fn client_endpoint(t: &Tls, r: &Rule, dst: SocketAddr) -> Result<quinn::Endpoint> {
    let mut crypto = (*t.client_config).clone();
    crypto.alpn_protocols = vec![b"rezmir/2".to_vec()];
    let q = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(q));
    cfg.transport_config(quic_transport(
        r.max_sessions,
        r.bbr,
        matches!(r.transport, Kind::SpoofQuic | Kind::BridgeQuic),
        r.profile,
    ));
    let bind = if let Some(ip) = r.source_ip {
        SocketAddr::new(ip, 0)
    } else {
        if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(cfg);
    Ok(endpoint)
}
fn server_endpoint(t: &Tls, r: &Rule) -> Result<quinn::Endpoint> {
    let mut crypto = (*t.server_config).clone();
    crypto.alpn_protocols = vec![b"rezmir/2".to_vec()];
    let q = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(q));
    cfg.transport_config(quic_transport(
        r.max_sessions,
        r.bbr,
        matches!(r.transport, Kind::SpoofQuic | Kind::BridgeQuic),
        r.profile,
    ));
    Ok(quinn::Endpoint::server(cfg, r.link.parse()?)?)
}
#[derive(Clone)]
pub struct Dialer {
    r: Rule,
    t: Tls,
    mux: Arc<Mutex<Option<MuxTx>>>,
    quic: Arc<Mutex<Option<(quinn::Endpoint, quinn::Connection)>>>,
}
impl Dialer {
    pub fn new(r: Rule, t: Tls) -> Self {
        Self {
            r,
            t,
            mux: Arc::new(Mutex::new(None)),
            quic: Arc::new(Mutex::new(None)),
        }
    }
    pub async fn open(&self) -> Result<Link> {
        match self.r.transport {
            Kind::Tcpmux => {
                let mut cache = self.mux.lock().await;
                if cache.as_ref().is_none_or(|x| x.is_closed()) {
                    let l = dial_single(&self.r, &self.t).await?;
                    *cache = Some(mux_dial(l, self.r.max_sessions, self.r.profile));
                }
                let client = cache.as_ref().unwrap().clone();
                drop(cache);
                let (tx, rx) = oneshot::channel();
                timeout(WAIT, client.send(tx)).await??;
                let stream = timeout(WAIT, rx).await??;
                ready_send(Box::new(stream.compat())).await
            }
            Kind::Quic | Kind::SpoofQuic | Kind::BridgeQuic => {
                let mut cache = self.quic.lock().await;
                if cache
                    .as_ref()
                    .is_none_or(|(_, c)| c.close_reason().is_some())
                {
                    let dst = addr(&self.r).await?;
                    let ep = client_endpoint(&self.t, &self.r, dst)?;
                    let c =
                        timeout(WAIT, ep.connect(dst, self.t.peer.to_str().as_ref())?).await??;
                    *cache = Some((ep, c));
                }
                let conn = cache.as_ref().unwrap().1.clone();
                drop(cache);
                let (send, recv) = timeout(WAIT, conn.open_bi()).await??;
                ready_send(Box::new(tokio::io::join(recv, send))).await
            }
            _ => dial_single(&self.r, &self.t).await,
        }
    }
}
pub async fn listen(r: Rule, t: Tls) -> Result<mpsc::Receiver<Link>> {
    let (tx, rx) = mpsc::channel(r.max_sessions);
    let sem = Arc::new(Semaphore::new(r.max_sessions.clamp(1, 32)));
    match r.transport {
        Kind::Quic | Kind::SpoofQuic | Kind::BridgeQuic => {
            let ep = server_endpoint(&t, &r)?;
            let n = r.max_sessions;
            tokio::spawn(async move {
                while let Some(incoming) = ep.accept().await {
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _p = permit;
                        let Ok(Ok(conn)) = timeout(WAIT, incoming).await else {
                            return;
                        };
                        let limit = Arc::new(Semaphore::new(n));
                        while let Ok((send, recv)) = conn.accept_bi().await {
                            let Ok(p) = limit.clone().try_acquire_owned() else {
                                continue;
                            };
                            let tx = tx.clone();
                            tokio::spawn(async move {
                                let _p = p;
                                let _ =
                                    ready_receive(Box::new(tokio::io::join(recv, send)), tx).await;
                            });
                        }
                    });
                }
            });
        }
        Kind::Kcp => {
            let mut listener = KcpListener::bind(kcp_config(r.profile), &r.link).await?;
            tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    grant(&r, &t, &tx, &sem, Box::new(s));
                }
            });
        }
        _ => {
            let listener = TcpListener::bind(&r.link).await?;
            tokio::spawn(async move {
                while let Ok((s, _)) = listener.accept().await {
                    let _ = s.set_nodelay(true);
                    grant(&r, &t, &tx, &sem, Box::new(s));
                }
            });
        }
    }
    Ok(rx)
}
fn grant(r: &Rule, t: &Tls, tx: &mpsc::Sender<Link>, sem: &Arc<Semaphore>, s: Link) {
    let Ok(p) = sem.clone().try_acquire_owned() else {
        return;
    };
    let (r, t, tx) = (r.clone(), t.clone(), tx.clone());
    tokio::spawn(async move {
        let _p = p;
        if let Ok(s) = accept_single(&r, &t, s).await {
            if r.transport == Kind::Tcpmux {
                let _ = mux_accept(s, r.max_sessions, tx, r.profile).await;
            } else {
                let _ = tx.try_send(s);
            }
        }
    });
}

#[cfg(test)]
mod tuning_tests {
    use super::*;
    #[test]
    fn profiles_bounded_and_congestion_enabled() {
        for profile in [
            Profile::Eco,
            Profile::Balanced,
            Profile::Speed,
            Profile::Latency,
            Profile::Legacy,
        ] {
            let kcp = kcp_config(profile);
            assert!(!kcp.nodelay.nc);
            assert!(kcp.wnd_size.0 <= 256 && kcp.wnd_size.1 <= 256);
            assert!(kcp.nodelay.interval >= 10);
            assert_eq!(kcp.mtu, 1200);
            for n in [1, 16, 512] {
                let _ = mux_config(n, profile);
                let _ = quic_transport(n, false, false, profile);
            }
            assert!(profile.copy_buffer() <= 32 * 1024);
        }
        assert!(
            kcp_config(Profile::Balanced).nodelay.interval
                < kcp_config(Profile::Legacy).nodelay.interval
        );
    }
}
