//! Ordered fallback; no packet forgery, no replay of user data.
use super::*;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathConfig {
    id: String,
    transport: Kind,
    link: String,
    #[serde(default)]
    bbr: bool,
    source_ip: Option<IpAddr>,
    #[serde(default)]
    profile: Option<Profile>,
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub fn validate(r: &Rule) -> Result<()> {
    if r.health_interval_secs != 0 && !(5..=300).contains(&r.health_interval_secs) {
        bail!("health_interval_secs must be zero or 5..300")
    }
    if !(5..=300).contains(&r.retry_primary_secs) {
        bail!("retry_primary_secs must be 5..300")
    }
    if r.transport == Kind::Smart {
        if !(2..=4).contains(&r.paths.len()) || r.max_sessions < r.paths.len() {
            bail!("smart requires 2..4 paths and at least one session per path")
        }
        if !r.link.is_empty() || r.bbr || r.source_ip.is_some() {
            bail!("smart link, bbr and source_ip belong in paths")
        }
        let mut ids = HashSet::new();
        for p in &r.paths {
            if !valid_id(&p.id)
                || !ids.insert(&p.id)
                || p.transport == Kind::Smart
                || r.name.len() + p.id.len() + 1 > 64
            {
                bail!("invalid smart path id, name length or recursive smart")
            }
        }
    } else if !r.paths.is_empty() {
        bail!("paths require smart transport")
    }
    for p in expand(r) {
        if p.link.trim().is_empty() {
            bail!("link required")
        }
        if p.transport.external_relay() {
            let a: SocketAddr = p
                .link
                .parse()
                .context("external carrier requires literal loopback IP:port")?;
            if (matches!(p.transport, Kind::SpoofQuic | Kind::BridgeQuic) && !a.is_ipv4())
                || !a.ip().is_loopback()
                || a.port() == 0
                || p.source_ip.is_some()
            {
                bail!("external carrier requires loopback link and no source_ip; configure the external carrier itself")
            }
        }
        if p.bbr && !matches!(p.transport, Kind::Quic | Kind::SpoofQuic | Kind::BridgeQuic) {
            bail!("bbr is only available for quic")
        }
    }
    Ok(())
}
pub fn expand(r: &Rule) -> Vec<Rule> {
    if r.transport != Kind::Smart {
        return vec![r.clone()];
    }
    r.paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut x = r.clone();
            // ':' is forbidden in configured rule IDs; prevents collisions with ordinary rules.
            x.name = format!("{}:{}", r.name, p.id);
            x.link = p.link.clone();
            x.transport = p.transport;
            x.bbr = p.bbr;
            x.source_ip = p.source_ip;
            if let Some(profile) = p.profile {
                x.profile = profile;
            }
            x.paths.clear();
            x.max_sessions =
                r.max_sessions / r.paths.len() + usize::from(i < r.max_sessions % r.paths.len());
            x
        })
        .collect()
}
pub fn check_source(ip: IpAddr) -> Result<()> {
    if ip.is_unspecified() || ip.is_multicast() {
        bail!("source_ip must be an assigned unicast address")
    }
    let _tcp =
        std::net::TcpListener::bind(SocketAddr::new(ip, 0)).context("TCP source bind rejected")?;
    let _udp =
        std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).context("UDP source bind rejected")?;
    Ok(())
}

#[derive(Clone, Default, Serialize)]
struct PathStatus {
    carrier: String,
    attempts: u64,
    successes: u64,
    failures: u64,
    last_success_unix: Option<u64>,
    last_failure_unix: Option<u64>,
}
#[derive(Default, Serialize)]
pub struct Counters {
    pub upload_bytes: std::sync::atomic::AtomicU64,
    pub download_bytes: std::sync::atomic::AtomicU64,
    pub active: std::sync::atomic::AtomicU64,
    pub setup_ms: std::sync::atomic::AtomicU64,
}
impl Counters {
    pub fn session(self: &Arc<Self>, elapsed: Duration) -> SessionGuard {
        self.setup_ms.store(
            elapsed.as_millis().min(u64::MAX as u128) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        self.active
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        SessionGuard(self.clone())
    }
}
fn serialize_counters<S: serde::Serializer>(
    c: &Arc<Counters>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    c.as_ref().serialize(s)
}
pub struct SessionGuard(Arc<Counters>);
impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}
#[derive(Default, Serialize)]
struct RuleStatus {
    #[serde(serialize_with = "serialize_counters")]
    counters: Arc<Counters>,
    selected: Option<String>,
    paths: HashMap<String, PathStatus>,
}
#[derive(Clone, Default)]
pub struct State(Arc<std::sync::Mutex<HashMap<String, RuleStatus>>>);
impl State {
    fn init(&self, name: &str, paths: &[Path], counters: Arc<Counters>) {
        self.0.lock().unwrap().insert(
            name.into(),
            RuleStatus {
                counters,
                selected: None,
                paths: paths
                    .iter()
                    .map(|p| {
                        (
                            p.id.clone(),
                            PathStatus {
                                carrier: match p.rule.transport {
                                    Kind::ProviderRelay => "provider_relay".into(),
                                    Kind::SpoofQuic => "spoof_quic".into(),
                                    Kind::BridgeQuic => "bridge_quic".into(),
                                    k => format!("{k:?}").to_lowercase(),
                                },
                                ..PathStatus::default()
                            },
                        )
                    })
                    .collect(),
            },
        );
    }
    fn event(&self, name: &str, id: &str, ok: Option<bool>) {
        let mut all = self.0.lock().unwrap();
        let r = all.get_mut(name).unwrap();
        let p = r.paths.get_mut(id).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match ok {
            None => p.attempts += 1,
            Some(true) => {
                p.successes += 1;
                p.last_success_unix = Some(now);
                r.selected = Some(id.into());
            }
            Some(false) => {
                p.failures += 1;
                p.last_failure_unix = Some(now);
            }
        }
    }
}
pub fn start_status(file: String, state: State) {
    tokio::spawn(async move {
        loop {
            let data = serde_json::to_vec_pretty(&serde_json::json!({
                "schema":1, "updated_unix":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                "rules": &*state.0.lock().unwrap()
            }));
            if let Ok(data) = data {
                let tmp = format!("{file}.tmp");
                if let Err(e) = fs::write(&tmp, data).and_then(|_| fs::rename(&tmp, &file)) {
                    eprintln!("status write failed: {e}");
                }
            }
            sleep(Duration::from_secs(2)).await;
        }
    });
}
struct Path {
    id: String,
    rule: Rule,
    dialer: Dialer,
    pool: Option<Pool>,
    cooldown: std::sync::Mutex<Option<Instant>>,
}
struct Inner {
    name: String,
    paths: Vec<Path>,
    retry: Duration,
    state: State,
    counters: Arc<Counters>,
}
#[derive(Clone)]
pub struct Group(Arc<Inner>);
impl Group {
    pub async fn new(r: &Rule, t: Tls, state: State) -> Result<Self> {
        let mut paths = Vec::new();
        for (i, rule) in expand(r).into_iter().enumerate() {
            let pool = if rule.mode == Mode::Reverse {
                let mut listener = transport::listen(rule.clone(), t.clone()).await?;
                let pool: Pool = Arc::new(ReversePool::default());
                let accept_pool = pool.clone();
                let capacity = rule.max_sessions;
                tokio::spawn(async move {
                    while let Some(l) = listener.recv().await {
                        let mut q = accept_pool.queue.lock().await;
                        q.retain(|(at, _)| at.elapsed() < Duration::from_secs(58));
                        if q.len() >= capacity {
                            q.pop_front();
                        }
                        q.push_back((Instant::now(), l));
                        drop(q);
                        accept_pool.ready.notify_one();
                    }
                });
                Some(pool)
            } else {
                None
            };
            let id = if r.transport == Kind::Smart {
                r.paths[i].id.clone()
            } else {
                format!("{:?}", rule.transport).to_lowercase()
            };
            paths.push(Path {
                id,
                dialer: Dialer::new(rule.clone(), t.clone()),
                rule,
                pool,
                cooldown: std::sync::Mutex::new(None),
            });
        }
        let counters = Arc::new(Counters::default());
        state.init(&r.name, &paths, counters.clone());
        Ok(Self(Arc::new(Inner {
            name: r.name.clone(),
            paths,
            retry: Duration::from_secs(r.retry_primary_secs),
            state,
            counters,
        })))
    }
    pub fn counters(&self) -> Arc<Counters> {
        self.0.counters.clone()
    }
    pub async fn acquire(&self) -> Result<Link> {
        let g = &self.0;
        let mut order: Vec<_> = g.paths.iter().collect();
        // Prefer primary when its retry window has elapsed; cool paths go last.
        order.sort_by_key(|p| {
            p.cooldown
                .lock()
                .unwrap()
                .is_some_and(|at| at > Instant::now())
        });
        let mut reason = String::new();
        let smart = order.len() > 1;
        for p in order {
            g.state.event(&g.name, &p.id, None);
            let attempt = acquire(&p.rule, &p.dialer, &p.pool);
            let outcome = if smart {
                match timeout(Duration::from_secs(3), attempt).await {
                    Ok(v) => v,
                    Err(_) => Err(anyhow::anyhow!("path time limit")),
                }
            } else {
                attempt.await
            };
            match outcome {
                Ok(link) => {
                    *p.cooldown.lock().unwrap() = None;
                    g.state.event(&g.name, &p.id, Some(true));
                    return Ok(link);
                }
                Err(e) => {
                    *p.cooldown.lock().unwrap() = Some(Instant::now() + g.retry);
                    g.state.event(&g.name, &p.id, Some(false));
                    reason = format!("{}: {e:#}", p.id);
                }
            }
        }
        bail!("all paths failed: {reason}")
    }
    pub fn start_health(&self, secs: u64, limit: Arc<Semaphore>) {
        if secs == 0 {
            return;
        }
        let g = self.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(secs)).await;
                if let Ok(_permit) = limit.clone().try_acquire_owned() {
                    // Connect to the configured target and drop without sending payload.
                    // UDP ACK verifies the link/socket only, not remote service response.
                    let _ = g.acquire().await;
                }
            }
        });
    }
}
