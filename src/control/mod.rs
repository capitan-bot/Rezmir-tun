//! Bounded TLS management protocol; no remote shell or public plaintext endpoint.
use anyhow::{anyhow, bail, ensure, Context, Result};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::rustls::{
    self, pki_types::ServerName, ClientConfig, ClientConnection, ServerConfig, ServerConnection,
    StreamOwned,
};
pub const BODY_LIMIT: usize = 262144;
const HEAD_LIMIT: usize = 16384;
pub const TIMEOUT: Duration = Duration::from_secs(6);
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("random failed"))?;
    Ok(hex(&b))
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn unhex(s: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(
        s.len() <= max * 2 && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid hex"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}
pub fn hash(s: &str) -> String {
    hex(digest::digest(&digest::SHA256, s.as_bytes()).as_ref())
}
pub fn matches_hash(s: &str, h: &str) -> bool {
    #[allow(deprecated)]
    {
        ring::constant_time::verify_slices_are_equal(hash(s).as_bytes(), h.as_bytes()).is_ok()
    }
}
pub fn valid_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
pub fn read_secret(p: &Path) -> Result<String> {
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_file() && m.permissions().mode() & 0o077 == 0,
        "secret permissions must be 0600 or stricter"
    );
    let s = fs::read_to_string(p)?.trim().to_owned();
    ensure!(valid_token(&s), "invalid secret");
    Ok(s)
}
pub fn private_dir(p: &Path) -> Result<()> {
    if !p.exists() {
        fs::create_dir_all(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_dir() && m.permissions().mode() & 0o077 == 0,
        "private state directory must be 0700"
    );
    Ok(())
}
pub fn atomic(p: &Path, b: &[u8]) -> Result<()> {
    let parent = p.parent().context("file has no parent")?;
    let tmp = parent.join(format!(".rz-{}.tmp", random_hex(8)?));
    let result = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(b)?;
        f.sync_all()?;
        fs::rename(&tmp, p)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
pub fn read_json<T: for<'a> Deserialize<'a>>(p: &Path) -> Result<T> {
    let b = fs::read(p)?;
    ensure!(b.len() <= 16 * 1024 * 1024, "file too large");
    Ok(serde_json::from_slice(&b)?)
}
pub fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    atomic(p, &serde_json::to_vec_pretty(v)?)
}
pub fn client_tls(pem: &str) -> Result<Arc<ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes())) {
        roots.add(c?)?;
    }
    ensure!(!roots.is_empty(), "empty CA");
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(Arc::new(cfg))
}
pub fn server_tls(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(fs::File::open(cert)?))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(key)?))?
        .context("missing TLS key")?;
    Ok(Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?,
    ))
}
pub fn set_socket(s: &TcpStream) -> Result<()> {
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    s.set_nodelay(true)?;
    Ok(())
}
pub fn server_stream(
    s: TcpStream,
    cfg: Arc<ServerConfig>,
) -> Result<StreamOwned<ServerConnection, TcpStream>> {
    set_socket(&s)?;
    Ok(StreamOwned::new(ServerConnection::new(cfg)?, s))
}
pub struct Request {
    pub method: String,
    pub path: String,
    pub token: String,
    pub body: Value,
}
fn header(s: &mut impl Read) -> Result<String> {
    let mut v = Vec::with_capacity(512);
    let mut b = [0; 1];
    let start = Instant::now();
    while v.len() < HEAD_LIMIT {
        ensure!(start.elapsed() < TIMEOUT, "header deadline");
        s.read_exact(&mut b)?;
        v.push(b[0]);
        if v.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8(v)?);
        }
    }
    bail!("header too large")
}
fn read_body(s: &mut impl Read, b: &mut [u8]) -> Result<()> {
    let begin = Instant::now();
    let mut offset = 0;
    while offset < b.len() {
        ensure!(begin.elapsed() < TIMEOUT, "body deadline");
        let n = s.read(&mut b[offset..])?;
        ensure!(n > 0, "early EOF");
        offset += n
    }
    Ok(())
}
fn parts(h: &str) -> Result<(&str, usize, String)> {
    let mut lines = h.split("\r\n");
    let first = lines.next().context("missing start line")?;
    let mut len = None;
    let mut tok = None;
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let (k, v) = l.split_once(':').context("invalid header")?;
        let v = v.trim();
        ensure!(
            !k.is_empty() && k.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-'),
            "invalid header name"
        );
        if k.eq_ignore_ascii_case("content-length") {
            ensure!(len.is_none(), "duplicate length");
            len = Some(v.parse::<usize>()?);
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            bail!("transfer encoding unsupported")
        }
        if k.eq_ignore_ascii_case("authorization") {
            ensure!(tok.is_none(), "duplicate auth");
            tok = Some(v.strip_prefix("Bearer ").unwrap_or("").to_owned());
        }
    }
    let len = len.unwrap_or(0);
    ensure!(len <= BODY_LIMIT, "body too large");
    Ok((first, len, tok.unwrap_or_default()))
}
pub fn read_request(s: &mut impl Read) -> Result<Request> {
    let h = header(s)?;
    let (line, n, token) = parts(&h)?;
    let mut p = line.split(' ');
    let method = p.next().context("method")?;
    let path = p.next().context("path")?;
    ensure!(
        p.next() == Some("HTTP/1.1")
            && p.next().is_none()
            && matches!(method, "GET" | "POST")
            && path.starts_with('/')
            && path.len() <= 128,
        "invalid request"
    );
    ensure!(method == "POST" || n == 0, "GET body unsupported");
    let mut b = vec![0; n];
    read_body(s, &mut b)?;
    Ok(Request {
        method: method.into(),
        path: path.into(),
        token,
        body: if n == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&b)?
        },
    })
}
pub fn reply(s: &mut impl Write, status: u16, v: &Value) -> Result<()> {
    let b = serde_json::to_vec(v)?;
    ensure!(b.len() <= BODY_LIMIT, "response too large");
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Error",
    };
    write!(s,"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",b.len())?;
    s.write_all(&b)?;
    s.flush()?;
    Ok(())
}
pub fn static_reply(s: &mut impl Write, kind: &str, body: &str) -> Result<()> {
    write!(s,"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'\r\n\r\n",body.len())?;
    s.write_all(body.as_bytes())?;
    s.flush()?;
    Ok(())
}
pub fn rpc(
    addr: SocketAddr,
    name: &str,
    tls: Arc<ClientConfig>,
    method: &str,
    path: &str,
    token: &str,
    body: &Value,
) -> Result<Value> {
    ensure!(
        matches!(method, "GET" | "POST")
            && path.starts_with('/')
            && path.bytes().all(|b| b.is_ascii_graphic())
            && !name.contains(['\r', '\n'])
            && (token.is_empty() || valid_token(token)),
        "invalid RPC input"
    );
    let b = if method == "GET" {
        vec![]
    } else {
        serde_json::to_vec(body)?
    };
    ensure!(b.len() <= BODY_LIMIT, "body too large");
    let s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    set_socket(&s)?;
    let conn = ClientConnection::new(tls, ServerName::try_from(name.to_owned())?)?;
    let mut s = StreamOwned::new(conn, s);
    write!(s,"{method} {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",b.len())?;
    if !token.is_empty() {
        write!(s, "Authorization: Bearer {token}\r\n")?;
    }
    s.write_all(b"\r\n")?;
    s.write_all(&b)?;
    s.flush()?;
    let h = header(&mut s)?;
    let (line, n, _) = parts(&h)?;
    let mut data = vec![0; n];
    read_body(&mut s, &mut data)?;
    let v: Value = serde_json::from_slice(&data)?;
    if !line.starts_with("HTTP/1.1 200 ") {
        bail!(
            "management API: {}",
            v.get("error")
                .and_then(Value::as_str)
                .unwrap_or("request rejected")
        )
    }
    Ok(v)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Entry,
    Exit,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub addr: SocketAddr,
    pub name: String,
    pub ca: String,
    pub code: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFile {
    pub addr: SocketAddr,
    pub name: String,
    pub ca: PathBuf,
    pub token_file: PathBuf,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentState {
    pub addr: SocketAddr,
    pub name: String,
    pub ca: String,
    pub id: String,
    pub token: String,
    pub role: Role,
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    pub revision: u64,
    pub enabled: bool,
    pub rules: Vec<Value>,
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleMetrics {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active: u64,
    pub setup_ms: u64,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleSample {
    pub sampled_unix: u64,
    pub rules: std::collections::BTreeMap<String, RuleMetrics>,
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    pub load1: f64,
    pub memory_total_kib: u64,
    pub memory_available_kib: u64,
    pub applied_revision: u64,
    pub core_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_rx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_tx_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_sample: Option<RuleSample>,
    pub error: Option<String>,
}
pub fn valid_rules(rules: &[Value], role: &Role) -> Result<()> {
    ensure!(rules.len() <= 64, "too many rules");
    let mut names = std::collections::HashSet::new();
    for r in rules {
        let o = r.as_object().context("rule must be object")?;
        let name = o.get("name").and_then(Value::as_str).context("rule name")?;
        ensure!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_')
                && names.insert(name),
            "invalid rule name"
        );
        ensure!(
            matches!(
                o.get("mode").and_then(Value::as_str),
                Some("direct" | "reverse")
            ) && matches!(
                o.get("protocol").and_then(Value::as_str),
                Some("tcp" | "udp")
            ),
            "invalid mode or protocol"
        );
        match role {
            Role::Entry => ensure!(
                o.get("user_listen").and_then(Value::as_str).is_some() && !o.contains_key("target"),
                "entry requires user_listen"
            ),
            Role::Exit => ensure!(
                o.get("target").and_then(Value::as_str).is_some() && !o.contains_key("user_listen"),
                "exit requires target"
            ),
        }
        ensure!(
            !o.contains_key("command") && !o.contains_key("exec"),
            "no remote commands"
        );
    }
    ensure!(
        serde_json::to_vec(rules)?.len() <= 65536,
        "rule set too large"
    );
    Ok(())
}
pub fn error(s: &str) -> Value {
    json!({"error":s})
}
