#[path = "panel_groups/mod.rs"]
mod groups;
#[path = "panel_ops/mod.rs"]
mod ops;
use anyhow::{bail, ensure, Context, Result};
use rezmir_core::control::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env, fs,
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    thread,
};
const MAX_NODES: usize = 128;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    advertise: SocketAddr,
    tls_name: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    admin_token_file: PathBuf,
    state_dir: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
struct Invite {
    hash: String,
    name: String,
    role: Role,
    expires: u64,
}
#[derive(Clone, Serialize, Deserialize)]
struct Node {
    id: String,
    name: String,
    role: Role,
    token_hash: String,
    revoked: bool,
    last_seen: u64,
    telemetry: Telemetry,
    desired: Desired,
    #[serde(default)]
    paused: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<groups::Endpoint>,
}
#[derive(Clone, Serialize, Deserialize, Default)]
struct Db {
    invites: Vec<Invite>,
    nodes: BTreeMap<String, Node>,
    #[serde(default)]
    pairs: BTreeMap<String, Pair>,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    audit: Vec<Audit>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    id: String,
    entry: String,
    exit: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<groups::Tag>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Audit {
    at: u64,
    event: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupNode {
    id: String,
    role: Role,
    enabled: bool,
    rules: Vec<Value>,
    paused: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint: Option<groups::Endpoint>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    schema: u32,
    created: u64,
    nodes: Vec<BackupNode>,
    pairs: Vec<Pair>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreReq {
    expected_revision: u64,
    confirm: String,
    backup: Backup,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairAction {
    id: String,
    action: String,
}

struct App {
    cfg: Config,
    ca: String,
    admin_hash: String,
    db: Mutex<Db>,
    db_path: PathBuf,
    ops: ops::Ops,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteReq {
    name: String,
    role: Role,
    #[serde(default = "ttl")]
    ttl_secs: u64,
}
fn ttl() -> u64 {
    600
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollReq {
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PollReq {
    id: String,
    telemetry: Telemetry,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetReq {
    id: String,
    rules: Vec<Value>,
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopReq {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelReq {
    #[serde(default)]
    id: Option<String>,
    entry: String,
    exit: String,
    name: String,
    mode: String,
    protocol: String,
    transport: String,
    user_listen: String,
    link_listen: String,
    link_dial: String,
    target: String,
    #[serde(default = "slots")]
    max_sessions: u64,
    #[serde(default = "balanced")]
    profile: String,
    #[serde(default)]
    bbr: bool,
    #[serde(default)]
    standby: bool,
}
fn balanced() -> String {
    "balanced".into()
}
fn slots() -> u64 {
    16
}
fn view(n: &Node) -> Value {
    json!({"id":n.id,"name":n.name,"role":n.role,"online":!n.revoked&&n.last_seen!=0&&now().saturating_sub(n.last_seen)<45,"revoked":n.revoked,"last_seen":n.last_seen,"telemetry":n.telemetry,"desired_revision":n.desired.revision,"enabled":n.desired.enabled,"rule_count":n.desired.rules.len(),"endpoint":n.endpoint})
}
fn parse<T: for<'a> Deserialize<'a>>(v: Value) -> Result<T> {
    Ok(serde_json::from_value(v)?)
}
fn name_of(rule: &Value) -> Option<&str> {
    rule.get("name").and_then(Value::as_str)
}
fn validate_config(rules: &[Value], paused: &[Value], role: &Role, enabled: bool) -> Result<()> {
    let mut all = rules.to_vec();
    all.extend_from_slice(paused);
    valid_rules(&all, role)?;
    ensure!(!enabled || !rules.is_empty(), "enabled needs rules");
    let total = all
        .iter()
        .map(|r| r.get("max_sessions").and_then(Value::as_u64).unwrap_or(16))
        .try_fold(0u64, |sum, n| {
            sum.checked_add(n).context("session overflow")
        })?;
    ensure!(total <= 512, "session cap exceeded");
    Ok(())
}
fn bump(n: &mut Node) -> Result<()> {
    n.desired.revision = n
        .desired
        .revision
        .checked_add(1)
        .context("revision overflow")?;
    if n.desired.rules.is_empty() {
        n.desired.enabled = false;
    }
    Ok(())
}
fn find_rule<'a>(n: &'a Node, name: &str) -> Result<(&'a Value, bool)> {
    let a = n.desired.rules.iter().find(|r| name_of(r) == Some(name));
    let p = n.paused.iter().find(|r| name_of(r) == Some(name));
    match (a, p) {
        (Some(r), None) => Ok((r, false)),
        (None, Some(r)) => Ok((r, true)),
        _ => bail!("missing or ambiguous paired rule"),
    }
}
fn pair_state(db: &Db, p: &Pair) -> Result<bool> {
    let e = db.nodes.get(&p.entry).context("entry missing")?;
    let x = db.nodes.get(&p.exit).context("exit missing")?;
    ensure!(
        !e.revoked && !x.revoked && e.role == Role::Entry && x.role == Role::Exit,
        "invalid pair roles"
    );
    let (a, ap) = find_rule(e, &p.name)?;
    let (b, bp) = find_rule(x, &p.name)?;
    ensure!(ap == bp, "inconsistent pair");
    for key in ["mode", "protocol", "transport"] {
        ensure!(a.get(key) == b.get(key), "inconsistent pair rules");
    }
    Ok(ap)
}
fn put_pair(db: &mut Db, a: TunnelReq) -> Result<String> {
    ensure!(a.entry != a.exit, "two nodes required");
    ensure!(
        matches!(
            a.transport.as_str(),
            "tcp" | "tcpmux" | "ws" | "wss" | "quic" | "kcp"
        ),
        "unsupported paired transport"
    );
    ensure!(
        matches!(a.mode.as_str(), "direct" | "reverse")
            && matches!(a.protocol.as_str(), "tcp" | "udp"),
        "invalid mode or protocol"
    );
    ensure!((1..=512).contains(&a.max_sessions), "invalid session cap");
    ensure!(
        matches!(
            a.profile.as_str(),
            "eco" | "balanced" | "speed" | "latency" | "legacy"
        ),
        "invalid profile"
    );
    ensure!(!a.bbr || a.transport == "quic", "BBR requires QUIC");
    for addr in [&a.user_listen, &a.link_listen, &a.link_dial, &a.target] {
        ensure!(addr.parse::<SocketAddr>()?.port() != 0, "port required");
    }
    let old =
        a.id.as_ref()
            .map(|id| db.pairs.get(id).cloned().context("unknown pair"))
            .transpose()?;
    let paused = if let Some(p) = &old {
        ensure!(
            p.entry == a.entry && p.exit == a.exit,
            "edit cannot move pair"
        );
        pair_state(db, p)?
    } else {
        a.standby
    };
    let id = if let Some(p) = &old {
        p.id.clone()
    } else {
        ensure!(db.pairs.len() < 256, "pair cap");
        random_hex(12)?
    };
    for (node_id, role) in [(&a.entry, Role::Entry), (&a.exit, Role::Exit)] {
        let n = db.nodes.get_mut(node_id).context("unknown node")?;
        ensure!(n.role == role && !n.revoked, "invalid role or revoked");
        if !paused {
            ensure!(
                n.desired.enabled || n.desired.rules.is_empty(),
                "start stopped node first"
            );
        }
        if let Some(p) = &old {
            n.desired.rules.retain(|r| name_of(r) != Some(&p.name));
            n.paused.retain(|r| name_of(r) != Some(&p.name));
        }
        ensure!(
            !n.desired
                .rules
                .iter()
                .chain(n.paused.iter())
                .any(|r| name_of(r) == Some(&a.name)),
            "duplicate rule name"
        );
        let listen = (role == Role::Entry) == (a.mode == "reverse");
        let mut r = json!({"name":a.name,"mode":a.mode,"protocol":a.protocol,"transport":a.transport,"link":if listen{&a.link_listen}else{&a.link_dial},"max_sessions":a.max_sessions,"profile":a.profile,"bbr":a.bbr});
        if role == Role::Entry {
            r["user_listen"] = json!(a.user_listen);
            r["health_interval_secs"] = json!(15);
        } else {
            r["target"] = json!(a.target);
        }
        if paused {
            n.paused.push(r);
        } else {
            n.desired.rules.push(r);
            n.desired.enabled = true;
            bump(n)?;
        }
        validate_config(&n.desired.rules, &n.paused, &role, n.desired.enabled)?;
    }
    db.pairs.insert(
        id.clone(),
        Pair {
            id: id.clone(),
            entry: a.entry,
            exit: a.exit,
            name: a.name,
            group: None,
        },
    );
    Ok(id)
}
fn pair_action(db: &mut Db, id: &str, action: &str) -> Result<()> {
    let p = db.pairs.get(id).cloned().context("unknown pair")?;
    let paused = pair_state(db, &p)?;
    ensure!(
        matches!(
            (action, paused),
            ("pause", false) | ("resume", true) | ("delete", _) | ("restart", false)
        ),
        "invalid pair action"
    );
    for node_id in [&p.entry, &p.exit] {
        let n = db.nodes.get_mut(node_id).context("unknown node")?;
        match action {
            "pause" => {
                let i = n
                    .desired
                    .rules
                    .iter()
                    .position(|r| name_of(r) == Some(&p.name))
                    .context("missing rule")?;
                n.paused.push(n.desired.rules.remove(i));
                bump(n)?;
            }
            "resume" => {
                ensure!(
                    n.desired.enabled || n.desired.rules.is_empty(),
                    "start stopped node first"
                );
                let i = n
                    .paused
                    .iter()
                    .position(|r| name_of(r) == Some(&p.name))
                    .context("missing rule")?;
                n.desired.rules.push(n.paused.remove(i));
                n.desired.enabled = true;
                bump(n)?;
            }
            "delete" => {
                if paused {
                    n.paused.retain(|r| name_of(r) != Some(&p.name));
                } else {
                    n.desired.rules.retain(|r| name_of(r) != Some(&p.name));
                    bump(n)?;
                }
            }
            "restart" => {
                ensure!(n.desired.enabled, "node stopped");
                bump(n)?;
            }
            _ => unreachable!(),
        }
        validate_config(&n.desired.rules, &n.paused, &n.role, n.desired.enabled)?;
    }
    if action == "delete" {
        db.pairs.remove(id);
    }
    Ok(())
}
fn backup_of(db: &Db) -> Backup {
    Backup {
        schema: 1,
        created: now(),
        nodes: db
            .nodes
            .values()
            .filter(|n| !n.revoked)
            .map(|n| BackupNode {
                id: n.id.clone(),
                role: n.role.clone(),
                enabled: n.desired.enabled,
                rules: n.desired.rules.clone(),
                paused: n.paused.clone(),
                endpoint: n.endpoint.clone(),
            })
            .collect(),
        pairs: db
            .pairs
            .values()
            .filter(|p| pair_state(db, p).is_ok())
            .cloned()
            .collect(),
    }
}
fn restore_config(db: &mut Db, backup: Backup) -> Result<()> {
    ensure!(
        backup.schema == 1
            && backup.nodes.len() == db.nodes.values().filter(|n| !n.revoked).count()
            && backup.pairs.len() <= 256,
        "backup schema or node set differs"
    );
    let mut ids = std::collections::HashSet::new();
    for item in backup.nodes {
        ensure!(ids.insert(item.id.clone()), "duplicate node");
        let n = db.nodes.get_mut(&item.id).context("node missing")?;
        ensure!(!n.revoked && n.role == item.role, "node mismatch");
        validate_config(&item.rules, &item.paused, &n.role, item.enabled)?;
        n.desired.rules = item.rules;
        n.paused = item.paused;
        n.desired.enabled = item.enabled;
        if let Some(ep) = &item.endpoint {
            groups::validate_endpoint(ep)?;
        }
        n.endpoint = item.endpoint;
        bump(n)?;
    }
    let mut pairs = BTreeMap::new();
    let mut uses = std::collections::HashSet::new();
    for p in backup.pairs {
        ensure!(
            p.id.len() == 24 && p.id.bytes().all(|x| x.is_ascii_hexdigit()),
            "invalid pair ID"
        );
        ensure!(
            uses.insert((p.entry.clone(), p.name.clone()))
                && uses.insert((p.exit.clone(), p.name.clone())),
            "duplicate paired rule"
        );
        pair_state(db, &p)?;
        ensure!(pairs.insert(p.id.clone(), p).is_none(), "duplicate pair ID");
    }
    db.pairs = pairs;
    groups::validate_tags(db)?;
    Ok(())
}

impl App {
    fn save(&self, db: &mut Db, mut next: Db, event: &str) -> Result<()> {
        next.revision = db.revision.checked_add(1).context("revision overflow")?;
        next.audit.push(Audit {
            at: now(),
            event: event.to_owned(),
        });
        if next.audit.len() > 128 {
            next.audit.drain(..next.audit.len() - 128);
        }
        write_json(&self.db_path, &next)?;
        *db = next;
        Ok(())
    }
    fn admin(&self, req: &Request) -> bool {
        valid_token(&req.token) && matches_hash(&req.token, &self.admin_hash)
    }
    fn handle(&self, r: Request) -> Result<(u16, Value)> {
        if r.method == "GET" && r.path == "/health" {
            return Ok((200, json!({"ok":true,"version":env!("CARGO_PKG_VERSION")})));
        }
        if r.path.starts_with("/api/v1/admin/") && !self.admin(&r) {
            return Ok((401, error("unauthorized")));
        }
        if r.path.starts_with("/api/v1/admin/ops/") {
            return self.ops.handle(self, r);
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("state poisoned"))?;
        if r.path.starts_with("/api/v1/admin/groups/") {
            return match groups::handle(self, &mut db, r) {
                Ok(v) => Ok(v),
                Err(e) => Ok((400, error(&e.to_string()))),
            };
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/api/v1/admin/invites") => {
                let a: InviteReq = parse(r.body)?;
                ensure!(
                    !a.name.is_empty()
                        && a.name.len() <= 64
                        && a.name.chars().all(|c| !c.is_control()),
                    "invalid name"
                );
                ensure!((30..=3600).contains(&a.ttl_secs), "TTL must be 30..3600");
                let mut next = db.clone();
                next.invites.retain(|i| i.expires > now());
                ensure!(
                    next.nodes.len() < MAX_NODES && next.invites.len() < MAX_NODES,
                    "capacity reached"
                );
                ensure!(
                    !next.nodes.values().any(|n| !n.revoked && n.name == a.name)
                        && !next.invites.iter().any(|i| i.name == a.name),
                    "duplicate active node name"
                );
                let code = random_hex(32)?;
                let expires = now() + a.ttl_secs;
                next.invites.push(Invite {
                    hash: hash(&code),
                    name: a.name,
                    role: a.role,
                    expires,
                });
                self.save(&mut db, next, &r.path)?;
                let bundle = Bundle {
                    addr: self.cfg.advertise,
                    name: self.cfg.tls_name.clone(),
                    ca: self.ca.clone(),
                    code,
                };
                Ok((
                    200,
                    json!({"bundle":hex(&serde_json::to_vec(&bundle)?),"expires":expires}),
                ))
            }
            ("POST", "/api/v1/enroll") => {
                let a: EnrollReq = parse(r.body)?;
                if !valid_token(&a.code) {
                    return Ok((401, error("invalid or expired enrollment")));
                }
                let Some(i) = db
                    .invites
                    .iter()
                    .position(|x| x.expires > now() && matches_hash(&a.code, &x.hash))
                else {
                    return Ok((401, error("invalid or expired enrollment")));
                };
                ensure!(db.nodes.len() < MAX_NODES, "capacity reached");
                let mut next = db.clone();
                let inv = next.invites.remove(i);
                let id = random_hex(12)?;
                let token = random_hex(32)?;
                let n = Node {
                    id: id.clone(),
                    name: inv.name,
                    role: inv.role.clone(),
                    token_hash: hash(&token),
                    revoked: false,
                    last_seen: 0,
                    telemetry: Telemetry::default(),
                    desired: Desired::default(),
                    paused: Vec::new(),
                    endpoint: None,
                };
                next.nodes.insert(id.clone(), n);
                self.save(&mut db, next, &r.path)?;
                Ok((200, json!({"id":id,"token":token,"role":inv.role})))
            }
            ("POST", "/api/v1/agent/poll") => {
                let a: PollReq = parse(r.body)?;
                let Some(n) = db.nodes.get_mut(&a.id) else {
                    return Ok((401, error("unauthorized")));
                };
                if n.revoked || !valid_token(&r.token) || !matches_hash(&r.token, &n.token_hash) {
                    return Ok((401, error("unauthorized")));
                }
                ensure!(
                    a.telemetry.load1.is_finite()
                        && a.telemetry.load1 >= 0.0
                        && a.telemetry.error.as_ref().is_none_or(|x| x.len() <= 512)
                        && a.telemetry
                            .rule_sample
                            .as_ref()
                            .is_none_or(|s| s.rules.len() <= 64
                                && s.rules.keys().all(|n| n.len() <= 64 && !n.is_empty())),
                    "invalid telemetry"
                );
                n.last_seen = now();
                n.telemetry = a.telemetry;
                // Volatile telemetry: avoids a database write on every heartbeat.
                Ok((200, serde_json::to_value(&n.desired)?))
            }
            ("GET", "/api/v1/admin/nodes") => Ok((
                200,
                json!({"nodes":db.nodes.values().map(view).collect::<Vec<_>>()}),
            )),
            ("POST", "/api/v1/admin/rules") => {
                let a: SetReq = parse(r.body)?;
                let mut next = db.clone();
                let n = next.nodes.get_mut(&a.id).context("unknown node")?;
                ensure!(!n.revoked, "node revoked");
                validate_config(&a.rules, &n.paused, &n.role, a.enabled)?;
                n.desired = Desired {
                    revision: n
                        .desired
                        .revision
                        .checked_add(1)
                        .context("revision overflow")?,
                    enabled: a.enabled,
                    rules: a.rules,
                };
                let rev = n.desired.revision;
                self.save(&mut db, next, &r.path)?;
                Ok((200, json!({"revision":rev})))
            }
            ("POST", "/api/v1/admin/stop")
            | ("POST", "/api/v1/admin/revoke")
            | ("POST", "/api/v1/admin/start") => {
                let a: StopReq = parse(r.body)?;
                let mut next = db.clone();
                let n = next.nodes.get_mut(&a.id).context("unknown node")?;
                if r.path.ends_with("revoke") {
                    n.revoked = true;
                }
                if r.path.ends_with("start") {
                    ensure!(
                        !n.revoked && !n.desired.rules.is_empty(),
                        "cannot start node"
                    );
                    n.desired.enabled = true;
                } else {
                    n.desired.enabled = false;
                }
                n.desired.revision = n
                    .desired
                    .revision
                    .checked_add(1)
                    .context("revision overflow")?;
                self.save(&mut db, next, &r.path)?;
                Ok((200, json!({"ok":true})))
            }
            ("GET", "/api/v1/admin/workspace") => {
                let nodes: Vec<_> = db
                    .nodes
                    .values()
                    .map(|n| {
                        let mut v = view(n);
                        v["rules"] = json!(n.desired.rules);
                        v["paused"] = json!(n.paused);
                        v
                    })
                    .collect();
                Ok((
                    200,
                    json!({"nodes":nodes,"pairs":db.pairs.values().collect::<Vec<_>>(),"groups":groups::list(&db),"revision":db.revision,"audit":db.audit,"version":env!("CARGO_PKG_VERSION")}),
                ))
            }
            ("GET", "/api/v1/admin/backup") => {
                let backup = backup_of(&db);
                let data = serde_json::to_value(&backup)?;
                ensure!(
                    serde_json::to_vec(&data)?.len() < BODY_LIMIT - 1024,
                    "backup too large for this interface"
                );
                Ok((200, data))
            }
            ("POST", "/api/v1/admin/restore") => {
                let a: RestoreReq = parse(r.body)?;
                ensure!(
                    a.confirm == "RESTORE" && a.expected_revision == db.revision,
                    "confirmation or revision changed"
                );
                let mut next = db.clone();
                restore_config(&mut next, a.backup)?;
                self.save(&mut db, next, &r.path)?;
                Ok((200, json!({"ok":true})))
            }
            ("POST", "/api/v1/admin/tunnel") => {
                let a: TunnelReq = parse(r.body)?;
                ensure!(
                    a.id.as_ref()
                        .and_then(|id| db.pairs.get(id))
                        .is_none_or(|p| p.group.is_none()),
                    "group member; use group API"
                );
                let mut next = db.clone();
                let id = put_pair(&mut next, a)?;
                self.save(&mut db, next, &r.path)?;
                Ok((
                    200,
                    json!({"id":id,"ok":true,"message":"desired state updated; wait for agents"}),
                ))
            }
            ("POST", "/api/v1/admin/fallback-switch") => {
                let a: ops::SwitchReq = parse(r.body)?;
                ensure!(a.expected_revision == db.revision, "configuration changed");
                let mut next = db.clone();
                ops::switch(&mut next, &a)?;
                self.save(&mut db, next, "/api/v1/admin/fallback-switch")?;
                Ok((200, json!({"ok":true})))
            }
            ("POST", "/api/v1/admin/tunnel-action") => {
                let a: PairAction = parse(r.body)?;
                ensure!(
                    db.pairs.get(&a.id).is_none_or(|p| p.group.is_none()),
                    "group member; use group API"
                );
                let mut next = db.clone();
                pair_action(&mut next, &a.id, &a.action)?;
                self.save(
                    &mut db,
                    next,
                    &format!("/api/v1/admin/tunnel-action/{}", a.action),
                )?;
                Ok((200, json!({"ok":true})))
            }
            _ => Ok((404, error("not found"))),
        }
    }
}
fn serve(path: &Path) -> Result<()> {
    let cfg: Config = read_json(path)?;
    private_dir(&cfg.state_dir)?;
    let db_path = cfg.state_dir.join("db.json");
    let mut db: Db = if db_path.exists() {
        read_json(&db_path)?
    } else {
        Db::default()
    };
    for n in db.nodes.values_mut() {
        n.last_seen = 0;
        n.telemetry = Telemetry::default();
    }
    let ca = fs::read_to_string(&cfg.ca)?;
    client_tls(&ca)?;
    let tls = server_tls(&cfg.cert, &cfg.key)?;
    let admin_hash = hash(&read_secret(&cfg.admin_token_file)?);
    let listener = TcpListener::bind(cfg.listen)?;
    let operations = ops::Ops::new(&cfg.state_dir)?;
    let app = Arc::new(App {
        cfg,
        ca,
        admin_hash,
        db: Mutex::new(db),
        db_path,
        ops: operations,
    });
    ops::start(app.clone());
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(32);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..4 {
        let (app, rx, tls) = (app.clone(), rx.clone(), tls.clone());
        thread::spawn(move || loop {
            let s = match rx.lock() {
                Ok(r) => r.recv(),
                Err(_) => break,
            };
            let Ok(s) = s else { break };
            if let Ok(mut s) = server_stream(s, tls.clone()) {
                if let Ok(r) = read_request(&mut s) {
                    if r.method == "GET" && r.path == "/" {
                        let _ = static_reply(
                            &mut s,
                            "text/html; charset=utf-8",
                            include_str!("../../assets/panel/index.html"),
                        );
                        continue;
                    }
                    if r.method == "GET" && r.path == "/style.css" {
                        let _ = static_reply(
                            &mut s,
                            "text/css; charset=utf-8",
                            include_str!("../../assets/panel/style.css"),
                        );
                        continue;
                    }
                    if r.method == "GET" && r.path == "/app.js" {
                        let _ = static_reply(
                            &mut s,
                            "application/javascript; charset=utf-8",
                            include_str!("../../assets/panel/app.js"),
                        );
                        continue;
                    }

                    let (status, v) = match app.handle(r) {
                        Ok(x) => x,
                        Err(_) => (400, error("invalid request or state update failed")),
                    };
                    let _ = reply(&mut s, status, &v);
                }
            }
        });
    }
    eprintln!("Rezmir panel TLS API listening {}", app.cfg.listen);
    for s in listener.incoming() {
        if let Ok(s) = s {
            let _ = tx.try_send(s);
        }
    }
    Ok(())
}
fn admin(path: &Path, args: &[String]) -> Result<()> {
    let c: ClientFile = read_json(path)?;
    let tls = client_tls(&fs::read_to_string(&c.ca)?)?;
    let token = read_secret(&c.token_file)?;
    let (method,url,body)=match args{
  [x] if x=="nodes"=>("GET","/api/v1/admin/nodes",Value::Null),
  [x] if x=="workspace"=>("GET","/api/v1/admin/workspace",Value::Null),
  [x] if x=="backup"=>("GET","/api/v1/admin/backup",Value::Null),
  [x,id] if x=="start"=>("POST","/api/v1/admin/start",json!({"id":id})),
  [x,id,action] if x=="tunnel-action"=>("POST","/api/v1/admin/tunnel-action",json!({"id":id,"action":action})),
  [x,name,role] if x=="invite"=>("POST","/api/v1/admin/invites",json!({"name":name,"role":role})),
  [x,id,file] if x=="rules"=>("POST","/api/v1/admin/rules",json!({"id":id,"enabled":true,"rules":read_json::<Value>(Path::new(file))?})),
  [x,id] if x=="stop"=>("POST","/api/v1/admin/stop",json!({"id":id})),
  [x,id] if x=="revoke"=>("POST","/api/v1/admin/revoke",json!({"id":id})),
  [x,file] if x=="tunnel"=>("POST","/api/v1/admin/tunnel",read_json::<Value>(Path::new(file))?),
  _=>bail!("admin commands: nodes | workspace | backup | invite NAME entry|exit | rules ID FILE | tunnel FILE | tunnel-action ID pause|resume|delete|restart | start ID | stop ID | revoke ID")
 };
    let v = rpc(c.addr, &c.name, tls, method, url, &token, &body)?;
    if args[0] == "invite" {
        let b = v["bundle"].as_str().context("missing bundle")?;
        println!("Join code (secret, one use):\n{b}\n\nOn server from the built Rezmir folder:\nprintf '%s\\n' '{b}' | bash install.sh agent");
    } else {
        println!("{}", serde_json::to_string_pretty(&v)?)
    }
    Ok(())
}
fn main() -> Result<()> {
    let a: Vec<String> = env::args().collect();
    if a.len() == 2 && a[1] == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match a.as_slice() {
        [_, x, p] if x == "serve" => serve(Path::new(p)),
        [_, x, p, rest @ ..] if x == "admin" => admin(Path::new(p), rest),
        _ => bail!("usage: rezmir-panel serve PANEL.json | admin CLIENT.json COMMAND"),
    }
}
