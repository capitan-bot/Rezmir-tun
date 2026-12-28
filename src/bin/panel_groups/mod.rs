//! Grouped, atomic desired-state operations. No arbitrary commands or arbitrary spoofing.
use super::*;
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    pub(super) host: IpAddr,
    pub(super) base: u16,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tag {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) port: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointReq {
    id: String,
    endpoint: Endpoint,
    expected_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupReq {
    #[serde(default)]
    id: Option<String>,
    expected_revision: u64,
    name: String,
    entry: String,
    exit: String,
    transport: String,
    mode: String,
    protocol: String,
    profile: String,
    ports: Vec<u16>,
    #[serde(default)]
    turbo: bool,
    #[serde(default)]
    standby: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    id: String,
    action: String,
    expected_revision: u64,
    #[serde(default)]
    confirm: String,
}
fn gid(p: &Pair) -> &str {
    p.group.as_ref().map(|t| t.id.as_str()).unwrap_or(&p.id)
}
fn gname(p: &Pair) -> &str {
    p.group.as_ref().map(|t| t.name.as_str()).unwrap_or(&p.name)
}
fn good_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn good_id(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub(super) fn validate_endpoint(e: &Endpoint) -> Result<()> {
    ensure!(
        !e.host.is_unspecified() && !e.host.is_multicast(),
        "link host must be a reachable unicast address"
    );
    ensure!(
        (1024..=64535).contains(&e.base),
        "link port pool base must be 1024..64535"
    );
    Ok(())
}
fn members(db: &Db, id: &str) -> Vec<Pair> {
    db.pairs
        .values()
        .filter(|p| gid(p) == id)
        .cloned()
        .collect()
}
fn rule<'a>(db: &'a Db, p: &Pair) -> Result<(&'a Value, &'a Value, bool)> {
    let n = db.nodes.get(&p.entry).context("entry missing")?;
    let x = db.nodes.get(&p.exit).context("exit missing")?;
    let (a, _) = find_rule(n, &p.name)?;
    let (b, _) = find_rule(x, &p.name)?;
    Ok((a, b, pair_state(db, p)?))
}
fn port(v: &Value, key: &str) -> Option<u16> {
    v.get(key)?
        .as_str()?
        .parse::<SocketAddr>()
        .ok()
        .map(|a| a.port())
}
fn protocols(s: &str) -> Result<&'static [&'static str]> {
    match s {
        "tcp" => Ok(&["tcp"]),
        "udp" => Ok(&["udp"]),
        "both" => Ok(&["tcp", "udp"]),
        _ => bail!("invalid user protocol"),
    }
}
pub(super) fn validate_tags(db: &Db) -> Result<()> {
    let mut seen = BTreeSet::new();
    for p in db.pairs.values().filter(|p| p.group.is_some()) {
        let t = p.group.as_ref().unwrap();
        ensure!(
            good_id(&t.id) && good_name(&t.name) && t.port != 0,
            "invalid group metadata"
        );
        ensure!(!db.pairs.contains_key(&t.id), "group ID collides with pair");
        if !seen.insert(t.id.clone()) {
            continue;
        }
        let m = members(db, &t.id);
        ensure!(m.len() <= 32, "group too large");
        let (a, b, paused) = rule(db, &p)?;
        let mut keys = BTreeSet::new();
        let mut unique_ports = BTreeSet::new();
        let mut proto_set = BTreeSet::new();
        for q in &m {
            let tag = q.group.as_ref().context("missing group metadata")?;
            ensure!(
                q.entry == p.entry && q.exit == p.exit && tag.name == t.name,
                "inconsistent group"
            );
            let (r, x, s) = rule(db, q)?;
            ensure!(s == paused, "inconsistent group state");
            for k in ["transport", "mode", "profile", "bbr", "max_sessions"] {
                ensure!(r.get(k) == a.get(k), "inconsistent group rules")
            }
            let proto = r["protocol"].as_str().context("invalid protocol")?;
            ensure!(matches!(proto, "tcp" | "udp"), "invalid member protocol");
            ensure!(
                port(r, "user_listen") == Some(tag.port) && port(x, "target") == Some(tag.port),
                "group port mismatch"
            );
            ensure!(
                keys.insert((tag.port, proto)),
                "duplicate group port/protocol"
            );
            unique_ports.insert(tag.port);
            proto_set.insert(proto);
        }
        ensure!(
            unique_ports.len() <= 16 && keys.len() == unique_ports.len() * proto_set.len(),
            "inconsistent group ports and protocols"
        );
        let _ = b;
    }
    Ok(())
}
fn status(db: &Db, p: &Pair) -> &'static str {
    let Ok(paused) = pair_state(db, p) else {
        return "invalid";
    };
    if paused {
        return "paused";
    }
    for id in [&p.entry, &p.exit] {
        let n = &db.nodes[id];
        if !n.desired.enabled {
            return "stopped";
        }
        if n.last_seen == 0 || now().saturating_sub(n.last_seen) >= 45 {
            return "offline";
        }
        if n.telemetry.error.is_some() {
            return "error";
        }
        if n.telemetry.applied_revision != n.desired.revision || !n.telemetry.core_running {
            return "pending";
        }
    }
    "applied"
}
pub(super) fn list(db: &Db) -> Vec<Value> {
    let mut ids = HashSet::new();
    let mut out = Vec::new();
    for p in db.pairs.values() {
        let id = gid(p);
        if !ids.insert(id) {
            continue;
        }
        let m = members(db, id);
        let mut ports = BTreeSet::new();
        let mut proto = BTreeSet::new();
        let mut parts = Vec::new();
        let mut gstatus = status(db, p);
        let mut transport = Value::Null;
        let mut mode = Value::Null;
        let mut profile = Value::Null;
        let mut turbo = false;
        for q in &m {
            if status(db, q) != gstatus {
                gstatus = "invalid";
            }
            if let Ok((a, b, _)) = rule(db, q) {
                let v = port(a, "user_listen");
                if let Some(v) = v {
                    ports.insert(v);
                }
                if let Some(s) = a["protocol"].as_str() {
                    proto.insert(s);
                }
                transport = a["transport"].clone();
                mode = a["mode"].clone();
                profile = a["profile"].clone();
                turbo = a["bbr"].as_bool().unwrap_or(false);
                parts.push(json!({"id":q.id,"rule":q.name,"port":v,"protocol":a["protocol"],"link":a["link"],"target":b["target"],"status":status(db,q)}));
            }
        }
        out.push(json!({"id":id,"name":gname(p),"entry":p.entry,"exit":p.exit,"transport":transport,"mode":mode,"profile":profile,
            "protocol":if proto.len()>1{"both"}else{proto.first().copied().unwrap_or("tcp")},"ports":ports,"turbo":turbo,
            "status":gstatus,"members":parts,"legacy":p.group.is_none()}));
    }
    out
}
// Conservative bound-port reservations avoid conflicting wildcard listeners.
fn bound(n: &Node, r: &Value) -> Vec<(u16, bool)> {
    let mut out = Vec::new();
    if n.role == Role::Entry {
        if let Some(p) = port(r, "user_listen") {
            out.push((p, r["protocol"] == "udp"));
        }
    }
    if (n.role == Role::Entry) == (r["mode"] == "reverse") {
        if let Some(p) = port(r, "link") {
            out.push((
                p,
                matches!(
                    r["transport"].as_str(),
                    Some("quic" | "kcp" | "spoof_quic" | "bridge_quic")
                ),
            ));
        }
    }
    out
}
fn validate_active(db: &Db) -> Result<()> {
    for n in db.nodes.values() {
        let mut ports = HashSet::new();
        for r in &n.desired.rules {
            for p in bound(n, r) {
                ensure!(
                    ports.insert(p),
                    "port conflict on {}: {} ({})",
                    n.name,
                    p.0,
                    if p.1 { "UDP" } else { "TCP" }
                );
            }
        }
    }
    Ok(())
}
fn choose_link(
    db: &Db,
    listener: &str,
    ep: &Endpoint,
    transport: &str,
    excluded: &BTreeSet<u16>,
) -> Result<u16> {
    let n = db.nodes.get(listener).context("listener not found")?;
    let udp = matches!(transport, "quic" | "kcp");
    let used: HashSet<_> = n
        .desired
        .rules
        .iter()
        .chain(n.paused.iter())
        .flat_map(|r| bound(n, r))
        .collect();
    (ep.base..ep.base + 1000)
        .find(|p| !excluded.contains(p) && !used.contains(&(*p, udp)))
        .context("no free configured link port in listener pool")
}
fn update(db: &mut Db, r: GroupReq) -> Result<String> {
    ensure!(
        good_name(&r.name),
        "invalid tunnel name: use 1..64 ASCII letters, numbers, - or _"
    );
    ensure!(r.entry != r.exit, "entry and exit must be different");
    ensure!(
        matches!(
            r.transport.as_str(),
            "tcp" | "tcpmux" | "ws" | "wss" | "quic" | "kcp"
        ),
        "transport unavailable in managed group"
    );
    ensure!(
        matches!(r.mode.as_str(), "reverse" | "direct"),
        "invalid direction"
    );
    ensure!(
        matches!(r.profile.as_str(), "balanced" | "speed" | "latency"),
        "invalid profile"
    );
    ensure!(!r.turbo || r.transport == "quic", "Turbo is QUIC BBR only");
    let protos = protocols(&r.protocol)?;
    let ports: BTreeSet<_> = r.ports.iter().copied().collect();
    ensure!(
        !ports.is_empty()
            && ports.len() == r.ports.len()
            && ports.len() <= 16
            && !ports.contains(&0),
        "enter 1..16 distinct ports in 1..65535"
    );
    let entry = db.nodes.get(&r.entry).context("unknown entry")?;
    let exit = db.nodes.get(&r.exit).context("unknown exit")?;
    ensure!(
        !entry.revoked && !exit.revoked && entry.role == Role::Entry && exit.role == Role::Exit,
        "select enrolled Entry and Exit roles"
    );
    let listener = if r.mode == "reverse" {
        &r.entry
    } else {
        &r.exit
    };
    let ep = db.nodes[listener]
        .endpoint
        .clone()
        .context("configure Link endpoint for listening server in Servers first")?;
    validate_endpoint(&ep)?;
    let (id, paused) = if let Some(ref id) = r.id {
        let old = members(db, id);
        ensure!(!old.is_empty(), "group not found");
        ensure!(
            old.iter()
                .all(|p| p.entry == r.entry && p.exit == r.exit && gname(p) == r.name),
            "edit cannot move servers or change name"
        );
        let paused = pair_state(db, &old[0])?;
        ensure!(
            old.iter()
                .all(|p| pair_state(db, p).is_ok_and(|s| s == paused)),
            "group state inconsistent"
        );
        // Preserve a stopped node rather than silently restarting it.
        if !paused {
            ensure!(
                entry.desired.enabled && exit.desired.enabled,
                "start stopped node before editing"
            );
        }
        for p in &old {
            pair_action(db, &p.id, "delete")?;
        }
        // Legacy single pair keeps its original ID, now used as group ID (old member removed).
        (id.clone(), paused)
    } else {
        ensure!(
            !db.pairs.values().any(|p| gname(p) == r.name),
            "tunnel name already exists"
        );
        (random_hex(12)?, r.standby)
    };
    for p in &ports {
        for proto in protos {
            let link = choose_link(db, listener, &ep, &r.transport, &ports)?;
            let wildcard = if ep.host.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let member = format!("g-{}-{}-{}", &id[..16], p, proto);
            let req = TunnelReq {
                id: None,
                entry: r.entry.clone(),
                exit: r.exit.clone(),
                name: member,
                mode: r.mode.clone(),
                protocol: proto.to_string(),
                transport: r.transport.clone(),
                user_listen: format!("0.0.0.0:{p}"),
                link_listen: SocketAddr::new(wildcard, link).to_string(),
                link_dial: SocketAddr::new(ep.host, link).to_string(),
                target: format!("127.0.0.1:{p}"),
                max_sessions: 8,
                profile: r.profile.clone(),
                bbr: r.turbo,
                standby: paused,
            };
            let mid = put_pair(db, req)?;
            db.pairs.get_mut(&mid).unwrap().group = Some(Tag {
                id: id.clone(),
                name: r.name.clone(),
                port: *p,
            });
        }
    }
    validate_active(db)?;
    validate_tags(db)?;
    Ok(id)
}
pub(super) fn handle(app: &App, db: &mut Db, r: Request) -> Result<(u16, Value)> {
    match (r.method.as_str(), r.path.as_str()) {
        ("POST", "/api/v1/admin/groups/endpoint") => {
            let a: EndpointReq = parse(r.body)?;
            ensure!(
                a.expected_revision == db.revision,
                "configuration changed; refresh page"
            );
            validate_endpoint(&a.endpoint)?;
            let mut next = db.clone();
            let n = next.nodes.get_mut(&a.id).context("node not found")?;
            ensure!(!n.revoked, "node revoked");
            n.endpoint = Some(a.endpoint);
            app.save(db, next, &r.path)?;
            Ok((200, json!({"ok":true})))
        }
        ("POST", "/api/v1/admin/groups/save") => {
            let a: GroupReq = parse(r.body)?;
            ensure!(
                a.expected_revision == db.revision,
                "configuration changed; refresh page"
            );
            let mut next = db.clone();
            let id = update(&mut next, a)?;
            app.save(db, next, &r.path)?;
            Ok((
                200,
                json!({"ok":true,"id":id,"message":"configuration saved; wait for agents"}),
            ))
        }
        ("POST", "/api/v1/admin/groups/action") => {
            let a: Action = parse(r.body)?;
            ensure!(
                a.expected_revision == db.revision,
                "configuration changed; refresh page"
            );
            let mut next = db.clone();
            let m = members(&next, &a.id);
            ensure!(!m.is_empty(), "group not found");
            if a.action == "delete" {
                ensure!(
                    a.confirm == gname(&m[0]),
                    "type exact tunnel name before deletion"
                );
            }
            for p in &m {
                pair_action(&mut next, &p.id, &a.action)?;
            }
            validate_active(&next)?;
            app.save(db, next, &r.path)?;
            Ok((200, json!({"ok":true})))
        }
        _ => Ok((404, error("not found"))),
    }
}
