//! Management-plane maintenance, deliberately outside the core packet path.
use super::*;
use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const HISTORY_CAP: usize = 1440;
const BACKUP_MAX: usize = 30;
const SAMPLE_SECS: u64 = 60;
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Schedule {
    Off,
    Daily,
    Weekly,
}
impl Schedule {
    fn interval(&self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Daily => Some(86400),
            Self::Weekly => Some(604800),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Telegram {
    token: String,
    chat_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    schedule: Schedule,
    retention: usize,
    telegram: Option<Telegram>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            schedule: Schedule::Daily,
            retention: 7,
            telegram: None,
        }
    }
}
#[derive(Clone, Serialize, Deserialize, Debug, Default)]
struct Sample {
    at: u64,
    online: usize,
    total: usize,
    running: usize,
    problems: usize,
    entry_reporting: usize,
    entry_rx_bps: Option<u64>,
    entry_tx_bps: Option<u64>,
    exit_reporting: usize,
    exit_rx_bps: Option<u64>,
    exit_tx_bps: Option<u64>,
}
#[derive(Clone, Serialize)]
struct BackupItem {
    name: String,
    at: u64,
    bytes: u64,
}
#[derive(Default)]
struct AlertState {
    seen: String,
    count: u8,
    delivered: String,
}
struct Inner {
    settings: Settings,
    history: VecDeque<Sample>,
    counters: BTreeMap<String, (u64, u64, u64)>,
    alerts: BTreeMap<String, AlertState>,
    last_backup: u64,
    backup_error: bool,
    last_sample: u64,
    last_history_save: u64,
    last_alert_attempt: Option<Instant>,
    last_alert_ok: Option<bool>,
    last_test: Option<Instant>,
    generation: u64,
}
pub(super) struct Ops {
    dir: PathBuf,
    inner: Mutex<Inner>,
    // Serialize disk backup jobs and user requests, without holding the panel DB lock.
    backup_gate: Mutex<()>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBackup {
    schedule: Schedule,
    retention: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadBackup {
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SwitchReq {
    active: String,
    standby: String,
    pub(super) expected_revision: u64,
}

pub(super) fn switch(db: &mut Db, a: &SwitchReq) -> Result<()> {
    ensure!(a.active != a.standby, "different pairs required");
    let active = db
        .pairs
        .get(&a.active)
        .cloned()
        .context("missing active pair")?;
    let standby = db
        .pairs
        .get(&a.standby)
        .cloned()
        .context("missing standby pair")?;
    ensure!(
        active.group.is_none() && standby.group.is_none(),
        "group member; use group API"
    );
    ensure!(
        !pair_state(db, &active)? && pair_state(db, &standby)?,
        "expected active and paused pairs"
    );
    ensure!(active.entry == standby.entry, "same entry required");
    let entry = db.nodes.get(&active.entry).context("entry missing")?;
    ensure!(entry.desired.enabled && !entry.revoked, "entry disabled");
    let (a_rule, _) = find_rule(entry, &active.name)?;
    let (b_rule, _) = find_rule(entry, &standby.name)?;
    for key in ["user_listen", "protocol"] {
        ensure!(
            a_rule.get(key).is_some() && a_rule.get(key) == b_rule.get(key),
            "same client port and protocol required"
        );
    }
    // A user-triggered switch only. Heartbeat is not an end-to-end availability probe.
    pair_action(db, &active.id, "pause")?;
    pair_action(db, &standby.id, "resume")?;
    Ok(())
}
fn backup_name(name: &str) -> Option<u64> {
    let v = name.strip_prefix("config-")?.strip_suffix(".json")?;
    let (stamp, id) = v.split_once('-')?;
    if stamp.len() != 10
        || !stamp.bytes().all(|b| b.is_ascii_digit())
        || id.len() != 16
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    stamp.parse().ok()
}
fn backups(dir: &Path) -> Result<Vec<BackupItem>> {
    let mut list = Vec::new();
    for item in fs::read_dir(dir)? {
        let item = item?;
        let name = item.file_name().to_string_lossy().to_string();
        let Some(at) = backup_name(&name) else {
            continue;
        };
        let m = item.file_type()?;
        if m.is_file() {
            list.push(BackupItem {
                name,
                at,
                bytes: item.metadata()?.len(),
            })
        }
    }
    list.sort_unstable_by(|a, b| b.at.cmp(&a.at).then_with(|| b.name.cmp(&a.name)));
    Ok(list)
}
fn due(schedule: &Schedule, last: u64, t: u64) -> bool {
    schedule
        .interval()
        .is_some_and(|s| last == 0 || t.saturating_sub(last) >= s)
}
fn valid_telegram(t: &Telegram) -> bool {
    let Some((id, key)) = t.token.split_once(':') else {
        return false;
    };
    id.len() >= 4
        && id.len() <= 20
        && id.bytes().all(|x| x.is_ascii_digit())
        && (20..=100).contains(&key.len())
        && key
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || x == b'_' || x == b'-')
        && t.chat_id.len() <= 21
        && t.chat_id.parse::<i64>().is_ok_and(|v| v != 0)
        && t.chat_id
            .trim_start_matches('-')
            .bytes()
            .all(|x| x.is_ascii_digit())
}
fn quote_cfg(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}
fn telegram_config(t: &Telegram, message: &str) -> Result<String> {
    ensure!(valid_telegram(t), "invalid Telegram credentials");
    let body = serde_json::to_string(&json!({"chat_id":t.chat_id,"text":message}))?;
    Ok(format!(
        "url = {}\nheader = \"Content-Type: application/json\"\ndata = {}\n",
        quote_cfg(&format!(
            "https://api.telegram.org/bot{}/sendMessage",
            t.token
        )),
        quote_cfg(&body)
    ))
}
fn telegram_response(v: &Value, t: &Telegram) -> bool {
    v["ok"].as_bool() == Some(true)
        && v["result"]["chat"]["id"].as_i64() == t.chat_id.parse::<i64>().ok()
}
fn send_telegram(t: &Telegram, message: &str) -> Result<()> {
    let cfg = telegram_config(t, message)?;
    // No token in argv, environment, URLs returned to UI, logs or error text.
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--max-filesize",
            "32768",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Telegram transport unavailable")?;
    let written = child
        .stdin
        .take()
        .context("curl stdin")?
        .write_all(cfg.as_bytes());
    if written.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        bail!("Telegram request failed")
    }
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success() && out.stdout.len() <= 32768,
        "Telegram request failed"
    );
    let v: Value = serde_json::from_slice(&out.stdout)?;
    ensure!(
        telegram_response(&v, t),
        "Telegram did not confirm delivery"
    );
    Ok(())
}
fn node_state(n: &Node, t: u64) -> &'static str {
    if n.last_seen == 0 || t.saturating_sub(n.last_seen) >= 45 {
        "offline"
    } else if n.telemetry.error.is_some() {
        "agent-error"
    } else if n.desired.enabled
        && (n.telemetry.applied_revision != n.desired.revision || !n.telemetry.core_running)
    {
        "not-applied"
    } else {
        "healthy"
    }
}
fn update_alerts(i: &mut Inner, db: &Db, t: u64) -> Vec<(String, String, String)> {
    i.alerts
        .retain(|id, _| db.nodes.get(id).is_some_and(|n| !n.revoked));
    let mut changes = Vec::new();
    for (id, n) in &db.nodes {
        if n.revoked {
            continue;
        }
        let state = node_state(n, t);
        let a = i.alerts.entry(id.clone()).or_default();
        if a.seen == state {
            a.count = a.count.saturating_add(1);
        } else {
            a.seen = state.into();
            a.count = 1;
        }
        if a.delivered.is_empty() && state == "healthy" {
            a.delivered = state.into();
        }
        if a.count >= 2 && a.delivered != state && changes.len() < 8 {
            changes.push((id.clone(), n.name.clone(), state.into()));
        }
    }
    changes
}
fn sample(i: &mut Inner, db: &Db, t: u64) -> Sample {
    let mut s = Sample {
        at: t,
        ..Default::default()
    };
    let mut next = BTreeMap::new();
    for (id, n) in &db.nodes {
        if n.revoked {
            continue;
        }
        s.total += 1;
        let online = n.last_seen > 0 && t.saturating_sub(n.last_seen) < 45;
        if online {
            s.online += 1
        }
        if online && n.telemetry.core_running {
            s.running += 1
        }
        if node_state(n, t) != "healthy" {
            s.problems += 1
        }
        if !online {
            continue;
        }
        let (Some(rx), Some(tx)) = (n.telemetry.host_rx_bytes, n.telemetry.host_tx_bytes) else {
            continue;
        };
        // Measure with agent heartbeat timestamp, never sum stale intervals or counter resets.
        next.insert(id.clone(), (n.last_seen, rx, tx));
        if let Some((old_t, old_rx, old_tx)) = i.counters.get(id) {
            let dt = n.last_seen.saturating_sub(*old_t);
            if dt > 0 && dt <= 180 && rx >= *old_rx && tx >= *old_tx {
                let r = (rx - old_rx).saturating_mul(8) / dt;
                let x = (tx - old_tx).saturating_mul(8) / dt;
                let (count, rxs, txs) = if n.role == Role::Entry {
                    (
                        &mut s.entry_reporting,
                        &mut s.entry_rx_bps,
                        &mut s.entry_tx_bps,
                    )
                } else {
                    (
                        &mut s.exit_reporting,
                        &mut s.exit_rx_bps,
                        &mut s.exit_tx_bps,
                    )
                };
                *count += 1;
                *rxs = Some(rxs.unwrap_or(0).saturating_add(r));
                *txs = Some(txs.unwrap_or(0).saturating_add(x));
            }
        }
    }
    i.counters = next;
    s
}
impl Ops {
    pub(super) fn new(state: &Path) -> Result<Self> {
        let dir = state.join("operations");
        private_dir(&dir)?;
        private_dir(&dir.join("backups"))?;
        let p = dir.join("settings.json");
        let settings: Settings = if p.exists() {
            read_json(&p)?
        } else {
            Settings::default()
        };
        ensure!(
            (1..=BACKUP_MAX).contains(&settings.retention),
            "invalid backup retention"
        );
        ensure!(
            settings.telegram.as_ref().is_none_or(valid_telegram),
            "invalid Telegram settings"
        );
        let mut history: VecDeque<Sample> = if dir.join("history.json").exists() {
            match read_json(&dir.join("history.json")) {
                Ok(v) => v,
                Err(_) => {
                    eprintln!("Rezmir: history file unreadable; starting empty history");
                    VecDeque::new()
                }
            }
        } else {
            VecDeque::new()
        };
        let cutoff = now().saturating_sub(86400);
        history.retain(|v| v.at >= cutoff);
        while history.len() > HISTORY_CAP {
            history.pop_front();
        }
        let last_backup = backups(&dir.join("backups"))?
            .first()
            .map(|b| b.at)
            .unwrap_or(0);
        Ok(Self {
            dir,
            inner: Mutex::new(Inner {
                settings,
                history,
                counters: BTreeMap::new(),
                alerts: BTreeMap::new(),
                last_backup,
                backup_error: false,
                last_sample: 0,
                last_history_save: 0,
                last_alert_attempt: None,
                last_alert_ok: None,
                last_test: None,
                generation: 0,
            }),
            backup_gate: Mutex::new(()),
        })
    }
    fn save_settings(&self, i: &mut Inner, s: Settings) -> Result<()> {
        write_json(&self.dir.join("settings.json"), &s)?;
        i.settings = s;
        Ok(())
    }
    fn make_backup(&self, app: &App, scheduled: bool) -> Result<Option<BackupItem>> {
        let _gate = self.backup_gate.lock().unwrap();
        let t = now();
        {
            let i = self.inner.lock().unwrap();
            if scheduled && !due(&i.settings.schedule, i.last_backup, t) {
                return Ok(None);
            }
        }
        let result = (|| -> Result<BackupItem> {
            let snapshot = {
                let db = app.db.lock().unwrap();
                backup_of(&db)
            };
            let b = serde_json::to_vec_pretty(&snapshot)?;
            ensure!(
                b.len() <= BODY_LIMIT - 2048,
                "backup exceeds API download limit"
            );
            let name = format!("config-{t}-{}.json", random_hex(8)?);
            let dir = self.dir.join("backups");
            atomic(&dir.join(&name), &b)?;
            let retention = self.inner.lock().unwrap().settings.retention;
            let mut list = backups(&dir)?;
            // Keep the new snapshot even if several backups have the same timestamp.
            list.sort_by_key(|item| (item.name != name, std::cmp::Reverse(item.at)));
            for item in list.into_iter().skip(retention) {
                fs::remove_file(dir.join(item.name))?;
            }
            Ok(BackupItem {
                name,
                at: t,
                bytes: b.len() as u64,
            })
        })();
        let mut i = self.inner.lock().unwrap();
        i.backup_error = result.is_err();
        if result.is_ok() {
            i.last_backup = t;
        }
        result.map(Some)
    }
    pub(super) fn handle(&self, app: &App, r: Request) -> Result<(u16, Value)> {
        let out = match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/v1/admin/ops/status") => {
                let i = self.inner.lock().unwrap();
                // 24h, downsample to five-minute buckets except most recent hour.
                let history: Vec<_> = i
                    .history
                    .iter()
                    .enumerate()
                    .filter(|(ix, _)| *ix % 5 == 0 || i.history.len() - *ix <= 60)
                    .map(|(_, x)| x)
                    .collect();
                json!({"schedule":i.settings.schedule,"retention":i.settings.retention,"last_backup":i.last_backup,"backup_error":i.backup_error,
                  "telegram_enabled":i.settings.telegram.is_some(),"telegram_chat_id":i.settings.telegram.as_ref().map(|x|&x.chat_id),"last_alert_ok":i.last_alert_ok,
                  "history":history,"backups":backups(&self.dir.join("backups"))?})
            }
            ("POST", "/api/v1/admin/ops/backup-settings") => {
                let v: SetBackup = parse(r.body)?;
                ensure!((1..=BACKUP_MAX).contains(&v.retention), "invalid retention");
                let _gate = self.backup_gate.lock().unwrap();
                let mut i = self.inner.lock().unwrap();
                let mut cfg = i.settings.clone();
                cfg.schedule = v.schedule;
                cfg.retention = v.retention;
                self.save_settings(&mut i, cfg)?;
                for item in backups(&self.dir.join("backups"))?
                    .into_iter()
                    .skip(v.retention)
                {
                    fs::remove_file(self.dir.join("backups").join(item.name))?;
                }
                json!({"ok":true})
            }
            ("POST", "/api/v1/admin/ops/backup-now") => {
                json!({"backup":self.make_backup(app,false)?})
            }
            ("POST", "/api/v1/admin/ops/backup-read") => {
                let v: ReadBackup = parse(r.body)?;
                ensure!(backup_name(&v.name).is_some(), "invalid backup name");
                let _gate = self.backup_gate.lock().unwrap();
                let path = self.dir.join("backups").join(v.name);
                ensure!(
                    fs::symlink_metadata(&path)?.is_file(),
                    "invalid backup file"
                );
                let b: Backup = read_json(&path)?;
                serde_json::to_value(b)?
            }
            ("POST", "/api/v1/admin/ops/telegram-enable") => {
                let t: Telegram = parse(r.body)?;
                ensure!(valid_telegram(&t), "invalid Telegram credentials");
                let generation = {
                    let mut i = self.inner.lock().unwrap();
                    ensure!(
                        i.last_test
                            .is_none_or(|x| x.elapsed() >= Duration::from_secs(15)),
                        "test cooldown"
                    );
                    i.last_test = Some(Instant::now());
                    i.generation
                };
                // This runs outside both the DB and operations locks.
                if send_telegram(&t,"Rezmir: Telegram connection test succeeded. Monitoring alerts can now be enabled.").is_err(){
                    return Ok((400,error("Telegram test failed; verify token, chat ID, bot chat and Internet access")));
                }
                let mut i = self.inner.lock().unwrap();
                ensure!(i.generation == generation, "settings changed");
                let mut cfg = i.settings.clone();
                cfg.telegram = Some(t);
                self.save_settings(&mut i, cfg)?;
                i.generation = i.generation.wrapping_add(1);
                i.alerts.clear();
                i.last_alert_ok = Some(true);
                json!({"ok":true})
            }
            ("POST", "/api/v1/admin/ops/telegram-disable") => {
                let mut i = self.inner.lock().unwrap();
                let mut cfg = i.settings.clone();
                cfg.telegram = None;
                self.save_settings(&mut i, cfg)?;
                i.generation = i.generation.wrapping_add(1);
                i.alerts.clear();
                i.last_alert_ok = None;
                json!({"ok":true})
            }
            _ => return Ok((404, error("not found"))),
        };
        Ok((200, out))
    }
    fn tick(&self, app: &App, alert_ready: bool) {
        let t = now();
        let sampled = {
            let db = app.db.lock().unwrap();
            let mut i = self.inner.lock().unwrap();
            let history = if i.last_sample == 0 || t.saturating_sub(i.last_sample) >= SAMPLE_SECS {
                let s = sample(&mut i, &db, t);
                i.history.push_back(s);
                i.history.retain(|v| v.at >= t.saturating_sub(86400));
                while i.history.len() > HISTORY_CAP {
                    i.history.pop_front();
                }
                i.last_sample = t;
                if t.saturating_sub(i.last_history_save) >= 300 {
                    i.last_history_save = t;
                    Some(i.history.clone())
                } else {
                    None
                }
            } else {
                None
            };
            let alert = if alert_ready && i.settings.telegram.is_some() {
                let changes = update_alerts(&mut i, &db, t);
                if !changes.is_empty()
                    && i.last_alert_attempt
                        .is_none_or(|x| x.elapsed() >= Duration::from_secs(120))
                {
                    i.last_alert_attempt = Some(Instant::now());
                    Some((i.settings.telegram.clone().unwrap(), changes, i.generation))
                } else {
                    None
                }
            } else {
                None
            };
            (history, alert)
        };
        if let Some(h) = sampled.0 {
            let _ = write_json(&self.dir.join("history.json"), &h);
        }
        // A failed scheduled backup is checked at most once per minute by the worker.
        let _ = self.make_backup(app, true);
        if let Some((tg, changes, generation)) = sampled.1 {
            let mut message = "Rezmir — management status\n".to_string();
            for (_, name, state) in &changes {
                message.push_str(&format!("{name}: {state}\n"));
            }
            let ok = send_telegram(&tg, &message).is_ok();
            let mut i = self.inner.lock().unwrap();
            if i.generation == generation {
                i.last_alert_ok = Some(ok);
                if ok {
                    for (id, _, state) in changes {
                        if let Some(v) = i.alerts.get_mut(&id) {
                            v.delivered = state
                        }
                    }
                }
            }
        }
    }
}
pub(super) fn start(app: Arc<App>) {
    thread::spawn(move || {
        let start = Instant::now();
        loop {
            app.ops
                .tick(&app, start.elapsed() >= Duration::from_secs(60));
            thread::sleep(Duration::from_secs(60));
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schedules_and_names() {
        assert!(!due(&Schedule::Off, 0, 9));
        assert!(due(&Schedule::Daily, 0, 9));
        assert!(!due(&Schedule::Daily, 10, 86409));
        assert!(due(&Schedule::Daily, 10, 86410));
        assert!(!due(&Schedule::Weekly, 10, 86410));
        assert!(due(&Schedule::Weekly, 10, 604810));
        assert_eq!(
            backup_name("config-1234567890-0123456789abcdef.json"),
            Some(1234567890)
        );
        assert_eq!(backup_name("../settings.json"), None);
    }
    #[test]
    fn telegram_no_injection_and_confirmed_receipt() {
        let t = Telegram {
            token: "1234567:abcdefghijklmnopqrstuvwxyz_AB-9".into(),
            chat_id: "-123".into(),
        };
        assert!(valid_telegram(&t));
        let c = telegram_config(&t, "an \"example\"\nsecond").unwrap();
        assert_eq!(c.lines().count(), 3);
        assert!(c.contains("api.telegram.org"));
        assert!(telegram_response(
            &json!({"ok":true,"result":{"chat":{"id":-123}}}),
            &t
        ));
        assert!(!telegram_response(&json!({"ok":true}), &t));
        let bad = Telegram {
            token: "1234:abc\nurl = file:///etc/passwd".into(),
            chat_id: "-123".into(),
        };
        assert!(!valid_telegram(&bad));
    }
    #[test]
    fn history_rate_reset_and_debounced_alerts() {
        let path = std::env::temp_dir().join(format!("rezmir-ops-test-{}", random_hex(8).unwrap()));
        private_dir(&path).unwrap();
        let ops = Ops::new(&path).unwrap();
        let mut i = ops.inner.lock().unwrap();
        let mut db = Db::default();
        let n = Node {
            id: "entry-1".into(),
            name: "entry".into(),
            role: Role::Entry,
            token_hash: "not-a-token".into(),
            revoked: false,
            last_seen: 100,
            telemetry: Telemetry {
                host_rx_bytes: Some(1000),
                host_tx_bytes: Some(2000),
                ..Default::default()
            },
            desired: Desired::default(),
            paused: Vec::new(),
        };
        db.nodes.insert(n.id.clone(), n);
        assert!(sample(&mut i, &db, 100).entry_rx_bps.is_none());
        let n = db.nodes.get_mut("entry-1").unwrap();
        n.last_seen = 160;
        n.telemetry.host_rx_bytes = Some(7000);
        n.telemetry.host_tx_bytes = Some(5000);
        let s = sample(&mut i, &db, 160);
        assert_eq!(s.entry_rx_bps, Some(800));
        assert_eq!(s.entry_tx_bps, Some(400));
        assert_eq!(s.entry_reporting, 1);
        assert!(update_alerts(&mut i, &db, 160).is_empty());
        assert!(update_alerts(&mut i, &db, 210).is_empty());
        let changes = update_alerts(&mut i, &db, 270);
        assert_eq!(changes[0].2, "offline");
        i.alerts.get_mut("entry-1").unwrap().delivered = "offline".into();
        assert!(update_alerts(&mut i, &db, 330).is_empty());
        let n = db.nodes.get_mut("entry-1").unwrap();
        n.last_seen = 340;
        n.telemetry.host_rx_bytes = Some(3);
        n.telemetry.host_tx_bytes = Some(4);
        assert!(sample(&mut i, &db, 340).entry_rx_bps.is_none());
        assert!(update_alerts(&mut i, &db, 340).is_empty());
        assert_eq!(update_alerts(&mut i, &db, 341)[0].2, "healthy");
        drop(i);
        drop(ops);
        fs::remove_dir_all(path).unwrap();
    }
}
