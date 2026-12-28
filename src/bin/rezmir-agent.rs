use anyhow::{bail, ensure, Context, Result};
use rezmir_core::control::*;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
fn join(dir: &Path) -> Result<()> {
    private_dir(dir)?;
    let path = dir.join("agent.json");
    ensure!(!path.exists(), "already enrolled; no overwrite");
    let mut s = String::new();
    io::stdin().take(65537).read_to_string(&mut s)?;
    ensure!(s.len() <= 65536, "bundle too large");
    let bundle: Bundle = serde_json::from_slice(&unhex(s.trim(), 32768)?)?;
    ensure!(valid_token(&bundle.code), "invalid enrollment code");
    let tls = client_tls(&bundle.ca)?;
    let v = rpc(
        bundle.addr,
        &bundle.name,
        tls,
        "POST",
        "/api/v1/enroll",
        "",
        &json!({"code":bundle.code}),
    )?;
    let id = v["id"].as_str().context("missing node id")?.to_owned();
    let token = v["token"].as_str().context("missing token")?.to_owned();
    ensure!(valid_token(&token), "invalid issued token");
    let role: Role = serde_json::from_value(v["role"].clone())?;
    write_json(
        &path,
        &AgentState {
            addr: bundle.addr,
            name: bundle.name,
            ca: bundle.ca,
            id: id.clone(),
            token,
            role: role.clone(),
        },
    )?;
    println!("Enrolled node {id} ({role:?}); start rezmir-agent run or systemd");
    Ok(())
}
struct Supervisor {
    dir: PathBuf,
    core: PathBuf,
    tls: PathBuf,
    role: Role,
    applied: Desired,
    child: Option<Child>,
    error: Option<String>,
    last_restart: Instant,
}
impl Supervisor {
    fn config(&self, d: &Desired) -> Value {
        let mut c = json!({"role":self.role,"ca":self.tls.join("ca.pem"),"cert":self.tls.join("cert.pem"),"key":self.tls.join("key.pem"),"rules":d.rules});
        if self.role == Role::Entry {
            c["status_file"] = json!(self.dir.join("core-status.json"))
        }
        c
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    fn is_running(&mut self) -> bool {
        if let Some(c) = self.child.as_mut() {
            match c.try_wait() {
                Ok(None) => return true,
                _ => {
                    self.child.take();
                }
            }
        }
        false
    }
    fn validate(&self, d: &Desired, path: &Path) -> Result<()> {
        valid_rules(&d.rules, &self.role)?;
        ensure!(!d.rules.is_empty(), "empty rules");
        write_json(path, &self.config(d))?;
        let ok = Command::new(&self.core)
            .arg("check")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        ensure!(ok, "rezmir-core check rejected configuration");
        Ok(())
    }
    fn spawn(&mut self, path: &Path) -> Result<()> {
        let _ = fs::remove_file(self.dir.join("core-status.json"));
        let mut command = Command::new(&self.core);
        command
            .arg("run")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let parent = std::process::id();
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::other("agent parent exited"));
                }
                Ok(())
            });
        }
        self.last_restart = Instant::now();
        self.child = Some(command.spawn()?);
        thread::sleep(Duration::from_millis(300));
        ensure!(self.is_running(), "core exited during startup");
        Ok(())
    }
    fn restore(&mut self) -> Result<()> {
        if !self.applied.enabled {
            return Ok(());
        }
        let old = self.applied.clone();
        let path = self.dir.join("core.json");
        self.validate(&old, &path)?;
        self.spawn(&path)
    }
    fn apply(&mut self, d: Desired) -> Result<()> {
        if d.revision <= self.applied.revision {
            return Ok(());
        }
        if !d.enabled {
            write_json(&self.dir.join("applied.json"), &d)?;
            self.stop();
            self.applied = d;
            return Ok(());
        }
        let candidate = self.dir.join("candidate.json");
        self.validate(&d, &candidate)?;
        let runtime = self.dir.join("core.json");
        self.stop();
        let attempt = (|| -> Result<()> {
            fs::rename(&candidate, &runtime)?;
            self.spawn(&runtime)?;
            write_json(&self.dir.join("applied.json"), &d)?;
            Ok(())
        })();
        if let Err(e) = attempt {
            self.stop();
            let _ = self.restore();
            return Err(e);
        }
        self.applied = d;
        Ok(())
    }
    fn telemetry(&mut self) -> Telemetry {
        let load = fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse().ok())
            .unwrap_or(0.0);
        let mut total = 0;
        let mut avail = 0;
        if let Ok(s) = fs::read_to_string("/proc/meminfo") {
            for l in s.lines() {
                let mut w = l.split_whitespace();
                match w.next() {
                    Some("MemTotal:") => total = w.next().and_then(|x| x.parse().ok()).unwrap_or(0),
                    Some("MemAvailable:") => {
                        avail = w.next().and_then(|x| x.parse().ok()).unwrap_or(0)
                    }
                    _ => {}
                }
            }
        }
        let counters = fs::read_to_string("/proc/net/dev").ok().and_then(|s| {
            let mut rx = 0u64;
            let mut tx = 0u64;
            let mut seen = false;
            for line in s.lines() {
                let Some((name, values)) = line.split_once(':') else {
                    continue;
                };
                if name.trim() == "lo" {
                    continue;
                }
                let mut fields = values.split_whitespace();
                let a = fields.next()?.parse::<u64>().ok()?;
                let b = fields.nth(7)?.parse::<u64>().ok()?;
                rx = rx.checked_add(a)?;
                tx = tx.checked_add(b)?;
                seen = true;
            }
            seen.then_some((rx, tx))
        });
        let running = self.is_running();
        let rule_sample = if running {
            (|| {
                let path = self.dir.join("core-status.json");
                if fs::metadata(&path).ok()?.len() > 262144 {
                    return None;
                }
                let v: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
                let at = v.get("updated_unix")?.as_u64()?;
                if at > now() + 2 || now().saturating_sub(at) > 10 {
                    return None;
                }
                let rules = v
                    .get("rules")?
                    .as_object()?
                    .iter()
                    .take(64)
                    .filter_map(|(name, r)| {
                        Some((
                            name.clone(),
                            serde_json::from_value::<RuleMetrics>(r.get("counters")?.clone())
                                .ok()?,
                        ))
                    })
                    .collect();
                Some(RuleSample {
                    sampled_unix: at,
                    rules,
                })
            })()
        } else {
            None
        };
        Telemetry {
            rule_sample,
            load1: load,
            memory_total_kib: total,
            memory_available_kib: avail,
            applied_revision: self.applied.revision,
            core_running: running,
            error: self.error.clone(),
            host_rx_bytes: counters.map(|x| x.0),
            host_tx_bytes: counters.map(|x| x.1),
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop()
    }
}
fn run(dir: &Path, core: &Path, tls_dir: &Path) -> Result<()> {
    private_dir(dir)?;
    ensure!(
        core.is_absolute() && tls_dir.is_absolute(),
        "core and TLS directory must be absolute"
    );
    let st: AgentState = read_json(&dir.join("agent.json"))?;
    ensure!(valid_token(&st.token), "invalid agent credentials");
    let tls = client_tls(&st.ca)?;
    let marker = dir.join("revoked");
    ensure!(
        !marker.exists(),
        "agent revoked; enroll again in new private state"
    );
    let applied: Desired = if dir.join("applied.json").exists() {
        read_json(&dir.join("applied.json"))?
    } else {
        Desired::default()
    };
    let mut sup = Supervisor {
        dir: dir.into(),
        core: core.into(),
        tls: tls_dir.into(),
        role: st.role.clone(),
        applied,
        child: None,
        error: None,
        last_restart: Instant::now() - Duration::from_secs(31),
    };
    if let Err(e) = sup.restore() {
        sup.error = Some(
            format!("cached core rejected: {e}")
                .chars()
                .take(500)
                .collect(),
        )
    }
    let mut failed_rev = 0;
    let mut last_failed = Instant::now() - Duration::from_secs(31);
    let mut delay = 5;
    loop {
        if sup.applied.enabled
            && !sup.is_running()
            && sup.last_restart.elapsed() > Duration::from_secs(15)
        {
            sup.last_restart = Instant::now();
            if let Err(e) = sup.restore() {
                sup.error = Some(format!("core restart: {e}").chars().take(500).collect())
            }
        }
        let body = json!({"id":st.id,"telemetry":sup.telemetry()});
        match rpc(
            st.addr,
            &st.name,
            tls.clone(),
            "POST",
            "/api/v1/agent/poll",
            &st.token,
            &body,
        ) {
            Ok(v) => {
                delay = 5;
                match serde_json::from_value::<Desired>(v) {
                    Ok(d)
                        if d.revision > sup.applied.revision
                            && (d.revision != failed_rev
                                || last_failed.elapsed() > Duration::from_secs(30)) =>
                    {
                        let rev = d.revision;
                        match sup.apply(d) {
                            Ok(()) => {
                                sup.error = None;
                                failed_rev = 0
                            }
                            Err(e) => {
                                failed_rev = rev;
                                last_failed = Instant::now();
                                sup.error = Some(
                                    format!("apply rejected: {e}").chars().take(500).collect(),
                                );
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => sup.error = Some("invalid desired state".into()),
                }
            }
            Err(e) => {
                if e.to_string() == "management API: unauthorized" {
                    sup.stop();
                    atomic(&marker, b"revoked\n")?;
                    bail!("agent authorization revoked; core stopped")
                }
                // Control plane outage does not stop an already applied data-plane configuration.
                delay = (delay * 2).min(30);
            }
        }
        thread::sleep(Duration::from_secs(delay));
    }
}
fn main() -> Result<()> {
    let a: Vec<String> = env::args().collect();
    if a.len() == 2 && a[1] == "--version" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match a.as_slice() {
        [_, x, d] if x == "join" => join(Path::new(d)),
        [_, x, d, c, t] if x == "run" => run(Path::new(d), Path::new(c), Path::new(t)),
        _ => bail!(
            "usage: rezmir-agent join STATE_DIR < join-code | run STATE_DIR ABS_CORE ABS_TLS_DIR"
        ),
    }
}
