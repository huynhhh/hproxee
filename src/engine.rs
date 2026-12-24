//! Ties everything together: decides about packets, relays connections, keeps statistics.
use crate::config::{Action, ChainKind, Profile, Protocol, ProxyServer, data_dir};
use crate::divert::{Divert, Verdict};
use crate::dns::{self, Dns};
use crate::process::{self, Names};
use crate::proxy::{self, Host, Resolver, Target, TargetRefused};
use crate::rules::{Compiled, Decision, Query, file_name};
use crate::packet;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const KEEP_CLOSED: usize = 200;
const KEEP_LOG: usize = 2000;
const PROXY_RETRY: Duration = Duration::from_secs(30);

/// One relayed connection, shown in the Connections tab.
pub struct Conn {
    pub id: u64,
    pub app: String,
    pub pid: u32,
    pub target: String,
    pub rule: String,
    pub via: Mutex<String>,
    pub status: Mutex<String>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub started: Instant,
    pub ended: Mutex<Option<Instant>>,
    kill: Notify,
}

impl Conn {
    pub fn close(&self) {
        self.kill.notify_one();
    }
    pub fn is_active(&self) -> bool {
        self.ended.lock().unwrap().is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    Debug,
    Info,
    Error,
}

#[derive(Clone)]
pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub text: String,
}

/// Remote IP, local port, local IP. Reflected packets keep exactly these three.
type NatKey = (IpAddr, u16, IpAddr);

struct Flow {
    pid: u32,
    app: String,
    target: Target,
    decision: Decision,
}

struct NatEntry {
    remote_port: u16,
    created: Instant,
    /// None: the connection goes out untouched.
    flow: Option<Arc<Flow>>,
    accepted: bool,
    closed: Option<Instant>,
}

pub struct Shared {
    compiled: RwLock<Arc<Compiled>>,
    pub dns: Dns,
    names: Names,
    nat: Mutex<HashMap<NatKey, NatEntry>>,
    last_gc: Mutex<Instant>,
    quic: Mutex<HashMap<(u16, IpAddr), (Instant, bool)>>,
    /// Local programs that are themselves configured as proxies (Tor, ssh, ...).
    local_proxies: Mutex<(Option<Instant>, Vec<u32>)>,
    conns: Mutex<BTreeMap<u64, Arc<Conn>>>,
    log: Mutex<VecDeque<LogLine>>,
    dead: Mutex<HashMap<String, Instant>>,
    round_robin: AtomicUsize,
    next_id: AtomicU64,
    relay_port: AtomicU16,
    /// Packet interception is on.
    diverting: AtomicBool,
    pub total_up: AtomicU64,
    pub total_down: AtomicU64,
}

fn now_text() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        )
    }
}

impl Shared {
    fn new(c: Compiled) -> Self {
        Self {
            compiled: RwLock::new(Arc::new(c)),
            dns: Dns::default(),
            names: Names::default(),
            nat: Default::default(),
            last_gc: Mutex::new(Instant::now()),
            quic: Default::default(),
            local_proxies: Default::default(),
            conns: Default::default(),
            log: Default::default(),
            dead: Default::default(),
            round_robin: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            relay_port: AtomicU16::new(0),
            diverting: AtomicBool::new(false),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
        }
    }

    pub fn compiled(&self) -> Arc<Compiled> {
        self.compiled.read().unwrap().clone()
    }

    pub fn log(&self, level: Level, text: impl Into<String>) {
        let c = self.compiled();
        let s = &c.profile.settings;
        if level == Level::Debug && !s.verbose {
            return;
        }
        let line = LogLine { time: now_text(), level, text: text.into() };
        let mut l = self.log.lock().unwrap();
        if s.log_to_file {
            let dir = data_dir().join("logs");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("{}.log", &line.time[..10]));
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{} {:?} {}", line.time, line.level, line.text);
            }
        }
        if l.len() >= KEEP_LOG {
            l.pop_front();
        }
        l.push_back(line);
    }

    pub fn log_lines(&self) -> Vec<LogLine> {
        self.log.lock().unwrap().iter().cloned().collect()
    }
    pub fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }
    /// Newest first.
    pub fn connections(&self) -> Vec<Arc<Conn>> {
        self.conns.lock().unwrap().values().rev().cloned().collect()
    }

    fn resolver(&self) -> Resolver<'_> {
        let bypass = self.diverting.load(Relaxed) && self.compiled().profile.settings.dns_via_proxy;
        Resolver { dns: &self.dns, bypass }
    }

    // ---- packets ----

    /// Decide what happens to one captured packet, editing it if needed.
    pub fn on_packet(&self, p: &mut [u8], outbound: bool) -> Verdict {
        let Some(i) = packet::parse(p) else { return Verdict::Pass };
        if !outbound {
            if i.proto == packet::UDP {
                self.dns.learn(packet::udp_payload(p, &i));
            }
            return Verdict::Pass;
        }
        match (i.proto, i.dst.port()) {
            (packet::UDP, 53) => self.on_dns(p, &i),
            (packet::UDP, _) => self.on_quic(&i),
            _ => self.on_tcp(p, &i),
        }
    }

    fn on_dns(&self, p: &[u8], i: &packet::Info) -> Verdict {
        let c = self.compiled();
        if !c.profile.settings.dns_via_proxy || self.dns.is_own_port(i.src.port()) {
            return Verdict::Pass;
        }
        let body = packet::udp_payload(p, i);
        let Some(q) = dns::parse_query(body) else { return Verdict::Pass };
        if c.dns_excluded(&q.name) {
            return Verdict::Pass;
        }
        let ip = match q.qtype {
            dns::A => Some(self.dns.fake_for(&q.name)),
            dns::AAAA | dns::HTTPS => None,
            _ => return Verdict::Pass,
        };
        Verdict::Reply(packet::make_udp_reply(p, i, &dns::answer(body, &q, ip)))
    }

    fn on_quic(&self, i: &packet::Info) -> Verdict {
        let c = self.compiled();
        // A placeholder IP leads nowhere; dropping makes the app fall back to TCP.
        if dns::is_fake(i.dst.ip()) {
            return Verdict::Drop;
        }
        if !c.profile.settings.block_quic {
            return Verdict::Pass;
        }
        let mut m = self.quic.lock().unwrap();
        m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(5));
        let (_, drop) = *m.entry((i.src.port(), i.dst.ip())).or_insert_with(|| {
            let pid = process::udp_owner(i.src.port());
            let app = pid.map_or("unknown".into(), |p| self.names.path(p));
            let own = pid.is_some_and(|p| self.is_exempt(p));
            let d = self.decide(&app, i.dst);
            (Instant::now(), !own && d.action != Action::Direct)
        });
        if drop { Verdict::Drop } else { Verdict::Pass }
    }

    fn decide(&self, app: &str, dst: SocketAddr) -> Decision {
        let name = self.dns.name_of(dst.ip());
        let ip = (!dns::is_fake(dst.ip())).then_some(dst.ip());
        self.compiled().decide(&Query { app, host: name.as_deref(), ip, port: dst.port() })
    }

    /// Our own traffic, and that of local proxy programs, must go out directly or it would loop.
    fn is_exempt(&self, pid: u32) -> bool {
        if pid == std::process::id() {
            return true;
        }
        let mut lp = self.local_proxies.lock().unwrap();
        if lp.0.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            let local = |h: &str| {
                h.eq_ignore_ascii_case("localhost")
                    || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            };
            let c = self.compiled();
            let ports = c.profile.proxies.iter().filter(|p| local(&p.host)).map(|p| p.port);
            *lp = (Some(Instant::now()), ports.filter_map(process::tcp_listener_pid).collect());
        }
        lp.1.contains(&pid)
    }

    fn on_tcp(&self, p: &mut [u8], i: &packet::Info) -> Verdict {
        let relay = self.relay_port.load(Relaxed);
        if i.src.port() == relay {
            // Our relay answers: make it look like the real server.
            let key = (i.dst.ip(), i.dst.port(), i.src.ip());
            return match self.nat.lock().unwrap().get(&key) {
                Some(NatEntry { remote_port, flow: Some(_), .. }) => {
                    let from = SocketAddr::new(i.dst.ip(), *remote_port);
                    packet::set_addrs(p, i.l4, from, SocketAddr::new(i.src.ip(), i.dst.port()));
                    Verdict::Reflect
                }
                _ => Verdict::Pass,
            };
        }
        let key = (i.dst.ip(), i.src.port(), i.src.ip());
        if packet::is_syn(p, i) && !self.is_repeat_syn(&key, i.dst.port()) {
            let flow = self.classify(i);
            if let Some(f) = &flow
                && f.decision.action == Action::Block
            {
                self.log(
                    Level::Info,
                    format!("{} -> {}: blocked by '{}'", file_name(&f.app), f.target, f.decision.rule),
                );
                return Verdict::Reply(packet::make_rst(p, i));
            }
            if let Some(f) = &flow
                && f.decision.action != Action::Direct
                && i.dst.is_ipv6()
                && self.compiled().profile.settings.refuse_ipv6
            {
                self.log(
                    Level::Debug,
                    format!("{} -> {}: IPv6 refused, expecting IPv4", file_name(&f.app), f.target),
                );
                return Verdict::Reply(packet::make_rst(p, i));
            }
            let entry = NatEntry {
                remote_port: i.dst.port(),
                created: Instant::now(),
                flow,
                accepted: false,
                closed: None,
            };
            self.nat.lock().unwrap().insert(key, entry);
            self.collect_garbage();
        }
        match self.nat.lock().unwrap().get(&key) {
            Some(e) if e.flow.is_some() && e.remote_port == i.dst.port() => {
                let from = SocketAddr::new(i.dst.ip(), i.src.port());
                packet::set_addrs(p, i.l4, from, SocketAddr::new(i.src.ip(), relay));
                Verdict::Reflect
            }
            // Untouched, or opened before we started.
            _ => Verdict::Pass,
        }
    }

    /// A retransmitted SYN must keep the decision made for the first one.
    fn is_repeat_syn(&self, key: &NatKey, port: u16) -> bool {
        self.nat.lock().unwrap().get(key).is_some_and(|e| {
            e.remote_port == port
                && !e.accepted
                && e.closed.is_none()
                && e.created.elapsed() < Duration::from_secs(30)
        })
    }

    fn classify(&self, i: &packet::Info) -> Option<Arc<Flow>> {
        let pid = process::tcp_owner(i.src, i.dst).unwrap_or(0);
        if pid != 0 && self.is_exempt(pid) {
            return None;
        }
        let app = if pid == 0 { "unknown".into() } else { self.names.path(pid) };
        let decision = self.decide(&app, i.dst);
        let fake = dns::is_fake(i.dst.ip());
        let name = self.dns.name_of(i.dst.ip());
        let host = match (&name, fake) {
            (Some(n), true) => Host::Name(n.clone()),
            _ => Host::Ip(i.dst.ip()),
        };
        let target = Target { host, port: i.dst.port() };
        if decision.action == Action::Direct && !fake {
            let shown = name.map(|n| format!(" ({n})")).unwrap_or_default();
            self.log(
                Level::Info,
                format!("{} -> {target}{shown}: direct, rule '{}'", file_name(&app), decision.rule),
            );
            return None;
        }
        Some(Arc::new(Flow { pid, app, target, decision }))
    }

    fn collect_garbage(&self) {
        let mut last = self.last_gc.lock().unwrap();
        if last.elapsed() < Duration::from_secs(10) {
            return;
        }
        *last = Instant::now();
        self.nat.lock().unwrap().retain(|_, e| match (e.closed, e.accepted) {
            // Leave time for the last FIN and ACK packets.
            (Some(t), _) => t.elapsed() < Duration::from_secs(60),
            (None, true) => true,
            (None, false) => e.created.elapsed() < Duration::from_secs(60),
        });
    }

    // ---- connections ----

    /// Try the proxies an action allows. Returns the stream, a description of the route, and
    /// the plain HTTP proxy at its end, if any.
    async fn dial(
        &self,
        action: &Action,
        app: &str,
        t: &Target,
    ) -> Result<(TcpStream, String, Option<ProxyServer>)> {
        let c = self.compiled();
        let pr = &c.profile;
        let limit = Duration::from_secs(pr.settings.connect_timeout_secs.clamp(1, 300));
        let r = self.resolver();
        let direct = async || match tokio::time::timeout(limit, r.connect(t)).await {
            Ok(x) => x.map(|s| (s, "Direct".to_string(), None)),
            Err(_) => Err(anyhow!("timed out after {} s", limit.as_secs())),
        };
        let find = |n: &str| pr.proxy(n).with_context(|| format!("proxy '{n}' does not exist"));
        let plain = |p: &ProxyServer| (p.protocol == Protocol::Http).then(|| p.clone());
        let (names, chain) = match action {
            Action::Direct => return direct().await,
            Action::Block => bail!("blocked"),
            Action::Proxy(n) => {
                let p = find(n)?;
                let s = proxy::connect(&[p], t, &r, limit).await?;
                return Ok((s, n.clone(), plain(p)));
            }
            Action::Chain(n) => {
                let ch = pr.chain(n).with_context(|| format!("chain '{n}' does not exist"))?;
                (ch.proxies.clone(), ch)
            }
        };
        if names.is_empty() {
            bail!("chain '{}' has no proxies", chain.name);
        }
        if chain.kind == ChainKind::Simple {
            let ps = names.iter().map(|n| find(n)).collect::<Result<Vec<_>>>()?;
            let s = proxy::connect(&ps, t, &r, limit).await?;
            return Ok((s, names.join(" > "), ps.last().and_then(|p| plain(p))));
        }
        let mut last = anyhow!("no proxy available");
        for n in self.order(names, chain.kind, chain.sticky_per_app.then_some(app)) {
            let p = find(&n)?;
            match proxy::connect(&[p], t, &r, limit).await {
                Ok(s) => {
                    self.dead.lock().unwrap().remove(&n);
                    return Ok((s, format!("{}: {n}", chain.name), plain(p)));
                }
                Err(e) => {
                    if !e.is::<TargetRefused>() {
                        self.dead.lock().unwrap().insert(n.clone(), Instant::now());
                    }
                    self.log(Level::Error, format!("{}: {e:#}", chain.name));
                    last = e;
                }
            }
        }
        if chain.kind == ChainKind::Redundancy && chain.fallback_direct {
            return direct().await;
        }
        Err(last)
    }

    /// Order in which a chain's proxies are tried; recently failed ones go last.
    fn order(&self, mut v: Vec<String>, kind: ChainKind, sticky: Option<&str>) -> Vec<String> {
        if kind == ChainKind::LoadBalancing {
            let n = match sticky {
                Some(app) => {
                    let mut h = DefaultHasher::new();
                    app.to_lowercase().hash(&mut h);
                    h.finish() as usize
                }
                None => self.round_robin.fetch_add(1, Relaxed),
            };
            let len = v.len();
            v.rotate_left(n % len);
        }
        let dead = self.dead.lock().unwrap();
        v.sort_by_key(|n| dead.get(n).is_some_and(|t| t.elapsed() < PROXY_RETRY));
        v
    }

    fn track(&self, f: &Flow) -> Arc<Conn> {
        let conn = Arc::new(Conn {
            id: self.next_id.fetch_add(1, Relaxed),
            app: f.app.clone(),
            pid: f.pid,
            target: f.target.to_string(),
            rule: f.decision.rule.clone(),
            via: Mutex::new(f.decision.action.label()),
            status: Mutex::new("Connecting".into()),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            started: Instant::now(),
            ended: Mutex::new(None),
            kill: Notify::new(),
        });
        let mut m = self.conns.lock().unwrap();
        m.insert(conn.id, conn.clone());
        let closed: Vec<u64> = m.values().filter(|c| !c.is_active()).map(|c| c.id).collect();
        for id in closed.iter().take(closed.len().saturating_sub(KEEP_CLOSED)) {
            m.remove(id);
        }
        conn
    }

    /// Connect and copy data both ways until either side ends or the user closes it.
    async fn serve(&self, mut client: TcpStream, flow: &Flow, initial: Vec<u8>, reply: Reply) {
        let conn = self.track(flow);
        let app = file_name(&flow.app).to_string();
        // The client was told about the failure, and must get to read that.
        let mut told = false;
        let work = async {
            let dialed = self.dial(&flow.decision.action, &flow.app, &flow.target).await;
            let answer = reply.bytes(dialed.is_ok());
            client.write_all(answer).await?;
            told = dialed.is_err() && !answer.is_empty();
            let (mut remote, via, http) = dialed?;
            self.log(
                Level::Info,
                format!("{app} -> {}: via {via}, rule '{}'", flow.target, flow.decision.rule),
            );
            *conn.via.lock().unwrap() = via;
            *conn.status.lock().unwrap() = "Active".into();
            let initial = match http {
                Some(p) => {
                    let head = proxy::read_head(&mut client, initial).await?;
                    proxy::to_proxy_form(&head, &flow.target, &p)
                        .with_context(|| format!("plain HTTP proxy '{}'", p.name))?
                }
                None => initial,
            };
            remote.write_all(&initial).await?;
            let sent = initial.len() as u64;
            conn.up.fetch_add(sent, Relaxed);
            self.total_up.fetch_add(sent, Relaxed);
            let (cr, cw) = client.split();
            let (rr, rw) = remote.split();
            tokio::try_join!(
                pump(cr, rw, [&conn.up, &self.total_up]),
                pump(rr, cw, [&conn.down, &self.total_down])
            )?;
            anyhow::Ok(())
        };
        let result = tokio::select! {
            r = work => r,
            _ = conn.kill.notified() => Err(anyhow!("closed by user")),
        };
        *conn.status.lock().unwrap() = match &result {
            Ok(()) => "Closed".into(),
            Err(e) => {
                // Reset instead of a clean close, so the app sees a failure.
                if !told {
                    let _ = client.set_zero_linger();
                }
                self.log(Level::Error, format!("{app} -> {}: {e:#}", flow.target));
                format!("{e:#}")
            }
        };
        *conn.ended.lock().unwrap() = Some(Instant::now());
    }

    async fn on_relay(self: Arc<Self>, client: TcpStream) {
        let (Ok(peer), Ok(local)) = (client.peer_addr(), client.local_addr()) else { return };
        let key = (peer.ip(), peer.port(), local.ip());
        let (flow, port) = {
            let mut nat = self.nat.lock().unwrap();
            match nat.get_mut(&key) {
                Some(NatEntry { flow: Some(f), accepted, remote_port, .. }) if !*accepted => {
                    *accepted = true;
                    (f.clone(), *remote_port)
                }
                // Not a redirected connection: somebody on the network found the port.
                _ => {
                    let _ = client.set_zero_linger();
                    return;
                }
            }
        };
        let _ = client.set_nodelay(true);
        self.serve(client, &flow, vec![], Reply::None).await;
        if let Some(e) = self.nat.lock().unwrap().get_mut(&key)
            && e.remote_port == port
            && e.flow.as_ref().is_some_and(|f| Arc::ptr_eq(f, &flow))
        {
            e.closed = Some(Instant::now());
        }
    }

    /// A client of the local SOCKS/HTTP listener.
    async fn on_local(self: Arc<Self>, mut client: TcpStream) {
        let limit = Duration::from_secs(30);
        let (target, initial, reply) =
            match tokio::time::timeout(limit, read_request(&mut client)).await {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return self.log(Level::Debug, format!("local listener: {e:#}")),
                Err(_) => return,
            };
        let pid = match (client.peer_addr(), client.local_addr()) {
            (Ok(peer), Ok(me)) => process::tcp_owner(peer, me).unwrap_or(0),
            _ => 0,
        };
        let app = if pid == 0 { "unknown".into() } else { self.names.path(pid) };
        let (name, ip) = match &target.host {
            Host::Name(n) => (Some(n.clone()), None),
            Host::Ip(ip) => (self.dns.name_of(*ip), Some(*ip)),
        };
        let q = Query { app: &app, host: name.as_deref(), ip, port: target.port };
        let decision = self.compiled().decide(&q);
        self.serve(client, &Flow { pid, app, target, decision }, initial, reply).await;
    }
}

/// How the local listener reports the result of connecting.
#[derive(Clone, Copy)]
enum Reply {
    None,
    Socks4,
    Socks5,
    Connect,
    Http,
}

impl Reply {
    fn bytes(self, ok: bool) -> &'static [u8] {
        const BAD: &[u8] =
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        match (self, ok) {
            (Self::None, _) | (Self::Http, true) => b"",
            (Self::Socks4, true) => &[0, 90, 0, 0, 0, 0, 0, 0],
            (Self::Socks4, false) => &[0, 91, 0, 0, 0, 0, 0, 0],
            (Self::Socks5, true) => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            (Self::Socks5, false) => &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
            (Self::Connect, true) => b"HTTP/1.1 200 Connection established\r\n\r\n",
            (Self::Connect | Self::Http, false) => BAD,
        }
    }
}

async fn pump(
    mut from: impl AsyncReadExt + Unpin,
    mut to: impl AsyncWriteExt + Unpin,
    counters: [&AtomicU64; 2],
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            // Pass on the half-close; the other direction may still have data.
            let _ = to.shutdown().await;
            return Ok(());
        }
        to.write_all(&buf[..n]).await?;
        counters.iter().for_each(|c| {
            c.fetch_add(n as u64, Relaxed);
        });
    }
}

async fn read_cstr(s: &mut TcpStream) -> Result<String> {
    let mut v = vec![];
    loop {
        match s.read_u8().await? {
            0 => return Ok(String::from_utf8(v)?),
            _ if v.len() >= 255 => bail!("string is too long"),
            b => v.push(b),
        }
    }
}

async fn read_request(s: &mut TcpStream) -> Result<(Target, Vec<u8>, Reply)> {
    match s.read_u8().await? {
        5 => {
            let n = s.read_u8().await? as usize;
            let mut methods = vec![0; n];
            s.read_exact(&mut methods).await?;
            if !methods.contains(&0) {
                s.write_all(&[5, 0xff]).await?;
                bail!("the client insists on authentication");
            }
            s.write_all(&[5, 0]).await?;
            let mut h = [0u8; 4];
            s.read_exact(&mut h).await?;
            let host = match h[3] {
                1 => Host::Ip(Ipv4Addr::from(s.read_u32().await?).into()),
                4 => Host::Ip(Ipv6Addr::from(s.read_u128().await?).into()),
                3 => {
                    let mut b = vec![0; s.read_u8().await? as usize];
                    s.read_exact(&mut b).await?;
                    Target::new(&String::from_utf8(b)?, 0).host
                }
                _ => bail!("bad SOCKS5 address type"),
            };
            let port = s.read_u16().await?;
            if h[1] != 1 {
                s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                bail!("only the SOCKS5 CONNECT command is supported");
            }
            Ok((Target { host, port }, vec![], Reply::Socks5))
        }
        4 => {
            if s.read_u8().await? != 1 {
                bail!("only the SOCKS4 CONNECT command is supported");
            }
            let port = s.read_u16().await?;
            let ip = s.read_u32().await?;
            read_cstr(s).await?;
            let target = match ip {
                1..=255 => Target::new(&read_cstr(s).await?, port),
                _ => Target { host: Host::Ip(Ipv4Addr::from(ip).into()), port },
            };
            Ok((target, vec![], Reply::Socks4))
        }
        b => {
            let head = proxy::read_head(s, vec![b]).await?;
            let text = String::from_utf8_lossy(&head).to_string();
            if let Some(rest) = text.strip_prefix("CONNECT ") {
                let addr = rest.split_whitespace().next().unwrap_or_default();
                return Ok((Target::parse(addr, 443)?, vec![], Reply::Connect));
            }
            let (target, head) = proxy::from_proxy_form(&head)?;
            Ok((target, head, Reply::Http))
        }
    }
}

// ---- control ----

struct Running {
    tasks: Vec<JoinHandle<()>>,
    divert: Option<(Arc<Divert>, std::thread::JoinHandle<()>)>,
}

pub struct Engine {
    rt: tokio::runtime::Runtime,
    pub shared: Arc<Shared>,
    running: Mutex<Option<Running>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    /// Intercept every program. Needs administrator rights.
    Transparent,
    /// Only the local SOCKS/HTTP listener.
    ListenerOnly,
}

const FIREWALL_RULE: &str = "hproxee relay";

fn netsh(args: &[&str]) -> bool {
    crate::process::system_tool("netsh.exe", &[&["advfirewall", "firewall"], args].concat()).is_some()
}

/// Undo what running leaves in Windows; the uninstaller calls this. The WinDivert driver may
/// belong to another program, so it is unloaded only when it was started from our folder.
pub fn cleanup() -> Result<()> {
    remove_relay_rule();
    let exe = std::env::current_exe()?;
    let dir = exe.parent().context("no program directory")?.to_string_lossy().to_lowercase();
    if let Some(info) = crate::process::system_tool("sc.exe", &["qc", "WinDivert"])
        && info.to_lowercase().contains(&format!("{dir}\\windivert64.sys"))
    {
        crate::process::system_tool("sc.exe", &["stop", "WinDivert"]);
    }
    Ok(())
}

/// Reflected packets look like incoming connections, which the firewall blocks by default.
fn allow_relay(port: u16) -> Result<()> {
    remove_relay_rule();
    let exe = std::env::current_exe()?;
    let ok = netsh(&[
        "add",
        "rule",
        &format!("name={FIREWALL_RULE}"),
        "dir=in",
        "action=allow",
        "protocol=TCP",
        &format!("localport={port}"),
        &format!("program={}", exe.display()),
    ]);
    if ok { Ok(()) } else { bail!("cannot add the Windows Firewall rule") }
}
fn remove_relay_rule() {
    netsh(&["delete", "rule", &format!("name={FIREWALL_RULE}")]);
}

/// IPv4 and IPv6 listeners on one common port.
async fn bind_relay() -> Result<Vec<TcpListener>> {
    for _ in 0..20 {
        let v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let port = v4.local_addr()?.port();
        match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).await {
            Ok(v6) => return Ok(vec![v4, v6]),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => return Ok(vec![v4]), // IPv6 is disabled
        }
    }
    bail!("no free port for the relay")
}

impl Engine {
    pub fn new(profile: Profile) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
        let shared = Arc::new(Shared::new(Compiled::new(profile)?));
        Ok(Self { rt, shared, running: Mutex::new(None) })
    }

    /// Apply an edited profile. New connections use it at once; the old one stays on error.
    pub fn set_profile(&self, p: Profile) -> Result<()> {
        let dns_mode = |p: &Profile| p.settings.dns_via_proxy;
        let changed = dns_mode(&self.shared.compiled().profile) != dns_mode(&p);
        let c = Compiled::new(p)?;
        *self.shared.compiled.write().unwrap() = Arc::new(c);
        self.shared.local_proxies.lock().unwrap().0 = None;
        self.shared.dead.lock().unwrap().clear();
        self.shared.quic.lock().unwrap().clear();
        if changed && self.shared.diverting.load(Relaxed) {
            dns::flush_system_cache();
        }
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        self.running.lock().unwrap().is_some()
    }
    pub fn is_transparent(&self) -> bool {
        self.shared.diverting.load(Relaxed)
    }

    fn accept_loop(&self, l: TcpListener, transparent: bool) -> JoinHandle<()> {
        let sh = self.shared.clone();
        self.rt.spawn(async move {
            loop {
                match l.accept().await {
                    Ok((s, _)) if transparent => drop(tokio::spawn(sh.clone().on_relay(s))),
                    Ok((s, _)) => drop(tokio::spawn(sh.clone().on_local(s))),
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        })
    }

    pub fn start(&self, mode: Mode) -> Result<()> {
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return Ok(());
        }
        let s = self.shared.compiled().profile.settings.clone();
        let mut r = Running { tasks: vec![], divert: None };
        if s.local_listener || mode == Mode::ListenerOnly {
            let l = self
                .rt
                .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, s.local_port)))
                .with_context(|| format!("cannot listen on 127.0.0.1:{}", s.local_port))?;
            let at = l.local_addr()?;
            r.tasks.push(self.accept_loop(l, false));
            self.shared.log(Level::Info, format!("SOCKS/HTTP listener on {at}"));
        }
        if mode == Mode::Transparent
            && let Err(e) = self.start_divert(&mut r)
        {
            r.tasks.iter().for_each(|t| t.abort());
            return Err(e);
        }
        *running = Some(r);
        self.shared.log(Level::Info, "Started");
        Ok(())
    }

    fn start_divert(&self, r: &mut Running) -> Result<()> {
        if crate::STORE {
            bail!("the Microsoft Store edition only offers the local proxy");
        }
        if !process::is_elevated() {
            bail!("administrator rights are required");
        }
        let listeners = self.rt.block_on(bind_relay())?;
        let port = listeners[0].local_addr()?.port();
        self.shared.relay_port.store(port, Relaxed);
        self.shared.nat.lock().unwrap().clear();
        allow_relay(port)?;
        for l in listeners {
            r.tasks.push(self.accept_loop(l, true));
        }
        let d = Divert::open().inspect_err(|_| remove_relay_rule())?;
        let (d2, sh) = (d.clone(), self.shared.clone());
        let thread = std::thread::Builder::new()
            .name("divert".into())
            .spawn(move || d2.run(|p, out| sh.on_packet(p, out)))?;
        r.divert = Some((d, thread));
        self.shared.diverting.store(true, Relaxed);
        // Old cache entries would hide host names from us.
        dns::flush_system_cache();
        Ok(())
    }

    pub fn stop(&self) {
        let Some(r) = self.running.lock().unwrap().take() else { return };
        r.tasks.iter().for_each(|t| t.abort());
        // Reset relayed connections while their packets can still be translated.
        self.shared.connections().iter().filter(|c| c.is_active()).for_each(|c| c.close());
        if let Some((d, thread)) = r.divert {
            std::thread::sleep(Duration::from_millis(200));
            d.stop();
            let _ = thread.join();
            self.shared.diverting.store(false, Relaxed);
            remove_relay_rule();
            dns::flush_system_cache();
        }
        self.shared.log(Level::Info, "Stopped");
    }

    /// Test a proxy step by step. Returns success and a readable report.
    pub fn check_proxy(&self, p: &ProxyServer, target: &str) -> (bool, String) {
        self.rt.block_on(check(&self.shared, p, target))
    }

    /// Same as [`Engine::check_proxy`], in the background.
    pub fn check_proxy_async(&self, p: ProxyServer, target: String) -> Arc<Mutex<Option<(bool, String)>>> {
        let out = Arc::new(Mutex::new(None));
        let (o, sh) = (out.clone(), self.shared.clone());
        self.rt.spawn(async move {
            let r = check(&sh, &p, &target).await;
            *o.lock().unwrap() = Some(r);
        });
        out
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn check(sh: &Shared, p: &ProxyServer, target: &str) -> (bool, String) {
    let mut out = format!("{} {}:{}\n", p.protocol.label(), p.host, p.port);
    let limit = Duration::from_secs(15);
    let steps = async {
        let r = sh.resolver();
        let t = Target::parse(target, 80)?;
        let at = Instant::now();
        let first = Target::new(&p.host, p.port);
        drop(tokio::time::timeout(limit, r.connect(&first)).await.context("timed out")??);
        out += &format!("[OK] Connected to the proxy in {} ms\n", at.elapsed().as_millis());
        let at = Instant::now();
        let mut s = proxy::connect(&[p], &t, &r, limit).await?;
        if p.protocol != Protocol::Http {
            out += &format!("[OK] Tunnel to {t} in {} ms\n", at.elapsed().as_millis());
        }
        if t.port != 80 {
            return anyhow::Ok(());
        }
        let host = t.host_text();
        let mut req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();
        if p.protocol == Protocol::Http {
            req = proxy::to_proxy_form(&req, &t, p)?;
        }
        s.write_all(&req).await?;
        let head = tokio::time::timeout(limit, proxy::read_head(&mut s, vec![]))
            .await
            .context("no HTTP reply")??;
        let head = String::from_utf8_lossy(&head);
        let line = head.lines().next().unwrap_or_default();
        if !line.starts_with("HTTP/") || line.contains(" 407") {
            bail!("unexpected reply: {line}");
        }
        out += &format!("[OK] {line} in {} ms\n", at.elapsed().as_millis());
        Ok(())
    };
    match steps.await {
        Ok(()) => (true, out + "The proxy works."),
        Err(e) => (false, format!("{out}[FAILED] {e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Rule;
    use crate::dns::tests::query;
    use crate::packet::tests::{ACK_FLAG, SYN_FLAG, tcp, v4, v6};
    use crate::packet::{TCP, UDP, parse};

    fn shared(p: Profile) -> Shared {
        let s = Shared::new(Compiled::new(p).unwrap());
        s.relay_port.store(9999, Relaxed);
        s
    }
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    const ME: &str = "192.168.1.2:5000";

    #[test]
    fn proxied_connection_is_translated_both_ways() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        let mut p = v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
        let i = parse(&p).unwrap();
        assert_eq!((i.src, i.dst), (addr("1.2.3.4:5000"), addr("192.168.1.2:9999")));
        let mut p = v4(TCP, "192.168.1.2:9999", "1.2.3.4:5000", &tcp(1, SYN_FLAG | ACK_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
        let i = parse(&p).unwrap();
        assert_eq!((i.src, i.dst), (addr("1.2.3.4:443"), addr(ME)));
        let mut p = v4(TCP, ME, "1.2.3.4:443", &tcp(2, ACK_FLAG));
        assert_eq!(s.on_packet(&mut p, true), Verdict::Reflect);
    }

    #[test]
    fn direct_and_existing_connections_are_untouched() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        // LAN rule
        let orig = v4(TCP, ME, "192.168.1.9:80", &tcp(1, SYN_FLAG));
        let mut p = orig.clone();
        assert_eq!(s.on_packet(&mut p, true), Verdict::Pass);
        assert_eq!(p, orig);
        // no SYN seen
        assert_eq!(s.on_packet(&mut v4(TCP, ME, "9.9.9.9:80", &tcp(1, ACK_FLAG)), true), Verdict::Pass);
    }

    #[test]
    fn decision_survives_profile_change_during_handshake() {
        let s = shared(Profile::default());
        let mut syn = v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Pass);
        let p = Profile { default_action: Action::Block, ..Default::default() };
        *s.compiled.write().unwrap() = Arc::new(Compiled::new(p).unwrap());
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Pass);
    }

    #[test]
    fn blocked_connection_is_reset() {
        let s = shared(Profile { default_action: Action::Block, ..Default::default() });
        let v = s.on_packet(&mut v4(TCP, ME, "1.2.3.4:443", &tcp(1, SYN_FLAG)), true);
        let Verdict::Reply(r) = v else { panic!("{v:?}") };
        assert_eq!(parse(&r).unwrap().dst, addr(ME));
    }

    #[test]
    fn proxied_ipv6_is_refused_so_apps_fall_back_to_ipv4() {
        let syn = || v6(TCP, "[2001:db8::1]:5000", "[2606:4700::1]:443", &tcp(1, SYN_FLAG));
        let mut p = Profile { default_action: Action::Proxy("p".into()), ..Default::default() };
        let Verdict::Reply(r) = shared(p.clone()).on_packet(&mut syn(), true) else {
            panic!("IPv6 was not refused")
        };
        assert_eq!(parse(&r).unwrap().dst, addr("[2001:db8::1]:5000"));
        // Direct IPv6 keeps working, and proxies with IPv6 can be used by turning this off.
        assert_eq!(shared(Profile::default()).on_packet(&mut syn(), true), Verdict::Pass);
        p.settings.refuse_ipv6 = false;
        assert_eq!(shared(p).on_packet(&mut syn(), true), Verdict::Reflect);
    }

    fn dns_packet(name: &str, qtype: u16) -> Vec<u8> {
        let body = query(name, qtype);
        let mut l4 = vec![0u8; 8];
        l4[4..6].copy_from_slice(&((8 + body.len()) as u16).to_be_bytes());
        l4.extend(body);
        v4(UDP, "192.168.1.2:6000", "8.8.8.8:53", &l4)
    }

    #[test]
    fn placeholder_dns_carries_the_name_to_rules_and_proxy() {
        let mut p = Profile { default_action: Action::Block, ..Default::default() };
        p.settings.dns_via_proxy = true;
        p.rules.push(Rule {
            name: "site".into(),
            hosts: "*.site.com".into(),
            action: Action::Proxy("p".into()),
            ..Default::default()
        });
        let s = shared(p);
        let Verdict::Reply(r) = s.on_packet(&mut dns_packet("www.site.com", dns::A), true) else {
            panic!()
        };
        let (_, ips) = dns::parse_answers(packet::udp_payload(&r, &parse(&r).unwrap())).unwrap();
        assert!(dns::is_fake(ips[0]));
        let mut syn = v4(TCP, ME, &format!("{}:443", ips[0]), &tcp(1, SYN_FLAG));
        assert_eq!(s.on_packet(&mut syn, true), Verdict::Reflect);
        let nat = s.nat.lock().unwrap();
        let flow = nat.values().next().unwrap().flow.clone().unwrap();
        assert_eq!(flow.target, Target::new("www.site.com", 443));
        assert_eq!(flow.decision.rule, "site");
        drop(nat);
        assert_eq!(s.on_packet(&mut dns_packet("nas.local", dns::A), true), Verdict::Pass);
        assert!(matches!(s.on_packet(&mut dns_packet("a.com", dns::AAAA), true), Verdict::Reply(_)));
        let quic = &mut v4(UDP, ME, &format!("{}:443", ips[0]), &[0; 8]);
        assert_eq!(s.on_packet(quic, true), Verdict::Drop);
    }

    #[test]
    fn quic_is_dropped_only_when_proxied() {
        let s = shared(Profile { default_action: Action::Proxy("p".into()), ..Default::default() });
        let mut wan = v4(UDP, ME, "1.2.3.4:443", &[0; 8]);
        let mut lan = v4(UDP, ME, "192.168.1.5:443", &[0; 8]);
        assert_eq!(s.on_packet(&mut wan, true), Verdict::Drop);
        assert_eq!(s.on_packet(&mut lan, true), Verdict::Pass);
    }

    #[test]
    fn chain_order() {
        let s = shared(Profile::default());
        let v = || vec!["a".to_string(), "b".into(), "c".into()];
        let lb = ChainKind::LoadBalancing;
        assert_eq!(s.order(v(), lb, None)[0], "a");
        assert_eq!(s.order(v(), lb, None)[0], "b");
        assert_eq!(s.order(v(), lb, Some("X.exe")), s.order(v(), lb, Some("x.exe")));
        s.dead.lock().unwrap().insert("a".into(), Instant::now());
        assert_eq!(s.order(v(), ChainKind::Redundancy, None), ["b", "c", "a"]);
    }
}
