//! Real sockets end to end: client -> hproxee -> upstream proxy -> server.
//! A second engine plays the upstream proxy, since its listener speaks every protocol.
use hproxee::config::*;
use hproxee::engine::{Engine, Mode};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Answers each connection with the request it received.
fn echo_http() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let head = read_head(&mut s);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}", head.len());
            });
        }
    });
    port
}

fn read_head(s: &mut TcpStream) -> String {
    let (mut v, mut b) = (vec![], [0u8]);
    while !v.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
        v.push(b[0]);
    }
    String::from_utf8(v).unwrap()
}

/// SOCKS5 server that wants user "u" and password "p", then says "hi".
fn auth_socks5() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            s.write_all(&[5, 2]).unwrap();
            let mut b = [0u8; 5];
            s.read_exact(&mut b).unwrap();
            let ok = b == [1, 1, b'u', 1, b'p'];
            s.write_all(&[1, !ok as u8]).unwrap();
            if ok {
                let mut b = [0u8; 10];
                s.read_exact(&mut b).unwrap();
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                s.write_all(b"hi").unwrap();
            }
        }
    });
    port
}

fn px(name: &str, protocol: Protocol, port: u16) -> ProxyServer {
    let (name, host) = (name.into(), "127.0.0.1".into());
    ProxyServer { name, protocol, host, port, ..Default::default() }
}

fn start(proxies: Vec<ProxyServer>, chains: Vec<Chain>, action: Action) -> (Engine, u16) {
    let port = free_port();
    let mut p = Profile { proxies, chains, rules: vec![], default_action: action, ..Default::default() };
    p.settings.local_port = port;
    p.settings.connect_timeout_secs = 5;
    let e = Engine::new(p).unwrap();
    e.start(Mode::ListenerOnly).unwrap();
    (e, port)
}

fn open(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// GET through a CONNECT tunnel of the listener at `port`.
fn tunnel_get(port: u16, web: u16) -> String {
    let mut s = open(port);
    write!(s, "CONNECT 127.0.0.1:{web} HTTP/1.1\r\n\r\n").unwrap();
    let r = read_head(&mut s);
    if !r.contains(" 200 ") {
        return r;
    }
    write!(s, "GET /ping HTTP/1.1\r\nHost: 127.0.0.1:{web}\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn every_protocol_reaches_the_server() {
    let web = echo_http();
    let (up, up_port) = start(vec![], vec![], Action::Direct);
    for proto in Protocol::ALL {
        let (e, port) = start(vec![px("p", proto, up_port)], vec![], Action::Proxy("p".into()));
        assert!(tunnel_get(port, web).contains("GET /ping"), "{proto:?}");
        let c = &e.shared.connections()[0];
        assert_eq!((c.via.lock().unwrap().as_str(), c.pid), ("p", std::process::id()));
        assert!(c.app.to_lowercase().contains("e2e"), "{}", c.app);
        let (ok, report) = e.check_proxy(&px("p", proto, up_port), &format!("127.0.0.1:{web}"));
        assert!(ok, "{proto:?}: {report}");
    }
    assert!(up.shared.connections().len() >= 9);
}

#[test]
fn simple_chain_uses_every_hop_in_order() {
    let web = echo_http();
    let (a, pa) = start(vec![], vec![], Action::Direct);
    let (b, pb) = start(vec![], vec![], Action::Direct);
    let (_e, port) = start(
        vec![px("a", Protocol::Socks5, pa), px("b", Protocol::Https, pb)],
        vec![Chain { name: "c".into(), proxies: vec!["a".into(), "b".into()], ..Default::default() }],
        Action::Chain("c".into()),
    );
    assert!(tunnel_get(port, web).contains("GET /ping"));
    assert_eq!(a.shared.connections()[0].target, format!("127.0.0.1:{pb}"));
    assert_eq!(b.shared.connections()[0].target, format!("127.0.0.1:{web}"));
}

#[test]
fn redundancy_skips_a_dead_proxy_and_can_go_direct() {
    let web = echo_http();
    let (_up, up_port) = start(vec![], vec![], Action::Direct);
    let chain = |proxies: &[&str], fallback_direct| Chain {
        name: "c".into(),
        kind: ChainKind::Redundancy,
        proxies: proxies.iter().map(|s| s.to_string()).collect(),
        fallback_direct,
        ..Default::default()
    };
    let list = || {
        vec![px("dead", Protocol::Socks5, free_port()), px("ok", Protocol::Socks5, up_port)]
    };
    let act = || Action::Chain("c".into());
    let (e, port) = start(list(), vec![chain(&["dead", "ok"], false)], act());
    assert!(tunnel_get(port, web).contains("GET /ping"));
    assert_eq!(*e.shared.connections()[0].via.lock().unwrap(), "c: ok");
    // Remembered as dead, so the second try does not wait for it.
    let t = Instant::now();
    assert!(tunnel_get(port, web).contains("GET /ping"));
    assert!(t.elapsed() < Duration::from_millis(1000), "{:?}", t.elapsed());
    let (_e, port) = start(list(), vec![chain(&["dead"], true)], act());
    assert!(tunnel_get(port, web).contains("GET /ping"));
    let (_e, port) = start(list(), vec![chain(&["dead"], false)], act());
    assert!(tunnel_get(port, web).contains(" 502 "));
}

#[test]
fn block_and_missing_proxy_never_leak_directly() {
    let web = echo_http();
    for a in [Action::Block, Action::Proxy("gone".into()), Action::Chain("gone".into())] {
        let (_e, port) = start(vec![], vec![], a);
        assert!(tunnel_get(port, web).contains(" 502 "));
    }
}

#[test]
fn socks5_password() {
    let server = auth_socks5();
    for (pass, ok) in [("p", true), ("wrong", false)] {
        let mut p = px("p", Protocol::Socks5, server);
        (p.username, p.password) = ("u".into(), pass.into());
        let (_e, port) = start(vec![p], vec![], Action::Proxy("p".into()));
        let mut s = open(port);
        write!(s, "CONNECT 1.2.3.4:5 HTTP/1.1\r\n\r\n").unwrap();
        let head = read_head(&mut s);
        assert_eq!(head.contains(" 200 "), ok, "{head}");
        if ok {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"hi");
        }
    }
}

#[test]
fn large_transfer_is_intact_and_counted() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = l.local_addr().unwrap().port();
    let data: Vec<u8> = (0..20_000_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    let copy = data.clone();
    thread::spawn(move || l.accept().unwrap().0.write_all(&copy).unwrap());
    let (_up, up_port) = start(vec![], vec![], Action::Direct);
    let (e, port) =
        start(vec![px("p", Protocol::Socks5, up_port)], vec![], Action::Proxy("p".into()));
    let mut s = open(port);
    write!(s, "CONNECT 127.0.0.1:{web} HTTP/1.1\r\n\r\n").unwrap();
    read_head(&mut s);
    let mut got = vec![];
    s.read_to_end(&mut got).unwrap();
    assert!(got == data);
    let down = &e.shared.connections()[0].down;
    assert_eq!(down.load(std::sync::atomic::Ordering::Relaxed), data.len() as u64);
}
