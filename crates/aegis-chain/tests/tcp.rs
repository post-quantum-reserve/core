//! The line transport over a loopback socket (no outside network).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

use aegis_chain::electrum::{Electrum, Transport};
use aegis_chain::tcp::{connect, LineTransport};
use aegis_chain::Error;

const LIMIT: usize = 20_000;

#[test]
fn electrum_handshake_over_loopback() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let req: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["method"], "server.version");
        assert_eq!(req["params"][1], serde_json::json!(["1.4", "1.6"]));
        let mut w = s;
        writeln!(
            w,
            r#"{{"jsonrpc":"2.0","id":{},"result":["Test 1","1.4"]}}"#,
            req["id"]
        )
        .unwrap();
        // Then a line of exactly the limit, one a byte longer, and as many
        // bytes as the limit without a newline.
        writeln!(w, "{}", "x".repeat(LIMIT)).unwrap();
        writeln!(w, "{}", "y".repeat(LIMIT + 1)).unwrap();
        write!(w, "{}", "z".repeat(LIMIT)).unwrap();
    });
    let t = connect(&addr, Duration::from_secs(5)).unwrap();
    let e = Electrum::connect(t).unwrap();
    assert_eq!((e.server.as_str(), e.protocol.as_str()), ("Test 1", "1.4"));
    let mut t: LineTransport<_> = e.into_inner();
    assert_eq!(t.recv(LIMIT).unwrap().len(), LIMIT);
    assert_eq!(t.recv(LIMIT), Err(Error::TooMuchData));
    // What was left of the long line, then a line within the limit that the
    // close cut off.
    assert_eq!(t.recv(LIMIT).as_deref(), Ok(""));
    assert!(matches!(t.recv(LIMIT), Err(Error::Transport(_))));
    srv.join().unwrap();
}

#[test]
fn connect_errors_are_transport_errors() {
    // A port nothing listens on: bind, read the port, then close it.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let r = connect(&format!("127.0.0.1:{port}"), Duration::from_secs(2));
    assert!(matches!(r, Err(Error::Transport(_))));
    assert!(matches!(
        connect("not an address", Duration::from_secs(2)),
        Err(Error::Transport(_))
    ));
}

#[test]
fn a_dripping_server_cannot_stretch_one_reply() {
    // One byte every 25 ms, never a newline: each read finishes well inside
    // a 150 ms timeout, but the reply as a whole must not.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let srv = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let mut w = s;
        for _ in 0..80 {
            if w.write_all(b"{").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    });
    let t = std::time::Instant::now();
    let r = Electrum::connect(connect(&addr, Duration::from_millis(150)).unwrap());
    let took = t.elapsed();
    assert!(matches!(r, Err(Error::Transport(_))), "{:?}", r.err());
    assert!(took < Duration::from_millis(1000), "{took:?}");
    srv.join().unwrap();
}
