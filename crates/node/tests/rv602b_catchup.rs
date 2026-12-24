//! A synced node loses its line for a day, comes back without a restart, and downloads the missing
//! blocks at a steady rate. All peers are honest and answer everything at once.
mod header_chain;
use header_chain::{genesis, quick, Chain, TestRules, EASY, START};
use node::p2p::finder::{Config, Finder, Now, Seed};
use node::p2p::message::{GetHeaders, Headers, Hello, Message};
use node::p2p::peers::{Outbound, PeerId};
use node::p2p::sync::{HeaderSync, Out};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

fn addr(n: u32) -> SocketAddr {
    SocketAddr::from(([20 + (n / 200) as u8, (n % 200) as u8, 0, 1], 8000))
}
struct Sim { f: Finder, h: HeaderSync<TestRules>, peers: BTreeMap<PeerId, Outbound>, real: Chain, t0: u64, t: u64, next: u64, dropped: usize, checks: usize }
impl Sim {
    fn now(&self) -> Now { Now { unix: self.t0 + self.t, mono: Duration::from_secs(self.t) } }
    fn answer(&mut self, out: Out) {
        for (id, m) in out {
            let Message::GetHeaders(GetHeaders { request_id, locator, .. }) = m else { continue };
            let from = locator.iter().find_map(|l| self.real.ids.iter().rposition(|i| i == l)).unwrap() + 1;
            let headers = self.real.headers[from..].iter().take(2000).cloned().collect();
            let now = self.now();
            let (_, out) = self.h.headers(id, Headers { request_id, headers }, now);
            self.answer(out);
        }
    }
    fn close(&mut self, id: PeerId) {
        let now = self.now();
        self.peers.remove(&id);
        self.f.closed(id, now);
        let out = self.h.closed(id, now);
        self.answer(out);
    }
}
#[test]
fn a_day_offline() {
    for minutes in [5u64, 25, 65, 90, 180] {
        let mut dropped = Vec::new();
        let mut checks = Vec::new();
        for run in 0..20u8 {
            let old = 1_000;
            let real = Chain::new(quick).grow(old + 720, EASY, 1);
            let t0 = START + (old as u64 + 720) * 120;
            let now0 = Now { unix: t0, mono: Duration::ZERO };
            let seeds = (0..5).map(|n| Seed { addr: addr(n), operator: Some(n.to_string()) }).collect();
            let mut f = Finder::new(Config { seeds, ..Config::default() }, quick, [run + 1; 32], now0);
            let mut h = HeaderSync::new(genesis(), TestRules { min_work: 0 }, quick, now0);
            for x in &real.headers[..=old] { assert!(h.add_own(x.clone())); }
            h.activate(real.ids[old]).unwrap();
            h.first_sync_done();
            f.first_sync_done();
            // The newest block is a day old.
            f.new_block(real.headers[old].timestamp.get(), now0);
            let mut s = Sim { f, h, peers: BTreeMap::new(), real, t0, t: 0, next: 1, dropped: 0, checks: 0 };
            // It knows honest nodes in 200 groups.
            let e: Vec<_> = (5..205).map(|n| node::p2p::message::AddrEntry { last_seen: t0, services: 3, ip: addr(n).ip(), port: 8000 }).collect();
            let hello = |_| Hello { max_version: 1, min_version: 1, genesis_id: [0; 32], services: 3, nonce: 1, height: 0, flags: 1, agent: String::new() };
            s.f.connected(PeerId(0), addr(300), None, &hello(0), now0);
            s.f.addresses(PeerId(0), &e, e.len(), now0);
            let mut have = old;
            while s.t < 26 * 3600 {
                let now = s.now();
                // The chain goes on.
                if s.t % 120 == 0 && s.t > 0 { s.real.add(s.t0 + s.t, EASY, 1);
                    // An honest peer announces it.
                    if let Some(id) = s.peers.keys().next().copied() {
                        let last = vec![s.real.headers.last().unwrap().clone()];
                        let (_, out) = s.h.headers(id, Headers { request_id: 0, headers: last }, now); s.answer(out);
                    }
                }
                // Blocks arrive at a steady rate until the node has caught up.
                let goal = if s.t >= minutes * 60 { s.real.height() } else { old + (720 * s.t / (minutes * 60)) as usize };
                if goal > have && !s.peers.is_empty() && s.h.tree().contains(&s.real.ids[goal]) {
                    have = goal;
                    s.h.activate(s.real.ids[have]).unwrap();
                    s.f.new_block(s.real.headers[have].timestamp.get(), now);
                }
                let id = PeerId(s.next);
                let mut d = None;
                s.f.dial(now, |a, k| { d = Some((a, k)); Some(id) });
                if let Some((a, k)) = d {
                    s.next += 1;
                    s.checks += usize::from(k == Outbound::Temporary);
                    s.peers.insert(id, k);
                    s.f.connected(id, a, Some(k), &hello(0), now);
                    let out = s.h.connected(id, Some(k), a.ip(), now);
                    s.answer(out);
                }
                let out = s.h.tick(now);
                s.answer(out);
                let check = s.f.temporary().map(|id| (id, s.h.compare(id)));
                let arrived = s.f.missing().filter(|tip| !s.h.lacks(tip));
                let r = s.f.checked(check, arrived, now);
                if let Some(id) = r.keep { s.peers.insert(id, Outbound::Full); }
                for p in r.leave {
                    s.dropped += usize::from(s.peers[&p] == Outbound::Full);
                    s.close(p);
                }
                s.t += 1;
            }
            dropped.push(s.dropped);
            checks.push(s.checks);
        }
        println!("blocks of a day arrive in {minutes:2} min: honest full peers dropped {:?} (mean {:.1}), checks in 26 h {:.0}", dropped, dropped.iter().sum::<usize>() as f64 / 20.0, checks.iter().sum::<usize>() as f64 / 20.0);
    }
}
