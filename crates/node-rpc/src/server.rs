//! Serves JSON-RPC to programs on the same computer.

use crate::http::{read_request, respond, Refusal};
use crate::jsonrpc::{handle, Service};
use crate::limits::MAX_CONNECTIONS;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub struct Server(TcpListener);

impl Server {
    /// Listens on `address`, which must be a loopback one. The interface has no password, so other
    /// computers must not reach it.
    pub fn bind(address: SocketAddr) -> io::Result<Server> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the interface has no password, so it listens on this computer only",
            ));
        }
        TcpListener::bind(address).map(Server)
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Serves until the program ends.
    pub fn serve<S: Service + Send + 'static>(self, service: Arc<S>) -> ! {
        let open = Arc::new(AtomicUsize::new(0));
        loop {
            let Ok((stream, _)) = self.0.accept() else {
                // Too many open files, for example. Do not spin until one is free.
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            // Only this thread adds, so the number cannot pass the limit between the two steps.
            if open.load(Ordering::Acquire) >= MAX_CONNECTIONS {
                refuse(stream);
                continue;
            }
            open.fetch_add(1, Ordering::AcqRel);
            let slot = Slot(open.clone());
            let service = service.clone();
            // If no thread can start, the closure is dropped, which ends the connection.
            let _ = std::thread::Builder::new().spawn(move || {
                let _slot = slot;
                answer(&stream, &*service);
            });
        }
    }
}

/// One of the connections that count.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn answer(stream: &TcpStream, service: &dyn Service) {
    match read_request(stream) {
        Ok(None) => {}
        Ok(Some(body)) => respond(stream, Ok(&handle(service, &body))),
        Err(refusal) => respond(stream, Err(refusal)),
    }
}

/// Runs on the accepting thread, so it must not wait: these few bytes always fit into the empty
/// send buffer, and nothing is read.
fn refuse(stream: TcpStream) {
    if stream.set_nonblocking(true).is_ok() {
        respond(&stream, Err(Refusal(503, "too many connections")));
    }
}
