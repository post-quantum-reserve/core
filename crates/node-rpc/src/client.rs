//! Calls a node on this computer.

use crate::limits::{MAX_HEAD_BYTES, MAX_RESPONSE_BYTES, TRANSFER_TIMEOUT};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

/// Why a call has no result.
#[derive(Debug)]
pub enum CallError {
    /// The node was not reached, or its answer makes no sense.
    Connection(String),
    /// The node answered with this error code and message.
    Refused { code: i32, message: String },
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Connection(reason) => write!(f, "the node cannot be used: {reason}"),
            CallError::Refused { code, message } => write!(f, "{message} (code {code})"),
        }
    }
}

impl std::error::Error for CallError {}

#[derive(Serialize)]
struct Call<'a, P> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: P,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct Response<T> {
    /// Absent after an error. A method may also have the result `null`.
    #[serde(default = "none", deserialize_with = "some")]
    result: Option<T>,
    error: Option<Refused>,
}

fn none<T>() -> Option<T> {
    None
}

fn some<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Refused {
    code: i32,
    message: String,
}

/// Calls `method` and reads its result as `T`.
pub fn call<T: DeserializeOwned>(
    node: SocketAddr,
    method: &str,
    params: impl Serialize,
) -> Result<T, CallError> {
    let body = serde_json::to_vec(&Call {
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
    });
    let body = body.map_err(|e| CallError::Connection(e.to_string()))?;
    let text = exchange(node, &body).map_err(|e| CallError::Connection(e.to_string()))?;
    let response: Response<T> = serde_json::from_slice(&text).map_err(|e| {
        CallError::Connection(format!("the answer is not what {method} returns: {e}"))
    })?;
    match (response.result, response.error) {
        (Some(result), None) => Ok(result),
        (None, Some(Refused { code, message })) => Err(CallError::Refused { code, message }),
        _ => Err(CallError::Connection("the answer has no result".into())),
    }
}

/// Sends the body of one request and returns the body of the response.
fn exchange(node: SocketAddr, body: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&node, TRANSFER_TIMEOUT)?;
    // Checking a full block takes the node a while, but not this long.
    stream.set_read_timeout(Some(4 * TRANSFER_TIMEOUT))?;
    stream.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let mut answer = Vec::new();
    let limit = (MAX_HEAD_BYTES + MAX_RESPONSE_BYTES) as u64;
    stream.take(limit).read_to_end(&mut answer)?;

    let failed = |reason: String| std::io::Error::other(reason);
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n");
    let body = answer.split_off(end.ok_or_else(|| failed("no HTTP response".into()))? + 4);
    let head = String::from_utf8_lossy(&answer);
    if head.starts_with("HTTP/1.1 200 ") {
        Ok(body)
    } else {
        let status = head.lines().next().unwrap_or_default();
        let reason = String::from_utf8_lossy(&body);
        Err(failed(format!("{status}: {reason}")))
    }
}
