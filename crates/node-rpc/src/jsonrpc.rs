//! JSON-RPC 2.0 without a transport: one call or a batch in, one response out.
//!
//! It is stricter than the standard. Every call needs an `id`, parameters have names, and unknown
//! or repeated fields are errors.

use crate::limits::{MAX_BATCH_CALLS, MAX_ID_CHARS, MAX_RESPONSE_BYTES};
use serde::de::{Deserialize, DeserializeSeed, Deserializer, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::fmt;

/// An error that the caller gets. The codes are part of the interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RpcError {
    pub code: i32,
    pub message: Cow<'static, str>,
}

impl RpcError {
    pub const PARSE: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const UNKNOWN_METHOD: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    /// A fault of this node, never a verdict on what the caller sent.
    pub const INTERNAL: i32 = -32603;
    pub const RESPONSE_TOO_LARGE: i32 = -32001;
    pub const TRANSACTION_REFUSED: i32 = -32002;

    pub fn new(code: i32, message: impl Into<Cow<'static, str>>) -> Self {
        RpcError {
            code,
            message: message.into(),
        }
    }
}

/// The methods behind the server.
pub trait Service: Sync {
    /// Runs one call and returns its result as JSON.
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError>;
}

/// The parameters of a call, not parsed yet.
#[derive(Debug, Clone, Copy)]
pub struct Params<'a>(&'a str);

impl<'a> Params<'a> {
    /// Reads them as `T`, which should refuse unknown fields.
    pub fn read<T: Deserialize<'a>>(self) -> Result<T, RpcError> {
        serde_json::from_str(self.0)
            .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))
    }
}

/// Writes a method's result.
pub fn result<T: Serialize>(value: &T) -> Result<Box<RawValue>, RpcError> {
    serde_json::value::to_raw_value(value)
        .map_err(|e| RpcError::new(RpcError::INTERNAL, e.to_string()))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Call<'a> {
    #[serde(borrow)]
    jsonrpc: Cow<'a, str>,
    id: Id,
    #[serde(borrow)]
    method: Cow<'a, str>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
}

#[derive(Clone, serde::Deserialize, Serialize)]
#[serde(untagged)]
enum Id {
    Number(u64),
    Text(String),
}

#[derive(Serialize)]
struct Response<'a> {
    jsonrpc: &'static str,
    id: Option<Id>,
    #[serde(flatten)]
    outcome: Outcome<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Outcome<'a> {
    Result(&'a RawValue),
    Error(&'a RpcError),
}

/// Answers the body of a request. The answer has at most [`MAX_RESPONSE_BYTES`].
pub fn handle(service: &dyn Service, body: &[u8]) -> Vec<u8> {
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    let calls = std::str::from_utf8(body)
        .map_err(|e| e.to_string())
        .and_then(|body| match first {
            Some(b'[') => batch(body),
            _ => serde_json::from_str(body)
                .map(|call| (vec![call], false))
                .map_err(|e| e.to_string()),
        });
    let (calls, more) = match calls {
        Ok(calls) => calls,
        Err(e) => return failure(RpcError::PARSE, e),
    };
    if more {
        let message = format!("a batch has at most {MAX_BATCH_CALLS} calls");
        return failure(RpcError::INVALID_REQUEST, message);
    }
    if first != Some(&b'[') {
        // `calls` has exactly one element here.
        return calls.first().map_or_else(Vec::new, |call| {
            answer(service, call.get(), MAX_RESPONSE_BYTES)
        });
    }
    if calls.is_empty() {
        return failure(RpcError::INVALID_REQUEST, "the batch is empty".to_owned());
    }
    // Each call may use what is left after one short error for each call that follows it.
    let mut out = vec![b'['];
    for (i, call) in calls.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        let reserved = (calls.len() - i) * MAX_ERROR_BYTES;
        let room = MAX_RESPONSE_BYTES.saturating_sub(out.len() + reserved);
        out.extend(answer(service, call.get(), room.max(MAX_ERROR_BYTES)));
    }
    out.push(b']');
    out
}

/// More than the length of any answer with an error: the id and the message have 164 characters
/// together, and JSON writes one of them with 6 bytes at most.
const MAX_ERROR_BYTES: usize = 1100;

/// Characters of an error message.
const MAX_MESSAGE_CHARS: usize = 100;

fn failure(code: i32, message: String) -> Vec<u8> {
    write(None, Outcome::Error(&short(RpcError::new(code, message))))
}

/// Cuts a message that may quote what the caller sent.
fn short(error: RpcError) -> RpcError {
    let message: String = error.message.chars().take(MAX_MESSAGE_CHARS).collect();
    RpcError::new(error.code, message)
}

fn write(id: Option<Id>, outcome: Outcome<'_>) -> Vec<u8> {
    let response = Response {
        jsonrpc: "2.0",
        id,
        outcome,
    };
    // Writing these types to memory cannot fail.
    serde_json::to_vec(&response).unwrap_or_default()
}

fn answer(service: &dyn Service, call: &str, room: usize) -> Vec<u8> {
    let invalid = |message: String| failure(RpcError::INVALID_REQUEST, message);
    // serde would also read a list of the values in the right order.
    if !call.starts_with('{') {
        return invalid("a call must be an object".to_owned());
    }
    let call: Call<'_> = match serde_json::from_str(call) {
        Ok(call) => call,
        Err(e) => return invalid(e.to_string()),
    };
    if call.jsonrpc != "2.0" {
        return invalid("jsonrpc must be \"2.0\"".to_owned());
    }
    if matches!(&call.id, Id::Text(id) if id.chars().count() > MAX_ID_CHARS) {
        return invalid(format!("an id has at most {MAX_ID_CHARS} characters"));
    }
    let params = Params(call.params.map_or("{}", RawValue::get));
    if !params.0.starts_with('{') {
        let error = RpcError::new(RpcError::INVALID_PARAMS, "the parameters must have names");
        return write(Some(call.id), Outcome::Error(&error));
    }
    let too_large = RpcError::new(
        RpcError::RESPONSE_TOO_LARGE,
        "this result does not fit into the response any more",
    );
    match service.call(&call.method, params) {
        Ok(result) => {
            let answer = write(Some(call.id.clone()), Outcome::Result(&result));
            if answer.len() <= room {
                answer
            } else {
                write(Some(call.id), Outcome::Error(&too_large))
            }
        }
        Err(e) => write(Some(call.id), Outcome::Error(&short(e))),
    }
}

type Batch<'a> = (Vec<&'a RawValue>, bool);

/// Splits a batch into its calls without parsing them. It keeps at most [`MAX_BATCH_CALLS`] and
/// says whether there were more.
fn batch(body: &str) -> Result<Batch<'_>, String> {
    struct Calls;

    impl<'de> Visitor<'de> for Calls {
        type Value = Batch<'de>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of calls")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Batch<'de>, A::Error> {
            let mut calls = Vec::new();
            while calls.len() < MAX_BATCH_CALLS {
                match seq.next_element()? {
                    Some(call) => calls.push(call),
                    None => return Ok((calls, false)),
                }
            }
            let mut more = false;
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                more = true;
            }
            Ok((calls, more))
        }
    }

    impl<'de> DeserializeSeed<'de> for Calls {
        type Value = Batch<'de>;

        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Batch<'de>, D::Error> {
            d.deserialize_seq(self)
        }
    }

    let mut json = serde_json::Deserializer::from_str(body);
    let calls = Calls.deserialize(&mut json).map_err(|e| e.to_string())?;
    json.end().map_err(|e| e.to_string())?;
    Ok(calls)
}
