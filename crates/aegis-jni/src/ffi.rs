//! JNI exports for `org.continuon.aegis.Native`, written by hand with the
//! `jni` crate (UniFFI's MPL-2.0 licence is outside deny.toml).
//!
//! Every export catches panics and returns an error value instead of
//! unwinding into the JVM. Handles are boxed Rust objects passed as `long`;
//! the Kotlin wrappers free each one exactly once. Strings cross as JSON;
//! PSBT and transaction bytes cross as `byte[]`.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use aegis_qr::bbqr::{self, Encoding, FileType};
use aegis_qr::ur::UrEncoder;
use aegis_qr::{Payload, Progress, Scanner};
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use serde_json::{json, Value};

use crate::app::{parse_intended, parse_setting, App, Sink};
use crate::codec::{self, chain_parse, hex, method_parse, network_parse};

fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn jbytes(env: &mut JNIEnv, b: &JByteArray) -> Option<Vec<u8>> {
    if b.is_null() {
        return None;
    }
    env.convert_byte_array(b).ok()
}

fn out(env: &mut JNIEnv, v: &Value) -> jstring {
    env.new_string(v.to_string())
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn err(e: impl std::fmt::Display) -> Value {
    json!({"result": "error", "error": e.to_string()})
}

const PANIC: &str = r#"{"result":"error","error":"internal error"}"#;

fn panic_out(env: &mut JNIEnv) -> jstring {
    env.new_string(PANIC)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

// ---------------------------------------------------------------- Scanner

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_scannerNew(_: JNIEnv, _: JClass) -> jlong {
    guard(0, || Box::into_raw(Box::new(Scanner::new())) as jlong)
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_scannerFree(_: JNIEnv, _: JClass, h: jlong) {
    if h != 0 {
        // SAFETY: `h` came from `scannerNew` and the Kotlin wrapper frees it once.
        drop(unsafe { Box::from_raw(h as *mut Scanner) });
    }
}

/// Feed one QR frame. Returns `{"state": "incomplete", "received", "expected"}`,
/// `{"state": "complete", "kind": "psbt"|"transaction", "hex"}` or
/// `{"state": "error", "error"}` (the scan keeps its progress).
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_scannerReceive<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    frame: JString<'l>,
) -> jstring {
    let frame = jstr(&mut env, &frame);
    if h == 0 {
        return out(&mut env, &json!({"state": "error", "error": "scanner closed"}));
    }
    let r = guard(None, || {
        // SAFETY: `h` is a live handle from `scannerNew`; the wrapper serializes calls.
        let s = unsafe { &mut *(h as *mut Scanner) };
        Some(match s.receive(&frame) {
            Ok(Progress::Incomplete { received, expected }) => {
                json!({"state": "incomplete", "received": received, "expected": expected})
            }
            Ok(Progress::Complete(p)) => json!({
                "state": "complete",
                "kind": match p { Payload::Psbt(_) => "psbt", Payload::Transaction(_) => "transaction" },
                "hex": hex(p.bytes()),
            }),
            Err(e) => json!({"state": "error", "error": format!("{e:?}")}),
        })
    });
    // A panic still answers in the scanner's own shape, so the camera loop
    // shows "Frame refused" instead of failing on a missing "state".
    let v = r.unwrap_or_else(|| json!({"state": "error", "error": "internal error"}));
    out(&mut env, &v)
}

// ---------------------------------------------------------------- QR display

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_urEncoderNew<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    psbt: JByteArray<'l>,
    max_fragment_len: jint,
) -> jlong {
    let Some(b) = jbytes(&mut env, &psbt) else { return 0 };
    guard(0, || {
        if b.is_empty() || max_fragment_len < 10 {
            return 0;
        }
        // 0 (no encoder) when the PSBT is over the transport limit.
        match UrEncoder::psbt(&b, max_fragment_len as usize) {
            Ok(e) => Box::into_raw(Box::new(e)) as jlong,
            Err(_) => 0,
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_urEncoderFree(_: JNIEnv, _: JClass, h: jlong) {
    if h != 0 {
        // SAFETY: `h` came from `urEncoderNew` and the Kotlin wrapper frees it once.
        drop(unsafe { Box::from_raw(h as *mut UrEncoder) });
    }
}

/// The next animated frame, upper case for QR alphanumeric mode.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_urEncoderNext<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
) -> jstring {
    if h == 0 {
        return panic_out(&mut env);
    }
    // SAFETY: `h` is a live handle from `urEncoderNew`.
    let r = guard(None, || Some(unsafe { &mut *(h as *mut UrEncoder) }.next_part_qr()));
    match r {
        Some(s) => env
            .new_string(s)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        None => panic_out(&mut env),
    }
}

/// BBQr frames (hex, for Coldcard Q) as a JSON array, or `[]` if it cannot split.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_bbqrFrames<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    data: JByteArray<'l>,
    is_psbt: jboolean,
    max_chars: jint,
) -> jstring {
    let b = jbytes(&mut env, &data).unwrap_or_default();
    let v = guard(json!([]), || {
        let t = if is_psbt != 0 { FileType::Psbt } else { FileType::Transaction };
        json!(bbqr::split(&b, t, Encoding::Hex, max_chars.max(2) as usize).unwrap_or_default())
    });
    out(&mut env, &v)
}

// ---------------------------------------------------------------- App

/// The Kotlin `Native.Sink`: `boolean write(byte[] config, boolean configChanged, byte[] ledger)`.
struct JniSink<'a, 'l> {
    env: &'a mut JNIEnv<'l>,
    obj: &'a JObject<'l>,
}

impl Sink for JniSink<'_, '_> {
    fn write(&mut self, config: &[u8], changed: bool, ledger: &[u8]) -> Result<(), String> {
        let env = &mut *self.env;
        let c = env.byte_array_from_slice(config).map_err(|e| e.to_string())?;
        let l = env.byte_array_from_slice(ledger).map_err(|e| e.to_string())?;
        let r = env.call_method(
            self.obj,
            "write",
            "([BZ[B)Z",
            &[JValue::Object(&c), JValue::Bool(changed as u8), JValue::Object(&l)],
        );
        let _ = env.delete_local_ref(c);
        let _ = env.delete_local_ref(l);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return Err("the store threw".into());
        }
        match r.and_then(|v| v.z()) {
            Ok(true) => Ok(()),
            Ok(false) => Err("the store refused the write".into()),
            Err(e) => Err(e.to_string()),
        }
    }
}

fn with_app<'l>(
    env: &mut JNIEnv<'l>,
    h: jlong,
    f: impl FnOnce(&mut App, &mut JNIEnv<'l>) -> Value,
) -> jstring {
    let r = guard(None, || {
        // SAFETY: `h` is a live handle from `appOpen`; the Mutex serializes access.
        let m = unsafe { &*(h as *const Mutex<App>) };
        let mut app = m.lock().unwrap_or_else(|p| p.into_inner());
        Some(f(&mut app, env))
    });
    match r {
        Some(v) => out(env, &v),
        None => panic_out(env),
    }
}

/// Open from the decrypted, signature-checked documents (either may be null
/// for a fresh install). Returns a handle, or 0 with the reason in
/// `Native.lastError()`.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appOpen<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    config: JByteArray<'l>,
    ledger: JByteArray<'l>,
) -> jlong {
    let c = jbytes(&mut env, &config);
    let l = jbytes(&mut env, &ledger);
    guard(0, || match App::open(c.as_deref(), l.as_deref()) {
        Ok(app) => Box::into_raw(Box::new(Mutex::new(app))) as jlong,
        Err(e) => {
            *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = e;
            0
        }
    })
}

static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_lastError<'l>(
    env: JNIEnv<'l>,
    _: JClass<'l>,
) -> jstring {
    let e = LAST_ERROR.lock().map(|e| e.clone()).unwrap_or_default();
    env.new_string(e)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appFree(_: JNIEnv, _: JClass, h: jlong) {
    if h != 0 {
        // SAFETY: `h` came from `appOpen` and the Kotlin wrapper frees it once.
        drop(unsafe { Box::from_raw(h as *mut Mutex<App>) });
    }
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appView<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    now: jlong,
) -> jstring {
    with_app(&mut env, h, |a, _| a.view(now as u64))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appEnroll<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    descriptor: JString<'l>,
    network: JString<'l>,
    now: jlong,
) -> jstring {
    let d = jstr(&mut env, &descriptor);
    let n = jstr(&mut env, &network);
    with_app(&mut env, h, |a, env| match network_parse(&n) {
        Ok(n) => a.enroll(&mut JniSink { env, obj: &sink }, &d, n, now as u64),
        Err(e) => err(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appCheck<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    psbt: JByteArray<'l>,
    chain: JString<'l>,
    now: jlong,
    intended: JString<'l>,
) -> jstring {
    let p = jbytes(&mut env, &psbt).unwrap_or_default();
    let c = jstr(&mut env, &chain);
    let i = jstr(&mut env, &intended);
    with_app(&mut env, h, |a, _| {
        match (chain_parse(&c), parse_intended(&i)) {
            (Ok(c), Ok(i)) => a.check(&p, &c, now as u64, i),
            (Err(e), _) | (_, Err(e)) => json!({"decision": "HOLD", "findings": [e]}),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appConfirm<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    psbt: JByteArray<'l>,
    chain: JString<'l>,
    now: jlong,
    intended: JString<'l>,
) -> jstring {
    let p = jbytes(&mut env, &psbt).unwrap_or_default();
    let c = jstr(&mut env, &chain);
    let i = jstr(&mut env, &intended);
    with_app(&mut env, h, |a, env| match (chain_parse(&c), parse_intended(&i)) {
        (Ok(c), Ok(i)) => a.confirm(&mut JniSink { env, obj: &sink }, &p, &c, now as u64, i),
        (Err(e), _) | (_, Err(e)) => err(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appRelease<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    chain: JString<'l>,
    now: jlong,
) -> jstring {
    let t = jstr(&mut env, &txid);
    let c = jstr(&mut env, &chain);
    with_app(&mut env, h, |a, env| match chain_parse(&c) {
        Ok(c) => a.release(&mut JniSink { env, obj: &sink }, &t, &c, now as u64),
        Err(e) => err(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appCancel<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    now: jlong,
) -> jstring {
    let t = jstr(&mut env, &txid);
    with_app(&mut env, h, |a, env| a.cancel(&mut JniSink { env, obj: &sink }, &t, now as u64))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appCheckSigned<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    txid: JString<'l>,
    returned: JByteArray<'l>,
) -> jstring {
    let t = jstr(&mut env, &txid);
    let r = jbytes(&mut env, &returned).unwrap_or_default();
    with_app(&mut env, h, |a, _| a.check_signed(&t, &r))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appRedisplay<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    chain: JString<'l>,
    now: jlong,
) -> jstring {
    let t = jstr(&mut env, &txid);
    let c = jstr(&mut env, &chain);
    with_app(&mut env, h, |a, env| match chain_parse(&c) {
        Ok(c) => a.redisplay(&mut JniSink { env, obj: &sink }, &t, &c, now as u64),
        Err(e) => err(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appAddPayee<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    name: JString<'l>,
    address: JString<'l>,
    method: JString<'l>,
    cooling_off: jlong,
    now: jlong,
    chain: JString<'l>,
) -> jstring {
    let raw = jstr(&mut env, &chain);
    let n = jstr(&mut env, &name);
    let ad = jstr(&mut env, &address);
    let m = jstr(&mut env, &method);
    with_app(&mut env, h, |a, env| {
        let mtp = match chain_parse(&raw) {
            Ok(c) => c.chain.mtp,
            Err(e) => return err(e),
        };
        match method_parse(&m) {
            Ok(m) => a.add_payee(
                &mut JniSink { env, obj: &sink },
                &n,
                &ad,
                m,
                cooling_off.max(0) as u64,
                now as u64,
                mtp,
            ),
            Err(e) => err(e),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appRemovePayee<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    name: JString<'l>,
    now: jlong,
) -> jstring {
    let n = jstr(&mut env, &name);
    with_app(&mut env, h, |a, env| a.remove_payee(&mut JniSink { env, obj: &sink }, &n, now as u64))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appSetRule<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    setting: JString<'l>,
    now: jlong,
    chain: JString<'l>,
) -> jstring {
    let raw = jstr(&mut env, &chain);
    let s = jstr(&mut env, &setting);
    with_app(&mut env, h, |a, env| {
        let mtp = match chain_parse(&raw) {
            Ok(c) => c.chain.mtp,
            Err(e) => return err(e),
        };
        match parse_setting(&s) {
            Ok(s) => a.set_rule(&mut JniSink { env, obj: &sink }, s, now as u64, mtp),
            Err(e) => err(e),
        }
    })
}

/// A debug recovery import must parse under exactly the same schema as a
/// normal payment. As elsewhere in this build the chain source is trusted.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_freshChain(
    mut env: JNIEnv,
    _: JClass,
    chain: JString,
    now: jlong,
) -> jboolean {
    guard(0, || {
        let Ok(now) = u64::try_from(now) else {
            return 0;
        };
        let Ok(c) = chain_parse(&jstr(&mut env, &chain)) else {
            return 0;
        };
        let synced = c.chain.synced_at;
        (c.chain.mtp > 0 && c.chain.mtp <= synced && synced <= now && now - synced <= 3600)
            as jboolean
    })
}

/// Test hook for the app's instrumentation: decode a hex string.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_selfTest<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
) -> jstring {
    let ok = codec::unhex("70736274ff").ok() == Some(b"psbt\xff".to_vec());
    out(&mut env, &json!({"ok": ok, "version": env!("CARGO_PKG_VERSION")}))
}
