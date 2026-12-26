//! JNI exports for `org.continuon.aegis.Native`, written by hand with the
//! `jni` crate (UniFFI's MPL-2.0 licence is outside deny.toml).
//!
//! Every export catches panics and returns an error value instead of
//! unwinding into the JVM. Handles are boxed Rust objects passed as `long`;
//! the Kotlin wrappers free each one exactly once. Strings cross as JSON;
//! PSBT and transaction bytes cross as `byte[]`, and times as [`JavaTime`].

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use aegis_qr::bbqr::{self, Encoding, FileType};
use aegis_qr::ur::UrEncoder;
use aegis_qr::{Payload, Progress, Scanner};
use jni::objects::{JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use serde_json::{json, Value};

use crate::app::{parse_setting, App, Sink};
use crate::sync::{broadcast, sync, Link, Plan, Settings};
use crate::trezor::Trezor;
use aegis_check::address::Network;
use crate::codec::{self, chain_parse, hex, method_parse, network_parse};
use crate::java_time::JavaTime;

fn guard<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// A Java string argument (null reads as empty). A failed conversion leaves
/// a pending Java exception, which is cleared so later JNI calls stay legal,
/// and is reported as an error rather than read as an empty string.
fn jstr(env: &mut JNIEnv, s: &JString) -> Result<String, String> {
    if s.is_null() {
        return Ok(String::new());
    }
    env.get_string(s).map(Into::into).map_err(|e| failed(env, e))
}

/// A Java byte-array argument (`None` only for a real null), as [`jstr`].
fn jbytes(env: &mut JNIEnv, b: &JByteArray) -> Result<Option<Vec<u8>>, String> {
    if b.is_null() {
        return Ok(None);
    }
    env.convert_byte_array(b).map(Some).map_err(|e| failed(env, e))
}

fn failed(env: &mut JNIEnv, e: jni::errors::Error) -> String {
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
    }
    format!("argument not readable: {e}")
}

/// Unwrap an argument or return its error as the export's JSON result, by
/// default `{"result": "error"}`; pass a shape for exports that answer in
/// another one (the scanner's `{"state": "error"}`).
macro_rules! take {
    ($env:ident, $e:expr) => {
        take!($env, $e, err)
    };
    ($env:ident, $e:expr, $shape:expr) => {
        match $e {
            Ok(v) => v,
            Err(m) => return out(&mut $env, &$shape(m)),
        }
    };
}

fn out(env: &mut JNIEnv, v: &Value) -> jstring {
    out_text(env, &v.to_string())
}

fn out_text(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn err(e: impl std::fmt::Display) -> Value {
    json!({"result": "error", "error": e.to_string()})
}

fn hold(e: impl std::fmt::Display) -> Value {
    json!({"decision": "HOLD", "findings": [e.to_string()]})
}

/// The phone clock. A negative one was never set; nothing may be decided by it.
fn clock(now: JavaTime) -> Result<u64, &'static str> {
    now.seconds().ok_or("The phone clock is not set.")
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
    let frame = take!(env, jstr(&mut env, &frame), |m: String| json!({"state": "error", "error": m}));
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
    let Ok(Some(b)) = jbytes(&mut env, &psbt) else { return 0 };
    guard(0, || {
        if b.is_empty() || max_fragment_len < 10 {
            return 0;
        }
        let Ok(max) = usize::try_from(max_fragment_len) else { return 0 };
        // 0 (no encoder) when the PSBT is over the transport limit.
        match UrEncoder::psbt(&b, max) {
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
    // Answers are always a JSON array; an unreadable argument gives no frames.
    let b = take!(env, jbytes(&mut env, &data), |_: String| json!([])).unwrap_or_default();
    let v = guard(json!([]), || {
        let t = if is_psbt != 0 { FileType::Psbt } else { FileType::Transaction };
        json!(bbqr::split(&b, t, Encoding::Hex, usize::try_from(max_chars).unwrap_or(0).max(2)).unwrap_or_default())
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
            &[JValue::Object(&c), JValue::Bool(changed.into()), JValue::Object(&l)],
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
    if h == 0 {
        return out(env, &err("app closed"));
    }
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
    uptime: JavaTime,
) -> jlong {
    // A document that cannot be read is not a fresh install: fail closed.
    let (c, l) = match (jbytes(&mut env, &config), jbytes(&mut env, &ledger)) {
        (Ok(c), Ok(l)) => (c, l),
        (Err(e), _) | (_, Err(e)) => {
            *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = e;
            return 0;
        }
    };
    // Not 0: a lower reading than the saved one means a restart, so the time
    // since the phone started would count twice.
    let Some(uptime) = uptime.seconds() else {
        *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = "The phone's running time is not known.".into();
        return 0;
    };
    guard(0, || match App::open_at(c.as_deref(), l.as_deref(), uptime) {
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

/// The seconds since the phone started, before anything else is asked of the app.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appTick(_: JNIEnv, _: JClass, h: jlong, uptime: JavaTime) -> jboolean {
    guard(0, || {
        let Some(uptime) = uptime.seconds().filter(|_| h != 0) else {
            return 0;
        };
        // SAFETY: `h` is a live handle from `appOpen`; the Mutex serializes access.
        let m = unsafe { &*(h as *const Mutex<App>) };
        m.lock().unwrap_or_else(|p| p.into_inner()).tick(uptime);
        1
    })
}

/// Save the running timer while something waits.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appSaveTimer<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
) -> jstring {
    with_app(&mut env, h, |a, env| a.save_timer(&mut JniSink { env, obj: &sink }))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appView<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    now: JavaTime,
    mtp: JavaTime,
) -> jstring {
    // Without a set clock no loosening is in force yet. The owner still sees the
    // payments on hold, and can cancel them.
    let (now, mtp) = (now.seconds().unwrap_or(0), mtp.seconds().unwrap_or(0));
    with_app(&mut env, h, |a, _| a.view(now, mtp))
}

/// The network of a new account. The screens refuse mainnet too, and sync has no
/// mainnet header rules.
fn enroll_network(s: &str) -> Result<Network, String> {
    match network_parse(s)? {
        Network::Mainnet => Err("This build is for test networks only.".into()),
        n => Ok(n),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appEnroll<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    descriptor: JString<'l>,
    network: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let d = take!(env, jstr(&mut env, &descriptor));
    let n = take!(env, jstr(&mut env, &network));
    with_app(&mut env, h, |a, env| match enroll_network(&n) {
        Ok(n) => a.enroll(&mut JniSink { env, obj: &sink }, &d, n, now),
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
    now: JavaTime,
    intended: JString<'l>,
) -> jstring {
    let now = take!(env, clock(now), hold);
    let p = take!(env, jbytes(&mut env, &psbt)).unwrap_or_default();
    let c = take!(env, jstr(&mut env, &chain));
    let i = take!(env, jstr(&mut env, &intended));
    with_app(&mut env, h, |a, _| {
        match a.chain(&c, now) {
            Ok(c) => a.check_as(&p, &c, now, &i),
            Err(e) => hold(e),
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
    now: JavaTime,
    intended: JString<'l>,
    shown: JString<'l>,
) -> jstring {
    let now = take!(env, clock(now));
    let p = take!(env, jbytes(&mut env, &psbt)).unwrap_or_default();
    let c = take!(env, jstr(&mut env, &chain));
    let i = take!(env, jstr(&mut env, &intended));
    let d = take!(env, jstr(&mut env, &shown));
    if d != "MATCH" && d != "WAIT" {
        return out(&mut env, &err("Confirm needs the MATCH or WAIT decision the summary showed."));
    }
    with_app(&mut env, h, |a, env| match a.chain(&c, now) {
        Ok(c) => a.confirm_as(&mut JniSink { env, obj: &sink }, &p, &c, now, &i, &d),
        Err(e) => err(e),
    })
}

/// The summary of a payment on hold, read again before its release (§5.6).
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appReview<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    txid: JString<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now), hold);
    let t = take!(env, jstr(&mut env, &txid));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, _| match a.chain(&c, now) {
        Ok(c) => a.review(&t, &c, now),
        Err(e) => hold(e),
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
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let t = take!(env, jstr(&mut env, &txid));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, env| match a.chain(&c, now) {
        Ok(c) => a.release(&mut JniSink { env, obj: &sink }, &t, &c, now),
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
    now: JavaTime,
) -> jstring {
    let t = take!(env, jstr(&mut env, &txid));
    // Reads no clock, so an unset one never stops a cancel.
    with_app(&mut env, h, |a, env| a.cancel(&mut JniSink { env, obj: &sink }, &t, now.seconds().unwrap_or(0)))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appCheckSigned<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    returned: JByteArray<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now), hold);
    let t = take!(env, jstr(&mut env, &txid));
    let r = take!(env, jbytes(&mut env, &returned)).unwrap_or_default();
    let c = take!(env, jstr(&mut env, &chain));
    // Without usable chain data the result says that nothing was compared.
    with_app(&mut env, h, |a, env| {
        let c = a.chain(&c, now).ok();
        a.check_signed(&mut JniSink { env, obj: &sink }, &t, &r, c.as_ref(), now)
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appRedisplay<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let t = take!(env, jstr(&mut env, &txid));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, env| match a.chain(&c, now) {
        Ok(c) => a.redisplay(&mut JniSink { env, obj: &sink }, &t, &c, now),
        Err(e) => err(e),
    })
}

/// Record a just-imported chain snapshot's spends in the ledger (no unlock).
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appObserve<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, env| match a.chain(&c, now) {
        Ok(c) => a.observe_chain(&mut JniSink { env, obj: &sink }, &c, now),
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
    cooling_off: JavaTime,
    now: JavaTime,
    chain: JString<'l>,
) -> jstring {
    let now = take!(env, clock(now));
    let cooling_off = take!(env, cooling_off.seconds().ok_or("The cooling-off time is not valid."));
    let raw = take!(env, jstr(&mut env, &chain));
    let n = take!(env, jstr(&mut env, &name));
    let ad = take!(env, jstr(&mut env, &address));
    let m = take!(env, jstr(&mut env, &method));
    with_app(&mut env, h, |a, env| {
        let (mtp, used) = match a.chain(&raw, now) {
            Ok(c) => (c.chain.mtp, c.highest_used),
            Err(e) => return err(e),
        };
        match method_parse(&m) {
            Ok(m) => a.add_payee(
                &mut JniSink { env, obj: &sink },
                &n,
                &ad,
                m,
                cooling_off,
                now,
                mtp,
                used,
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
    now: JavaTime,
) -> jstring {
    let n = take!(env, jstr(&mut env, &name));
    // Reads no clock.
    with_app(&mut env, h, |a, env| a.remove_payee(&mut JniSink { env, obj: &sink }, &n, now.seconds().unwrap_or(0)))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appSetRule<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    setting: JString<'l>,
    now: JavaTime,
    chain: JString<'l>,
    dated: jboolean,
) -> jstring {
    let now = take!(env, clock(now));
    let raw = take!(env, jstr(&mut env, &chain));
    let s = take!(env, jstr(&mut env, &setting));
    with_app(&mut env, h, |a, env| {
        let mtp = rule_mtp(a, &raw, now);
        match parse_setting(&s) {
            // `dated`: the snapshot is recent enough to date a loosening (§3.1).
            Ok(s) if dated == 0 && a.loosens(&s, now, mtp) => {
                err("Loosening a rule needs a chain sync from the last hour. Sync the chain, then try again.")
            }
            Ok(s) => a.set_rule(&mut JniSink { env, obj: &sink }, s, now, mtp),
            Err(e) => err(e),
        }
    })
}

/// The snapshot's median time past, which with the phone clock says which
/// loosenings have taken effect. Without a usable snapshot none has, so that
/// tightening a rule never waits for a sync.
fn rule_mtp(a: &App, chain: &str, now: u64) -> u64 {
    a.chain(chain, now).map_or(0, |c| c.chain.mtp)
}

/// Whether `appSetRule` would loosen a rule, so that the app syncs first.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appLoosens<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    setting: JString<'l>,
    now: JavaTime,
    chain: JString<'l>,
) -> jboolean {
    let raw = jstr(&mut env, &chain).unwrap_or_default();
    let s = jstr(&mut env, &setting).unwrap_or_default();
    if h == 0 {
        return 0;
    }
    // Without a set clock, ask for a sync. `appSetRule` then says what is wrong.
    let Some(now) = now.seconds() else { return 1 };
    guard(0, || {
        // SAFETY: `h` is a live handle from `appOpen`; the Mutex serializes access.
        let m = unsafe { &*(h as *const Mutex<App>) };
        let app = m.lock().unwrap_or_else(|p| p.into_inner());
        let mtp = rule_mtp(&app, &raw, now);
        parse_setting(&s).is_ok_and(|s| app.loosens(&s, now, mtp)).into()
    })
}

/// The Receive screen's address (§4.4). Each call may use up an address, so
/// call it only when the owner asks. `chain` is empty before the first sync.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appReceive<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, env| match a.receive_chain(&c, now) {
        Ok(c) => a.receive(&mut JniSink { env, obj: &sink }, c.as_ref(), now),
        Err(e) => err(e),
    })
}

/// Feed one frame of the account to enroll (§4.1). Answers in the scanner's
/// shape, see [`App::enroll_frame`]. Nothing is stored.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appEnrollFrame<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    frame: JString<'l>,
) -> jstring {
    let f = take!(env, jstr(&mut env, &frame), |m: String| json!({"state": "error", "error": m}));
    with_app(&mut env, h, |a, _| a.enroll_frame(&f))
}

/// The coins behind already public keys (§4.6). Changes nothing.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appExposure<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, _| match a.chain(&c, now) {
        Ok(c) => a.exposure(&c, now),
        Err(e) => err(e),
    })
}

/// Find the payee of a scanned payment request (§3.5). Changes nothing.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appPayRequest<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    text: JString<'l>,
) -> jstring {
    let t = take!(env, jstr(&mut env, &text));
    with_app(&mut env, h, |a, _| a.pay_request(&t))
}

/// Build an unsigned payment on the phone (§3.5). Changes nothing.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appBuild<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    request: JString<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let r = take!(env, jstr(&mut env, &request));
    let c = take!(env, jstr(&mut env, &chain));
    with_app(&mut env, h, |a, _| match a.chain(&c, now) {
        Ok(c) => a.build(&r, &c, now),
        Err(e) => err(e),
    })
}

/// Drop a half-finished scan of an account (§4.1, §4.5).
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appBackupReset<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
) -> jstring {
    with_app(&mut env, h, |a, _| {
        a.backup_reset();
        json!({"result": "ok"})
    })
}

/// Feed one frame of the spare signer's account to the backup check (§4.5).
/// Answers in the scanner's shape, see [`App::backup_frame`].
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appBackupFrame<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    sink: JObject<'l>,
    frame: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now), |m: &str| json!({"state": "error", "error": m}));
    let f = take!(env, jstr(&mut env, &frame), |m: String| json!({"state": "error", "error": m}));
    with_app(&mut env, h, |a, env| a.backup_frame(&mut JniSink { env, obj: &sink }, &f, now))
}

/// The recovery card's text (§4.5).
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appRecoveryCard<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
) -> jstring {
    with_app(&mut env, h, |a, _| a.recovery_card())
}

/// The account, network and window the next sync must cover, as opaque JSON
/// for [`Java_org_continuon_aegis_Native_chainSync`], under `"plan"`, and the
/// tag its snapshots carry, under `"account"`.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_appSyncPlan<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
) -> jstring {
    with_app(&mut env, h, |a, _| match a.sync_plan() {
        Ok(p) => json!({"result": "ok", "plan": p.to_json(), "account": codec::account_tag(&p.enroll)}),
        Err(e) => err(e),
    })
}

/// The Kotlin `Native.Link`: `byte[] read(int max)`, `boolean write(byte[])`
/// and `boolean save(byte[] store)`.
struct JniLink<'a, 'l> {
    env: &'a mut JNIEnv<'l>,
    obj: &'a JObject<'l>,
}

impl JniLink<'_, '_> {
    fn send(&mut self, method: &str, b: &[u8]) -> bool {
        let env = &mut *self.env;
        let Ok(a) = env.byte_array_from_slice(b) else {
            let _ = env.exception_clear();
            return false;
        };
        let r = env.call_method(self.obj, method, "([B)Z", &[JValue::Object(&a)]);
        let _ = env.delete_local_ref(a);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return false;
        }
        r.and_then(|v| v.z()).unwrap_or(false)
    }
}

impl Link for JniLink<'_, '_> {
    fn read(&mut self, max: usize) -> Option<Vec<u8>> {
        let env = &mut *self.env;
        let max = jint::try_from(max).unwrap_or(jint::MAX).min(1 << 16);
        let r = env.call_method(self.obj, "read", "(I)[B", &[JValue::Int(max)]);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return None;
        }
        let a = JByteArray::from(r.and_then(|v| v.l()).ok()?);
        if a.is_null() {
            return None;
        }
        let b = env.convert_byte_array(&a).ok();
        let _ = env.delete_local_ref(a);
        b
    }

    fn write(&mut self, b: &[u8]) -> bool {
        self.send("write", b)
    }

    fn save(&mut self, store: &[u8]) -> bool {
        self.send("save", store)
    }
}

/// One Electrum sync over `link`, on the calling (background) thread. It
/// touches no app handle, so payments stay usable while it runs. See
/// [`crate::sync::sync`] for the arguments and the result.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_chainSync<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    plan: JString<'l>,
    settings: JString<'l>,
    store: JByteArray<'l>,
    now: JavaTime,
    link: JObject<'l>,
) -> jstring {
    let p = take!(env, jstr(&mut env, &plan));
    let s = take!(env, jstr(&mut env, &settings));
    let b = take!(env, jbytes(&mut env, &store));
    let v = guard(PANIC.to_string(), || {
        match (Plan::parse(&p), Settings::parse(&s), clock(now)) {
            (Ok(p), Ok(s), Ok(now)) => sync(&mut JniLink { env: &mut env, obj: &link }, &p, &s, b.as_deref(), now),
            (Err(e), ..) | (_, Err(e), _) => err(e).to_string(),
            (.., Err(e)) => err(e).to_string(),
        }
    });
    out_text(&mut env, &v)
}

/// Send a signed transaction over `link`, on the calling (background) thread.
/// See [`crate::sync::broadcast`].
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_chainBroadcast<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    plan: JString<'l>,
    settings: JString<'l>,
    tx: JByteArray<'l>,
    link: JObject<'l>,
) -> jstring {
    let p = take!(env, jstr(&mut env, &plan));
    let s = take!(env, jstr(&mut env, &settings));
    let t = take!(env, jbytes(&mut env, &tx)).unwrap_or_default();
    let v = guard(err(PANIC), || match (Plan::parse(&p), Settings::parse(&s)) {
        (Ok(p), Ok(s)) => broadcast(&mut JniLink { env: &mut env, obj: &link }, &p, &s, &t),
        (Err(e), _) | (_, Err(e)) => err(e),
    });
    out(&mut env, &v)
}

// ---------------------------------------------------------------- Trezor on USB (§3.4)

/// Run one call on a session's handle. Every call answers with a step, see
/// [`crate::trezor`].
fn with_trezor(env: &mut JNIEnv, h: jlong, f: impl FnOnce(&mut Trezor) -> Value) -> jstring {
    if h == 0 {
        return out(env, &err("Trezor session closed"));
    }
    let r = guard(None, || {
        // SAFETY: `h` is a live handle from `trezorNew`; the Mutex serializes access.
        let m = unsafe { &*(h as *const Mutex<Trezor>) };
        let mut t = m.lock().unwrap_or_else(|p| p.into_inner());
        Some(f(&mut t))
    });
    match r {
        Some(v) => out(env, &v),
        None => panic_out(env),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorNew(_: JNIEnv, _: JClass) -> jlong {
    guard(0, || Box::into_raw(Box::new(Mutex::new(Trezor::new()))) as jlong)
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorFree(_: JNIEnv, _: JClass, h: jlong) {
    if h != 0 {
        // SAFETY: `h` came from `trezorNew` and the Kotlin wrapper frees it once.
        drop(unsafe { Box::from_raw(h as *mut Mutex<Trezor>) });
    }
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorEnroll<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    network: JString<'l>,
    kind: JString<'l>,
    account: jint,
) -> jstring {
    let n = take!(env, jstr(&mut env, &network));
    let k = take!(env, jstr(&mut env, &kind));
    with_trezor(&mut env, h, |t| match (enroll_network(&n), u32::try_from(account)) {
        (Ok(n), Ok(a)) => t.enroll(n, &k, a),
        (Err(e), _) => err(e),
        (_, Err(_)) => err("The account number is not valid."),
    })
}

/// Sign the released payment `txid`. Like `appRedisplay`, this checks it again
/// and may record what the chain shows.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorSign<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    app: jlong,
    sink: JObject<'l>,
    txid: JString<'l>,
    chain: JString<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    let t = take!(env, jstr(&mut env, &txid));
    let c = take!(env, jstr(&mut env, &chain));
    if h == 0 {
        return out(&mut env, &err("Trezor session closed"));
    }
    with_app(&mut env, app, |a, env| match a.chain(&c, now) {
        Ok(c) => {
            // SAFETY: `h` is a live handle from `trezorNew`; the Mutex serializes access.
            let m = unsafe { &*(h as *const Mutex<Trezor>) };
            let mut s = m.lock().unwrap_or_else(|p| p.into_inner());
            s.sign(a, &mut JniSink { env, obj: &sink }, &t, &c, now)
        }
        Err(e) => err(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorReceive<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    packet: JByteArray<'l>,
) -> jstring {
    let p = take!(env, jbytes(&mut env, &packet)).unwrap_or_default();
    with_trezor(&mut env, h, |t| t.receive(&p))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorAddressOnScreen(mut env: JNIEnv, _: JClass, h: jlong) -> jstring {
    with_trezor(&mut env, h, Trezor::address_on_screen)
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorScreensMatched(
    mut env: JNIEnv,
    _: JClass,
    h: jlong,
    yes: jboolean,
) -> jstring {
    with_trezor(&mut env, h, |t| t.screens_matched(yes != 0))
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorCancel(mut env: JNIEnv, _: JClass, h: jlong) -> jstring {
    with_trezor(&mut env, h, Trezor::cancel)
}

#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorDisconnected(mut env: JNIEnv, _: JClass, h: jlong) -> jstring {
    with_trezor(&mut env, h, Trezor::disconnected)
}

/// Store the account a finished enrollment confirmed. `app` is the handle from
/// `appOpen`; the write needs the owner's authentication.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_trezorSave<'l>(
    mut env: JNIEnv<'l>,
    _: JClass<'l>,
    h: jlong,
    app: jlong,
    sink: JObject<'l>,
    now: JavaTime,
) -> jstring {
    let now = take!(env, clock(now));
    if h == 0 {
        return out(&mut env, &err("Trezor session closed"));
    }
    with_app(&mut env, app, |a, env| {
        // SAFETY: as in `with_trezor`.
        let m = unsafe { &*(h as *const Mutex<Trezor>) };
        let mut t = m.lock().unwrap_or_else(|p| p.into_inner());
        t.save(a, &mut JniSink { env, obj: &sink }, now)
    })
}

/// A debug recovery import must parse under exactly the same schema as a
/// normal payment. As elsewhere in this build the chain source is trusted.
#[no_mangle]
pub extern "system" fn Java_org_continuon_aegis_Native_freshChain(
    mut env: JNIEnv,
    _: JClass,
    chain: JString,
    now: JavaTime,
) -> jboolean {
    guard(0, || {
        let Some(now) = now.seconds() else {
            return 0;
        };
        let Ok(c) = jstr(&mut env, &chain).and_then(|t| chain_parse(&t).map_err(|e| e.to_string())) else {
            return 0;
        };
        let synced = c.chain.synced_at;
        (c.chain.mtp > 0 && c.chain.mtp <= synced && synced <= now && now - synced <= 3600).into()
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
