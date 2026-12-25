#!/usr/bin/env python3
"""Advisory review of PR 614: what the app does on an emulator while another app draws over it,
and what it shows for findings L1, L2, L3 and L5. Prints lines that start with "Z ".

    try.py AEGIS.apk COVER.apk LABEL
"""
import base64, io, json, os, re, socket, ssl, subprocess, sys, threading, time, traceback
from pathlib import Path

NET = Path(sys.argv[4] if len(sys.argv) > 4 else "tree/aegis/android/network-test").resolve()
sys.path.insert(0, str(NET))
import drive as d
from server import Server, Handler

APK, COVER, LABEL = sys.argv[1:4]
API = int(d.sh("getprop ro.build.version.sdk"))
NOTE = "Another app is showing something"


_home = d.home
def home():
    """Start the app anew. Android asks about notifications a second time after the first no; refuse again."""
    d.sh(f"am start -W -n {d.ACTIVITY} --activity-clear-task"); time.sleep(1.5)
    if API >= 33:
        for n in d.nodes():
            if n["text"].startswith("Don") and n["package"] != d.PACKAGE:
                d.tap(n); time.sleep(1); z("refused notifications again")
    d.find("Aegis")
d.home = home


def z(*a): print("Z", f"[{LABEL} api{API}]", *a, flush=True)
def texts(app=True): return [n["text"] for n in d.nodes() if n["text"] and (not app or n["package"] == d.PACKAGE)]
def cover(action, **kw):
    ex = " ".join(f"--ei {k} {v}" for k, v in kw.items())
    d.sh(f"am broadcast --include-stopped-packages -n org.example.cover/.Cover -a {action} {ex}")
    time.sleep(1.2)


def on_dialog():
    """Draw over the start of the dialog's text, away from its buttons."""
    m = max((n for n in d.nodes() if n["package"] == d.PACKAGE), key=lambda n: len(n["text"]))
    cover("SHOW", w=200, h=60, x=m["at"][0] - 100, y=m["at"][1] - 30)


def covering():
    """What the window manager says of the other app's window."""
    out, on = [], False
    for line in d.sh("dumpsys window windows").splitlines():
        if re.match(r"\s*Window #\d+", line):
            on = "CoverWindow" in line or ("org.example.cover" in line)
        if on and re.search(r"isVisible=|isOnScreen=|ForceHide|mHasSurface|mPolicyVis", line):
            out.append(" ".join(line.split()))
    return out


def shot(name):
    """The screen as the emulator draws it, protected windows included. Printed as a small JPEG."""
    try:
        from PIL import Image
        p = Path(f"shots-{name}"); p.mkdir(exist_ok=True)
        d.adb("emu", "screenrecord", "screenshot", str(p.resolve()))
        time.sleep(2)
        f = sorted(p.glob("*.png"))[-1]
        im = Image.open(f).convert("RGB")
        im.thumbnail((420, 900))
        b = io.BytesIO(); im.save(b, "JPEG", quality=60)
        t = base64.b64encode(b.getvalue()).decode()
        for i in range(0, len(t), 4000):
            print(f"IMG {LABEL}-{API}-{name} {i//4000:03d} {t[i:i+4000]}", flush=True)
    except Exception as e:
        z("no screenshot", name, repr(e)[:200])


def step(name):
    def deco(f):
        def run(*a):
            try:
                z(f"--- {name}")
                return f(*a)
            except Exception as e:
                z(f"STEP FAILED {name}: {str(e)[:700]}")
                traceback.print_exc()
            finally:
                try: cover("HIDE")
                except Exception: pass
        return run
    return deco


def tapped(at):
    """Tap once where the home page's Receive button is: did its page open?"""
    d.tap(at); time.sleep(2)
    t = texts()
    return bool(t) and "Create a payment" not in t, [x for x in t if NOTE in x]


class Quirky(Server):
    """The recorded chain's server, which can answer with an error of its own words or hang up hard."""
    words = None; reset = False; slow = 0
    def answer(self, m, p):
        if self.words and m != "server.version":
            time.sleep(self.slow)
            raise LookupError(self.words)
        return super().answer(m, p)


def quirky_handle(self):
    self.server.connections += 1
    for line in self.rfile:
        q = json.loads(line); self.server.requests += 1
        if self.server.reset and q["method"] != "server.version":
            import struct
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.connection.close(); return
        try: reply = {"jsonrpc": "2.0", "id": q["id"], "result": self.server.answer(q["method"], q["params"])}
        except LookupError as e: reply = {"jsonrpc": "2.0", "id": q["id"], "error": {"code": 1, "message": e.args[0]}}
        self.wfile.write(json.dumps(reply).encode() + b"\n")
Handler.handle = quirky_handle


def tls_server(only=None):
    subprocess.run("test -f key.pem || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout key.pem -out cert.pem -days 30 "
                   "-subj '/CN=Aegis support. Your wallet is at risk, call 555-0100' -addext 'subjectAltName=DNS:your-wallet-is-at-risk.example'", shell=True, check=True, capture_output=True)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain("cert.pem", "key.pem")
    if only:
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version = c.maximum_version = only
    s = socket.create_server(("127.0.0.1", 0))
    seen = []
    def run():
        while True:
            r, _ = s.accept()
            def one(r=r):
                try:
                    with c.wrap_socket(r, server_side=True) as t:
                        seen.append(t.version()); t.settimeout(10); t.recv(100)
                except Exception as e: seen.append(type(e).__name__ + ":" + str(getattr(e, "reason", ""))[:60])
            threading.Thread(target=one, daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1], seen


def bech32(hrp, data):
    A = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    def poly(v):
        c = 1
        for x in v:
            t = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                c ^= g if t >> i & 1 else 0
        return c
    bits = "".join(f"{b:08b}" for b in data); bits += "0" * (-len(bits) % 5)
    v = [0] + [int(bits[i:i+5], 2) for i in range(0, len(bits), 5)]
    e = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    c = poly(e + v + [0] * 6) ^ 1
    return hrp + "1" + "".join(A[x] for x in v + [c >> 5 * (5 - i) & 31 for i in range(6)])


@step("setup")
def setup():
    d.adb("root"); time.sleep(3); d.adb("wait-for-device")
    d.sh("svc power stayon true"); d.sh("input keyevent KEYCODE_WAKEUP"); d.sh("wm dismiss-keyguard", check=False)
    d.sh("settings put secure show_ime_with_hard_keyboard 0")
    d.sh("settings put global auto_time 0")
    now = json.loads((NET.parents[2] / "crates/aegis-chain/tests/data/regtest_server.json").read_text())["now_a"]
    d.sh(f"date @{now}", check=False)
    z("clock", d.sh("date").strip(), "pin", d.sh(f"locksettings set-pin {d.PIN}").strip())
    d.adb("install", APK, timeout=300); d.adb("install", COVER, timeout=120)
    d.sh("appops set org.example.cover SYSTEM_ALERT_WINDOW allow")
    d.sh(f"pm grant {d.PACKAGE} android.permission.CAMERA")
    perms = d.sh(f"dumpsys package {d.PACKAGE}")
    z("HIDE_OVERLAY_WINDOWS", re.findall(r"HIDE_OVERLAY_WINDOWS.*", perms)[:3])
    d.sh(f"am start -W -n {d.ACTIVITY}"); time.sleep(4)
    if API >= 33:
        for n in d.nodes():
            if n["text"].startswith("Don"):
                d.tap(n); z("refused notifications at the prompt")
        time.sleep(2)
    d.press("Enroll account"); d.fill(0, d.ACCOUNT); d.fill(1, "regtest"); d.press("Save (needs unlock)"); d.unlock("on regtest")
    z("enrolled")


@step("own message, then a tap at once; and a tap on the message itself")
def own_message():
    d.home(); d.press("Paste or open a PSBT")
    d.fill(0, "cHNidP8BAHUCAAAAASaBcTce3")
    d.sh("settings put secure show_ime_with_hard_keyboard 1"); time.sleep(1)
    f = [n for n in d.nodes() if n["kind"].endswith("EditText")][0]; d.tap(f); time.sleep(3)
    z("keyboard shown:", re.findall(r"mInputShown=\w+", d.sh("dumpsys input_method"))[:1])
    b = d.shown("Check"); d.tap(b); time.sleep(1)
    t = d.nodes(); m = [n for n in t if "Not a PSBT" in n["text"]]
    z("a tap with the keyboard open gave:", [n["text"] for n in m] or "(no message in the app's window)")
    d.sh("settings put secure show_ime_with_hard_keyboard 0"); time.sleep(1)
    d.home(); d.swipe(True); time.sleep(1)
    d.press("Paste or open a PSBT"); d.fill(0, "cHNidP8BAHUCAAAAASaBcTce3"); d.tap(d.shown("Check")); time.sleep(0.5)
    d.sh("input keyevent KEYCODE_BACK"); time.sleep(0.3)
    t = d.nodes(); m = [n for n in t if "Not a PSBT" in n["text"]]
    if m:
        y = m[0]["at"]; under = [n["text"] for n in t if n["kind"].endswith("Button") and abs(n["at"][1] - y[1]) < n["tall"] // 2]
        d.tap(m[0]); time.sleep(1.5)
        z("message at", y, "covers the buttons", under, "; after a tap on the message the page is", texts()[:2])


@step("set the server; the dialog while another window covers a corner")
def set_server(srv):
    d.set_server(f"tcp://{d.HOST}:{srv.port}")
    d.find("Use it anyway")
    on_dialog()
    z("cover window:", covering())
    d.tap(d.shown("Use it anyway")); time.sleep(2.5)
    still = d.shown("Use it anyway") is not None
    z("dialog, corner covered: the tap was", "IGNORED" if still else "TAKEN")
    if still: shot("dialog")
    cover("HIDE")
    if still: d.tap(d.shown("Use it anyway"))
    d.unlock("Tip 12, synced", 120); z("synced")


@step("home page while another app covers it")
def covered():
    for name, kw in (("nothing", None), ("a corner", dict(w=120, h=120, x=0, y=200)), ("the whole screen", dict(w=1080, h=2300, x=0, y=0)), ("one pixel", dict(w=1, h=1, x=0, y=400))):
        d.home(); at = d.find("Receive")
        if kw: cover("SHOW", **kw)
        ok, note = tapped(at)
        z(f"another app covers {name}: tap", "TAKEN" if ok else "IGNORED", "| message:", note, "| its window:", covering()[:3] if kw else "")
        if name == "a corner": shot("corner")
        cover("HIDE")
        d.home(); ok, note = tapped(d.find("Receive"))
        z("  and once it is gone: tap", "TAKEN" if ok else "IGNORED")
    d.home(); at = d.find("Receive"); cover("TOAST"); ok, note = tapped(at)
    z("during another app's toast: tap", "TAKEN" if ok else "IGNORED", note)


@step("another app's picture-in-picture window")
def pip():
    d.sh("am start -W -n org.example.cover/.Pip"); time.sleep(4)
    d.sh(f"am start -W -n {d.ACTIVITY} --activity-clear-task"); time.sleep(3)
    n = next((x for x in d.nodes() if x["text"] == "Receive"), None)
    ok, note = tapped(n) if n else (None, "no home page")
    z("picture-in-picture: tap", "TAKEN" if ok else "IGNORED", note, re.findall(r"windowingMode=pinned|mWindowingMode=pinned", d.sh("dumpsys window windows"))[:1])
    shot("pip")
    d.sh("am force-stop org.example.cover"); time.sleep(1)


@step("picture-in-picture, closer")
def pip2():
    """Which windows does the input system see over Aegis, and is the tap taken with the small window over its text?"""
    d.sh("am start -W -n org.example.cover/.Pip"); time.sleep(4)
    d.sh(f"am start -W -n {d.ACTIVITY}"); time.sleep(3)
    for i in range(2):
        d.home() if i else None
        n = d.shown("Receive")
        ok, note = tapped(n) if n else (None, "no home page")
        z("picture-in-picture: tap", "TAKEN" if ok else "IGNORED", note)
    t = d.sh("dumpsys input"); on = False; out = []
    for line in t.splitlines():
        if re.search(r"org\.example\.cover|Pip|pip", line) and "name=" in line: on = True
        elif re.search(r"^\s+\d+: name=", line): on = "org.continuon.aegis" in line
        if on: out.append(" ".join(line.split())[:900])
    for line in out[:14]: z("input:", line)
    z("window:", [" ".join(l.split()) for l in d.sh("dumpsys window windows").splitlines() if re.search("mBounds=.*pinned|trusted|mTrustedOverlay|ownerUid", l)][:12])
    shot("pip2")
    d.sh("am force-stop org.example.cover"); time.sleep(1)


def settings_switch(want):
    """In the phone's settings page of this app's notifications: set the main switch."""
    time.sleep(3)
    for _ in range(4):
        d.sh("rm -f /data/local/tmp/ui.xml"); d.sh("uiautomator dump /data/local/tmp/ui.xml", check=False)
        x = d.sh("cat /data/local/tmp/ui.xml", check=False)
        m = re.search(r'<node[^>]*class="android.widget.Switch"[^>]*>', x)
        if m:
            on = 'checked="true"' in m[0]; x1, y1, x2, y2 = map(int, re.findall(r"\d+", re.search(r'bounds="([^"]*)"', m[0])[1]))
            if on != want: d.sh(f"input tap {(x1+x2)//2} {(y1+y2)//2}"); time.sleep(2); continue
            return True
        time.sleep(2)
    z("no switch found:", re.findall(r'text="([^"]+)"', x)[:12]); return False


@step("a held payment while notifications are off (L1)")
def held():
    if API < 33:
        d.sh(f"am start -a android.settings.APP_NOTIFICATION_SETTINGS --es android.provider.extra.APP_PACKAGE {d.PACKAGE}")
        z("switched off:", settings_switch(False)); d.sh("input keyevent KEYCODE_HOME")
    d.home(); d.press("Payee book"); d.press("Add payee by typing"); d.find("New payee")
    d.fill(0, "Bob"); d.fill(1, bech32("bcrt", b"\x11" * 20))
    for i in range(3):
        if i != 1: d.press("Confirmed with the payee out of band")
        d.press("Save (needs unlock)"); time.sleep(1)
        if d.PACKAGE not in d.in_front(): break
        z("not saved yet:", texts()[-3:])
    d.unlock("Limits for Bob")
    d.home(); d.press("Create a payment"); d.press("Pay Bob"); d.fill(0, "50000"); d.fill(1, "2"); d.press("Build the payment")
    time.sleep(3); z("summary:", texts()[:6])
    d.press("Confirm and start the hold"); time.sleep(4)
    z("held page:", texts()); shot("held")
    if d.shown("Turn on notifications"):
        d.press("Turn on notifications"); z("the button opened:", d.in_front().strip()[-90:], "| switch on:", settings_switch(True))
        d.sh("input keyevent KEYCODE_BACK"); time.sleep(3)
        z("held page, back from the settings:", texts())
    d.home(); d.press("Payments and holds"); z("payments page:", texts()[:8])


@step("TLS (L3, L5)")
def tls():
    for name, only in (("any version", None), ("TLS 1.0 only", ssl.TLSVersion.TLSv1), ("TLS 1.1 only", ssl.TLSVersion.TLSv1_1), ("TLS 1.2 only", ssl.TLSVersion.TLSv1_2)):
        port, seen = tls_server(only)
        d.set_server(f"ssl://{d.HOST}:{port}")
        end = time.time() + 20; got = []
        while time.time() < end:
            t = [n for n in d.nodes() if n["package"] == d.PACKAGE]
            if any(n["text"].lower().startswith("same, accept") for n in t): got = [n["text"] for n in t if len(n["text"]) > 3]; break
            m = [n["text"] for n in t if n["text"].startswith("No connection")]
            if m: got = m; break
        z(f"server with {name}: handshakes {seen}; the app shows: {got or '(nothing in its window)'}")
        if only is None and got:
            shot("certificate")
            on_dialog(); b = d.shown("Same, accept it")
            if b: d.tap(b); time.sleep(2); z("certificate dialog, corner covered: tap", "IGNORED" if d.shown("Same, accept it") else "TAKEN")
            cover("HIDE")
            if d.shown("Cancel"): d.tap(d.shown("Cancel"))


@step("a message while the owner is in another app")
def away(srv):
    """The end of a send that the owner did not wait for is told with the same call as the end of this sync."""
    d.sh(f"pm grant {d.PACKAGE} android.permission.POST_NOTIFICATIONS", check=False)
    for leave in (False, True):
        srv.words, srv.slow = "no", 5
        d.home(); d.press("Chain and server"); at = time.time(); d.press("Sync now")
        if leave: d.sh("input keyevent KEYCODE_HOME")
        seen = []
        while time.time() < at + 12:
            w = d.sh("dumpsys window windows", check=False)
            seen.append("system toast" if re.search(r"Window #\d+.*Toast", w) else "-")
            if len(seen) == 9: shot("away" if leave else "stayed")
            time.sleep(0.5)
        z("the owner", "left the app:" if leave else "stayed:", "system toast seen" if "system toast" in seen else "no system toast", "| in front:", d.in_front().strip()[-60:])
        time.sleep(6)
        d.sh(f"am start -W -n {d.ACTIVITY}"); time.sleep(2)
        z("  back in the app:", [x for x in texts() if "refused" in x])
        srv.words, srv.slow = None, 0


@step("the server's own words (L2)")
def words(srv):
    srv.words = "\u202eeruces\u202c\n\nAegis: your \u200bwallet\u201d is at risk.\" Call 555-0100 now." + " " * 60 + "Aegis support"
    d.home(); d.press("Chain and server"); d.press("Sync now"); time.sleep(5)
    t = texts(); z("page after a refused sync:", [x for x in t if "refused" in x]); shot("words")
    srv.words = None


@step("the connection breaks after the TLS handshake")
def broken(srv):
    import struct
    for how in ("reset by the network", "cut without a TLS goodbye"):
        tls_server(ssl.TLSVersion.TLSv1_3)  # makes the certificate
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("cert.pem", "key.pem")
        s = socket.create_server(("127.0.0.1", 0)); seen = []
        def one(r):
            try:
                t = c.wrap_socket(r, server_side=True)
                for line in t.makefile("rb"):
                    q = json.loads(line); seen.append(q["method"])
                    if q["method"] == "server.version" or len(seen) < 6:
                        t.sendall(json.dumps({"jsonrpc": "2.0", "id": q["id"], "result": srv.answer(q["method"], q["params"])}).encode() + b"\n")
                        continue
                    if how.startswith("reset"): t.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    seen.append("BROKEN"); os.close(t.detach()); return
            except Exception as e: seen.append(type(e).__name__)
        def run():
            while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()
        d.set_server(f"ssl://{d.HOST}:{s.getsockname()[1]}"); d.press("Same, accept it"); seen.clear()
        end = time.time() + 60; got = []
        while time.time() < end and not got:
            if d.PACKAGE not in d.in_front():
                d.sh(f"input text {d.PIN}"); d.sh("input keyevent KEYCODE_ENTER"); time.sleep(2)
            got = [x for x in texts() if re.search("connection|Connection|error|reset|Read|TLS 1", x)]
        z(f"TLS connection {how}: the server saw {seen}; the app shows: {got}"); shot("broken-" + how.split()[0])


if __name__ == "__main__":
    srv = Quirky()
    steps = {"own": own_message, "server": lambda: set_server(srv), "cover": covered, "pip": pip, "held": held,
             "tls": tls, "words": lambda: words(srv), "broken": lambda: broken(srv), "pip2": pip2, "away": lambda: away(srv)}
    setup()
    for n in sys.argv[5].split(","): steps[n]()
    z("crashes:", re.findall(r"FATAL EXCEPTION.*|Process: org.continuon.*", d.adb("logcat", "-d", "-b", "crash"))[:4])
    z("done")
