#!/usr/bin/env python3
"""Use the Aegis app on an emulator and count every packet it sends.

    drive.py SIGNED.apk OUT.json

The app under test is the release APK itself. A rule in the emulator's kernel
counts the packets of the app's user id: those to the test Electrum server in
one counter, those to any other address (the phone itself too) in another.
Android looks names up for an app in a system process, so those packets are not
the app's. Android charges them to the app in its data usage statistics, under
a tag of their own, and they are read from there. Nothing is
blocked, so the app behaves as on a phone.

1. Before a server is set, the app is opened, an account is enrolled and the
   screens are visited. No packet or name lookup at all may happen.
2. The owner sets the test server. The app must sync from it (or the run shows
   nothing), and the screens are visited again, a boot is announced and the app
   is left in the background. No packet may go anywhere else, and no name may
   be looked up (the test server is a number).
3. The alarms are tested: the owner tries another address on the server's port,
   another port, then another name. The second counter must move twice and the
   lookup statistics once, or the test could not have seen a leak.

Needs a disposable emulator with root (`adb root`); it sets the screen PIN.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from server import Server

PACKAGE = "org.continuon.aegis"
ACTIVITY = f"{PACKAGE}/{PACKAGE}.MainActivity"
PIN = "1234"
HOST = "10.0.2.2"  # this machine, as the emulator sees it
OTHER_HOST = "127.0.0.1"  # the phone itself, which refuses at once
# The recorded chain's wallet: the public BIP 84 example account.
ACCOUNT = ("wpkh([73c5da0a/84h/1h/0h]tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68Dsu"
           "D5MXjxi9EXx16rb9EnNsaF5KT99CinaJz)")
SCREENS = ["Create a payment", "Receive", "Exposed keys", "Payments and holds", "Refused payments", "Payee book", "Rules",
           "Chain and server", "Account details", "Backup check", "About these checks", "Paste or open a PSBT",
           "Scan payment from wallet"]
BACKGROUND_S = 60
DNS_TAG = "0xffffff82"  # Android's TrafficStats.TAG_SYSTEM_DNS


class Failed(Exception):
    pass


def adb(*args: str, timeout: int = 60, check: bool = True) -> str:
    r = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise Failed(f"adb {' '.join(args)}: {r.stdout}{r.stderr}")
    return r.stdout


def sh(command: str, **kw) -> str:
    return adb("shell", command, **kw)


def say(text: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)


# ------------------------------------------------------------ The screen


def nodes() -> list[dict]:
    """The visible views; empty while the screen is still moving."""
    sh("rm -f /data/local/tmp/ui.xml")
    sh("uiautomator dump /data/local/tmp/ui.xml", check=False)
    xml = sh("cat /data/local/tmp/ui.xml", check=False)
    if "<hierarchy" not in xml:
        return []
    out = []
    for n in ET.fromstring(xml[xml.index("<hierarchy"):]).iter("node"):
        x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", n.get("bounds")))
        out.append({"text": n.get("text", ""), "kind": n.get("class", ""), "package": n.get("package", ""),
                    "at": ((x1 + x2) // 2, (y1 + y2) // 2), "tall": y2 - y1})
    return out


def in_front() -> str:
    return next((line for line in sh("dumpsys window").splitlines() if "mCurrentFocus" in line), "")


def tap(node: dict) -> None:
    sh(f"input tap {node['at'][0]} {node['at'][1]}")


def swipe(up: bool) -> None:
    a, b = (1500, 700) if up else (700, 1500)
    sh(f"input swipe 540 {a} 540 {b} 400")


def shown(text: str, whole: bool = True) -> dict | None:
    for n in nodes():
        if (n["text"].lower() == text.lower()) if whole else (text in n["text"]):
            return n
    return None


def find(text: str, whole: bool = True, seconds: int = 40) -> dict:
    """Wait for a view, scrolling down and then up to reach it."""
    end, turn = time.time() + seconds, 0
    while time.time() < end:
        n = shown(text, whole)
        if n and n["tall"] > 5:
            return n
        turn += 1
        if turn % 8:
            swipe(up=turn % 8 < 5)
    raise Failed(f"not on the screen: {text!r}. There: {[n['text'] for n in nodes() if n['text']]}")


def press(text: str) -> None:
    tap(find(text))
    time.sleep(1)


def fill(index: int, text: str) -> None:
    """Type into the page's index-th text field and check what arrived."""
    for _ in range(3):
        fields = [n for n in nodes() if n["kind"].endswith("EditText")]
        if len(fields) > index:
            tap(fields[index])
            sh("input keyevent KEYCODE_MOVE_END")
            sh("input keyevent " + " ".join(["KEYCODE_DEL"] * 250))
            for i in range(0, len(text), 40):
                sh("input text '" + text[i:i + 40] + "'")
            time.sleep(1)
            if shown(text):
                return
        time.sleep(1)
    raise Failed(f"could not type {text!r}")


def unlock(until: str, seconds: int = 90) -> None:
    """Type the PIN at the system's prompt until the app shows [until]."""
    end = time.time() + seconds
    while time.time() < end:
        if shown(until, whole=False):
            return
        if PACKAGE not in in_front():
            sh("input keyevent " + " ".join(["KEYCODE_DEL"] * 8))
            sh(f"input text {PIN}")
            sh("input keyevent KEYCODE_ENTER")
        time.sleep(3)
    raise Failed(f"not unlocked, still no {until!r}: {in_front()} {[n['text'] for n in nodes() if n['text']]}")


def home() -> None:
    """The app's first screen, from a new activity."""
    sh(f"am start -W -n {ACTIVITY} --activity-clear-task")
    find("Aegis")


def check_screens() -> None:
    """The home page must have no button that this test does not press."""
    home()
    found: set[str] = set()
    for _ in range(12):
        found |= {n["text"] for n in nodes() if n["kind"].endswith("Button") and n["package"] == PACKAGE and n["text"]}
        swipe(up=True)
    known = {s.lower() for s in SCREENS}
    if new := sorted(t for t in found if t.lower() not in known):
        raise Failed(f"the home page has buttons that this test does not visit: {new}")
    if len(found) != len(known):
        raise Failed(f"the home page shows only {sorted(found)}")


def hides_overlays() -> None:
    """Android lists the windows that hide what other apps draw on the screen; the app must be one of them."""
    home()
    _, _, listed = sh("dumpsys window windows").partition("Hiding System Alert Windows:")
    if re.search(rf"^\s*#\d+ Window.*{re.escape(ACTIVITY)}", listed.split("\n\n")[0], re.M):
        return
    raise Failed(f"the app does not hide what other apps draw over it: {listed[:300]!r}")


def visit(counter: "Counter") -> list[str]:
    """Open every screen of the home page; the ones that opened."""
    seen = []
    for name in SCREENS:
        home()
        press(name)
        time.sleep(3)
        if not any(n["package"] == PACKAGE for n in nodes()) and PACKAGE not in in_front():
            raise Failed(f"{name}: the app is gone: {in_front()}")
        if name == "Receive":
            press("Show a new address")
            time.sleep(3)
        if name == "Paste or open a PSBT":
            fill(0, "cHNidP8BAHUCAAAAASaBcTce3")
            for _ in range(5):  # the answer stays for a few seconds only
                press("Check")
                if shown("Not a PSBT", whole=False):
                    break
            else:
                raise Failed("the app showed no message about a broken PSBT")
        seen.append(name)
        counter.lookups()
        say(f"visited {name}")
    return seen


# ------------------------------------------------------------ The counters


class Counter:
    """Counts the packets of one user id, IPv4 and IPv6, without blocking any."""

    def __init__(self, uid: int, port: int):
        self.uid = uid
        self.asked: set[str] = set()
        for t in ("iptables", "ip6tables"):
            sh(f"{t} -w -N aegis")
            if t == "iptables":
                sh(f"{t} -w -A aegis -d {HOST} -p tcp --dport {port} -j RETURN")
            sh(f"{t} -w -A aegis -j RETURN")
            sh(f"{t} -w -I OUTPUT 1 -m owner --uid-owner {uid} -j aegis")

    def lookups(self) -> str:
        """Whether the app has looked up a name yet: "none" or "seen".

        The resolver tags its sockets with the user id that asked and TAG_SYSTEM_DNS."""
        now = sh("dumpsys netstats --tag")  # the kernel's maps, not yet collected
        sh("dumpsys netstats --poll")
        for line in (now + sh("dumpsys netstats --tag")).splitlines():
            if (re.search(rf"\buid={self.uid} .*\btag={DNS_TAG}\b", line)
                    or re.search(rf"\b{DNS_TAG} {self.uid} \d", line)):
                self.asked.add(line.strip())
        return "seen" if self.asked else "none"

    def read(self) -> tuple[int, int]:
        """(packets to the test server, packets to anywhere else)."""
        v4 = [int(m) for m in re.findall(r"^\s*(\d+)\s+\d+\s+RETURN", sh("iptables -w -L aegis -v -x -n"), re.M)]
        v6 = [int(m) for m in re.findall(r"^\s*(\d+)\s+\d+\s+RETURN", sh("ip6tables -w -L aegis -v -x -n"), re.M)]
        if len(v4) != 2 or len(v6) != 1:
            raise Failed("the packet counters are gone")
        for t in ("iptables", "ip6tables"):
            if "-j aegis" not in sh(f"{t} -w -S OUTPUT").splitlines()[1]:
                raise Failed(f"another {t} rule now comes before the counters")
        return v4[0], v4[1] + v6[0]


def set_server(address: str) -> None:
    home()
    press("Chain and server")
    time.sleep(1)
    press("Set a server" if shown("Set a server") else "Change the server")
    find("Electrum server")
    fill(0, address)
    press("Connect and save (needs unlock)")


# ------------------------------------------------------------ The run


def run(apk: Path) -> dict:
    steps = []
    adb("root")
    time.sleep(3)
    adb("wait-for-device")
    if sh("id -u").strip() != "0":
        raise Failed("the emulator gives no root, so nothing can be counted")
    sh("svc power stayon true")
    sh("input keyevent KEYCODE_WAKEUP")
    sh("wm dismiss-keyguard", check=False)
    sh("settings put secure show_ime_with_hard_keyboard 0")
    if "set to" not in sh(f"locksettings set-pin {PIN}").lower():
        raise Failed("cannot set the test PIN")
    adb("install", "-t", str(apk), timeout=300)
    installed = sh(f"pm path {PACKAGE}").strip().removeprefix("package:")
    if sh(f"sha256sum {installed}").split()[0] != hashlib.sha256(apk.read_bytes()).hexdigest():
        raise Failed("the installed app is not the given file")
    uid = int(re.search(r"(?:userId|appId)=(\d+)", sh(f"dumpsys package {PACKAGE}"))[1])
    for p in ("POST_NOTIFICATIONS", "CAMERA"):
        sh(f"pm grant {PACKAGE} android.permission.{p}")
    server = Server()
    counter = Counter(uid, server.port)
    say(f"user id {uid}, test server on port {server.port}")

    home()
    press("Enroll account")
    fill(0, ACCOUNT)
    fill(1, "regtest")
    press("Save (needs unlock)")
    unlock("on regtest")
    check_screens()
    hides_overlays()
    screens = visit(counter)
    to_server, elsewhere = counter.read()
    steps.append({"step": "no server set", "screens": screens, "to_server": to_server, "elsewhere": elsewhere,
                  "name_lookups": counter.lookups()})
    say(f"no server set: {steps[-1]}")
    if to_server or elsewhere or counter.asked:
        raise Failed(f"packets left before a server was set: {steps[-1]} {counter.asked}")

    set_server(f"tcp://{HOST}:{server.port}")
    press("Use it anyway")
    tip = len(server.state["headers"]) - 1
    unlock(f"Tip {tip}, synced", 120)
    screens = visit(counter)
    sh(f"am broadcast -a android.intent.action.BOOT_COMPLETED -n {PACKAGE}/.HoldReceiver")
    sh("input keyevent KEYCODE_HOME")
    time.sleep(BACKGROUND_S)
    to_server, elsewhere = counter.read()
    steps.append({"step": "server set", "screens": screens, "to_server": to_server, "elsewhere": elsewhere,
                  "name_lookups": counter.lookups(), "requests": server.requests})
    say(f"server set: {steps[-1]}")
    if not to_server or not server.requests:
        raise Failed("the app never used the test server, so this run shows nothing")
    if elsewhere or counter.asked:
        raise Failed(f"the app contacted more than the owner's server: {steps[-1]} {counter.asked}")

    # An allow rule that lost its address, or its port, would miss one of these.
    moved = []
    for address in (f"tcp://{OTHER_HOST}:{server.port}", f"tcp://{HOST}:{server.port - 1}"):
        time.sleep(5)
        before = now = counter.read()[1]
        set_server(address)
        end = time.time() + 60
        while time.time() < end and now == before:
            time.sleep(3)
            now = counter.read()[1]
        moved.append(now - before)
    set_server("ssl://alarm-test.invalid:50002")
    end = time.time() + 60
    while time.time() < end and counter.lookups() == "none":
        time.sleep(3)
    steps.append({"step": "alarm test", "other_address": moved[0], "other_port": moved[1], "name_lookups": counter.lookups()})
    say(f"alarm test: {steps[-1]}")
    if not all(moved):
        raise Failed("the counters did not see a connection to another address or port, so they prove nothing")
    if not counter.asked:
        print("\n".join(x for x in sh("dumpsys netstats --tag").splitlines() if str(counter.uid) in x or DNS_TAG in x or "Map" in x))
        raise Failed("the statistics did not show a name lookup, so their silence proves nothing")
    return {"steps": steps}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    apk, out = Path(argv[0]), Path(argv[1])
    r = {"check": "network", "apk_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(), "passed": False, "open": {},
         "accepted": {}, "notes": []}
    try:
        r |= run(apk)
        r["passed"] = True
        r["notes"] = [f"{s['step']}: " + ", ".join(f"{k.replace('_', ' ')} {len(v) if isinstance(v, list) else v}"
                                                    for k, v in s.items() if k != "step") for s in r["steps"]]
    except (Failed, subprocess.TimeoutExpired) as e:
        r["open"] = {"network run": str(e)}
        say(f"FAILED: {e}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(r, indent=2) + "\n")
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
