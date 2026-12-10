#!/usr/bin/env python3
"""
Aruba AP batch provisioner.

Watches one or more switch ports via LLDP, logs into each AP that appears
(admin / serial number), and walks it through:

    1..N  upgrade-image <url>      (one step per firmware image, in order)
    N+1   change the admin password (configure terminal / mgmt-user admin ...)
    N+2   convert-aos-ap cap <controller-ip>

Every step survives reboots: the AP keeps its IP (DHCP is pinned per MAC), so
the worker waits for SSH to go down and come back, logs in again (trying both
the serial and the new password), verifies the step took, and carries on.

Run:  python app.py            then open http://127.0.0.1:8080
"""
import argparse
import csv
import io
import json
import os
import re
import socket
import threading
import time
import traceback
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

import paramiko

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
LOGS = os.path.join(DATA, "logs")
SETTINGS_FILE = os.path.join(DATA, "settings.json")
STATE_FILE = os.path.join(DATA, "state.json")
SERIALS_FILE = os.path.join(DATA, "serials.json")
STATIC = os.path.join(BASE, "static")

DEFAULT_SETTINGS = {
    # switch
    "switch_host": "",
    "switch_protocol": "telnet",
    "switch_ssh_port": 23,
    "switch_user": "",
    "switch_pre_commands": "no page\nterminal length 0",
    "lldp_command": "show lldp neighbors detail",
    "switch_ports": "",
    "poll_interval": 15,
    "serial_regex": r"(?i)serial(?:[ _-]?(?:number|num|no\.?|#))?\s*[:=]?\s*([A-Z0-9]{8,14})",
    # AP
    "ap_user": "admin",
    "ap_ssh_port": 22,
    "images": [{"url": "", "version": ""}, {"url": "", "version": ""}],
    "upgrade_command": "upgrade-image {url}",
    "password_commands": "configure terminal\nhash-mgmt-user admin password cleartext {password}\nend\ncommit apply",
    "controller_ip": "",
    "convert_command": "convert-aos-ap cap {controller}",
    "wait_after_convert": True,
    "convert_busy_wait": 1800,
    # swarm avoidance / recovery
    "password_required": False,
    "self_join_wait": 600,
    "one_instant_at_a_time": True,
    "detect_unplug": True,
    "power_status_command": "show power inline",
    "auto_power_cycle": True,
    "stuck_after": 600,
    "power_off_seconds": 10,
    "power_off_commands": "configure terminal\ninterface {port}\npower inline never\nend",
    "power_on_commands": "configure terminal\ninterface {port}\npower inline auto\nend",
    # timing (seconds)
    "upgrade_cmd_timeout": 1200,
    "down_timeout": 900,
    "up_timeout": 1800,
    "settle_after_password": 45,
    "boot_grace": 15,
    "max_attempts": 3,
}
OLD_PASSWORD_COMMANDS = (
    "configure terminal\nmgmt-user admin {password}\nend\ncommit apply",
    "configure terminal\nhash-mgmt-user admin password cleartext {password} usertype admin\nend\ncommit apply",
)
SECRET_KEYS = ("switch_password", "new_password")
ACTIVE = ("working", "waiting", "rebooting", "queued")

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b[=>]")
MORE = re.compile(r"(--\s*More\s*--|<--- More --->|Press any key to continue|-- MORE --)", re.I)
CONFIRM = re.compile(r"(\(y/n\)|\[y/n\]|\(yes/no\)|\[yes/no\]|continue\s*\?)[^\n]{0,20}$", re.I)
PROMPT = re.compile(r"^[\w\-.:/()@\[\]~ ]{1,80}[#>$]$")
DEFAULT_PW_WARN = re.compile(r"change (the )?default password", re.I)
BUSY = re.compile(r"(in process|in progress|busy|try again later|not convert now|please wait)", re.I)
REFUSED = re.compile(r"(could not|cannot|can't|not allowed|not supported|aborted)", re.I)
ERRORS = re.compile(
    r"(error|fail|invalid|not found|unable|refused|denied|incorrect|unknown command|"
    r"unrecognized|bad (url|image)|please use '|type do not match|(?:^|\n)\s*% )", re.I)
IPV4 = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")
MAC_ANY = re.compile(
    r"([0-9a-f]{2}(?:[:\- ][0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|\b[0-9a-f]{12}\b)", re.I)


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def norm_mac(s):
    h = re.sub(r"[^0-9a-fA-F]", "", s or "").lower()
    if len(h) != 12:
        return ""
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def version_from_url(url):
    m = re.search(r"_(\d+\.\d+\.\d+\.\d+)_\d+", url) or re.search(r"(\d+\.\d+\.\d+\.\d+)", url)
    return m.group(1) if m else ""


def usable_ip(ip):
    """False for addresses an AP shows while it has no DHCP lease yet."""
    return bool(ip) and ip != "0.0.0.0" and not ip.startswith("169.254.")


def tcp_ok(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


class AuthFailed(Exception):
    pass


class StepError(Exception):
    pass


class Aborted(Exception):
    pass


class NoRetry(Exception):
    """A step that must not be repeated automatically."""


# --------------------------------------------------------------------------- SSH
NEWPW = re.compile(r"(new|confirm|re-?enter|retype|verify|again)[^\n]{0,30}password[^\n]{0,15}[:>]\s*$", re.I)
OLDPW = re.compile(r"(old|current|existing)[^\n]{0,20}password[^\n]{0,15}[:>]\s*$", re.I)


class Shell:
    """Interactive CLI session (Aruba AP / switch CLIs need a real shell)."""

    def __init__(self, host, port, user, password, timeout=20, new_password=None):
        self.host = host
        self.password, self.new_password, self.changed_pw = password, new_password, False
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.t = paramiko.Transport(sock)
        self.t.banner_timeout = 30
        self.t.start_client(timeout=timeout)

        def kbd(title, instr, prompts):
            # Some firmware forces a password change during login.
            out = []
            for text, _echo in prompts:
                if new_password and NEWPW.search(text.strip() + ":"):
                    out.append(new_password)
                    self.changed_pw = True
                else:
                    out.append(password)
            return out

        try:
            try:
                self.t.auth_password(user, password)
            except paramiko.BadAuthenticationType as e:
                if "keyboard-interactive" not in e.allowed_types:
                    raise AuthFailed(str(e))
                self.t.auth_interactive(user, kbd)
            except paramiko.AuthenticationException:
                try:
                    self.t.auth_interactive(user, kbd)
                except Exception:
                    raise AuthFailed("bad password")
        except AuthFailed:
            self.t.close()
            raise
        except paramiko.AuthenticationException as e:
            self.t.close()
            raise AuthFailed(str(e))
        if not self.t.is_authenticated():
            self.t.close()
            raise AuthFailed("not authenticated")
        self.ch = self.t.open_session()
        self.ch.get_pty(width=511, height=1000)
        self.ch.invoke_shell()
        self.ch.settimeout(0.0)
        self.wait_prompt(60)

    def _send(self, text):
        self.ch.send(text)

    def _closed(self):
        return self.ch.closed or self.ch.eof_received or not self.t.is_active()

    def _read(self):
        try:
            if self.ch.recv_ready():
                return self.ch.recv(65535).decode("utf-8", "replace")
        except (OSError, socket.timeout, EOFError):
            pass
        return ""

    @staticmethod
    def _at_prompt(clean):
        last = clean.rstrip(" ").rsplit("\n", 1)[-1].strip()
        return bool(PROMPT.match(last))

    def wait_prompt(self, timeout):
        buf, start, last, nudged, answered = "", time.time(), time.time(), False, 0
        while time.time() - start < timeout:
            d = self._read()
            if d:
                buf += d
                last = time.time()
                clean = ANSI.sub("", buf)
                if MORE.search(clean[-60:]):
                    self._send(" ")
                continue
            clean = ANSI.sub("", buf).replace("\r", "")
            if self._closed():
                raise StepError("session closed during login; AP printed: " + self._tail(clean))
            if time.time() - last > 0.5:
                if self._at_prompt(clean):
                    return
                tail = clean[-200:]
                pw_prompt = getattr(self, "new_password", None) and answered < 4
                if pw_prompt and OLDPW.search(tail):
                    self._send(self.password + "\n")
                    answered, buf, last = answered + 1, "", time.time()
                    continue
                if pw_prompt and NEWPW.search(tail):
                    # AP forces a password change on first login: give it the new password.
                    self._send(self.new_password + "\n")
                    self.changed_pw = True
                    answered, buf, last = answered + 1, "", time.time()
                    continue
            if not nudged and time.time() - start > 5:
                self._send("\n")
                nudged = True
            time.sleep(0.05)
        raise StepError("no CLI prompt after login; AP printed: " + self._tail(ANSI.sub("", buf).replace("\r", "")))

    @staticmethod
    def _tail(clean):
        t = " | ".join(ln.strip() for ln in clean.strip().splitlines() if ln.strip())
        return repr(t[-300:]) if t else "(nothing)"

    def run(self, cmd, timeout=60):
        """Send one command. Returns (output, closed). Pages and answers y/n prompts."""
        self._send(cmd + "\n")
        buf, start, last, answered_at = "", time.time(), time.time(), -1
        while True:
            d = self._read()
            if d:
                buf += d
                last = time.time()
                clean = ANSI.sub("", buf).replace("\r", "")
                if MORE.search(clean[-60:]):
                    self._send(" ")
                elif CONFIRM.search(clean[-160:]) and len(clean) > answered_at:
                    word = "yes" if re.search(r"yes/no", clean[-160:], re.I) else "y"
                    self._send(word + "\n")
                    answered_at = len(clean) + 1
                continue
            clean = ANSI.sub("", buf).replace("\r", "")
            if self._closed():
                return self._strip(clean, cmd), True
            if time.time() - last > 0.4 and "\n" in clean and self._at_prompt(clean):
                return self._strip(clean, cmd), False
            if time.time() - start > timeout:
                return self._strip(clean, cmd) + "\n[timed out waiting for prompt]", False
            time.sleep(0.05)

    @staticmethod
    def _strip(clean, cmd):
        lines = clean.split("\n")
        if lines and cmd.strip() and cmd.strip()[:20] in lines[0]:
            lines = lines[1:]
        if lines and PROMPT.match(lines[-1].strip()):
            lines = lines[:-1]
        return "\n".join(lines).strip()

    def close(self):
        try:
            self.ch.close()
        except Exception:
            pass
        try:
            self.t.close()
        except Exception:
            pass


IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3
LOGIN_USER = re.compile(r"(user\s*name|username|login|user)\s*:\s*$", re.I)
LOGIN_PASS = re.compile(r"password\s*:\s*$", re.I)
LOGIN_BAD = re.compile(r"(incorrect|invalid|fail|denied|bad password|authentication error)", re.I)


class TelnetShell(Shell):
    """Same interface as Shell, over plain telnet (Python 3.13+ has no telnetlib)."""

    def __init__(self, host, port, user, password, timeout=20, new_password=None):
        self.host = host
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.sock.setblocking(False)
        self._eof = False
        self._pending = b""
        self._login(user, password, timeout)
        self.wait_prompt(30)

    def _send(self, text):
        try:
            data = text.replace(chr(13) + chr(10), chr(10)).replace(chr(10), chr(13) + chr(10))
            self.sock.sendall(data.encode('utf-8', 'replace'))
        except OSError:
            self._eof = True

    def _closed(self):
        return self._eof

    def _negotiate(self, cmd, opt):
        if cmd == WILL:   # let the switch echo and suppress go-ahead, refuse the rest
            reply = DO if opt in (OPT_ECHO, OPT_SGA) else DONT
        elif cmd == DO:
            reply = WILL if opt == OPT_SGA else WONT
        else:
            return
        try:
            self.sock.sendall(bytes([IAC, reply, opt]))
        except OSError:
            self._eof = True

    def _read(self):
        try:
            data = self.sock.recv(65535)
        except (BlockingIOError, InterruptedError):
            return ""
        except OSError:
            self._eof = True
            return ""
        if not data:
            self._eof = True
            return ""
        buf, out, i = self._pending + data, bytearray(), 0
        self._pending = b""
        while i < len(buf):
            b = buf[i]
            if b != IAC:
                if b != 0:
                    out.append(b)
                i += 1
                continue
            if i + 1 >= len(buf):
                self._pending = buf[i:]
                break
            c = buf[i + 1]
            if c == IAC:
                out.append(IAC)
                i += 2
            elif c in (DO, DONT, WILL, WONT):
                if i + 2 >= len(buf):
                    self._pending = buf[i:]
                    break
                self._negotiate(c, buf[i + 2])
                i += 3
            elif c == SB:
                end = buf.find(bytes([IAC, SE]), i + 2)
                if end < 0:
                    self._pending = buf[i:]
                    break
                i = end + 2
            else:
                i += 2
        return out.decode("utf-8", "replace")

    def _login(self, user, password, timeout):
        buf, start, sent_user, sent_pw, last = "", time.time(), False, False, time.time()
        while time.time() - start < timeout:
            d = self._read()
            if d:
                buf += d
                last = time.time()
                clean = ANSI.sub("", buf).replace("\r", "")
                tail = clean[-200:]
                if MORE.search(tail[-60:]):
                    self._send("\r\n")
                    buf = ""
                elif LOGIN_PASS.search(tail):
                    if sent_pw:
                        raise AuthFailed("switch rejected the telnet password")
                    self._send(password + "\r\n")
                    sent_pw, buf = True, ""
                elif LOGIN_USER.search(tail):
                    if sent_user and sent_pw:
                        raise AuthFailed("switch rejected the telnet login")
                    self._send(user + "\r\n")
                    sent_user, buf = True, ""
                continue
            if self._eof:
                raise AuthFailed("switch rejected the telnet username/password" if sent_pw
                                 else "switch closed the telnet connection during login")
            clean = ANSI.sub("", buf).replace("\r", "")
            if sent_pw and LOGIN_BAD.search(clean):
                raise AuthFailed("switch rejected the telnet login")
            if time.time() - last > 0.5 and self._at_prompt(clean):
                return  # logged in (or no login needed)
            time.sleep(0.05)
        raise StepError("telnet login timed out (no prompt)")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# --------------------------------------------------------------------------- LLDP parsing
PORT_HDR = re.compile(
    r"(?im)^\s*(?:local\s*(?:intf|interface|port)(?:\s*id)?|port|localport)\s*[:=]\s*(\S+)")
CHASSIS = re.compile(r"(?im)^\s*(?:neighbor\s+)?chassis[ -]?id\s*[:=]\s*(.+)$")
PORTID = re.compile(r"(?im)^\s*(?:neighbor\s+)?port[ -]?id\s*[:=]\s*(.+)$")
SYSNAME = re.compile(r"(?im)^\s*(?:system\s*name|sysname|neighbor\s+chassis-name)\s*[:=]\s*(.*)$")
SYSDESC = re.compile(
    r"(?im)^\s*(?:system\s*descr(?:iption)?|sysdescr|neighbor\s+chassis-description)\s*[:=]\s*(.*)$")


def _first_line_after(block, m):
    val = m.group(1).strip()
    if val:
        return val
    rest = block[m.end():].split("\n")
    for ln in rest:
        if ln.strip():
            return ln.strip()
    return ""


def parse_lldp(text, serial_regex="", forced_port=None):
    text = ANSI.sub("", text).replace("\r", "")
    # Strip pager leftovers like " --More-- " (and the backspaces some switches use to erase them)
    text = re.sub(r"[ \t]*--\s*More\s*--[ \t\x08]*", "", text, flags=re.I).replace("\x08", "")
    heads = list(PORT_HDR.finditer(text))
    seps = list(re.finditer(r"(?m)^\s*-{10,}\s*$", text))
    if seps:
        # Cisco style: one neighbor per dashed section. Some IOS versions print no
        # "Local Intf" line at all, so the port may be unknown here.
        blocks = []
        bounds = [m.end() for m in seps]
        for i, start in enumerate(bounds):
            end = seps[i + 1].start() if i + 1 < len(seps) else len(text)
            b = text[start:end]
            if not (CHASSIS.search(b) or PORTID.search(b)):
                continue
            h = PORT_HDR.search(b)
            # a "Local Intf" line printed just above the dashes belongs to this block
            if not h:
                prev = text[(seps[i - 1].end() if i else 0):seps[i].start()]
                hp = list(PORT_HDR.finditer(prev))
                if hp and not (CHASSIS.search(prev[hp[-1].start():])):
                    h = hp[-1]
            blocks.append((h.group(1) if h else (forced_port or ""), b))
    elif heads:
        blocks = []
        for i, h in enumerate(heads):
            end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
            blocks.append((h.group(1), text[h.start():end]))
    else:
        blocks = [(forced_port or "", text)]
    out = []
    try:
        sre = re.compile(serial_regex) if serial_regex else None
    except re.error:
        sre = None
    for port, b in blocks:
        nb = {"port": port or (forced_port or ""), "mac": "", "ip": "", "name": "", "descr": "", "serial": ""}
        for rx in (CHASSIS, PORTID):
            m = rx.search(b)
            if m:
                mm = MAC_ANY.search(m.group(1))
                if mm and norm_mac(mm.group(1)):
                    nb["mac"] = norm_mac(mm.group(1))
                    break
        m = SYSNAME.search(b)
        if m:
            nb["name"] = _first_line_after(b, m)
        m = SYSDESC.search(b)
        if m:
            nb["descr"] = _first_line_after(b, m)
        mg = re.search(r"(?i)manag", b)
        ips = [ip for ip in IPV4.findall(b[mg.start():] if mg else b) if usable_ip(ip)]
        if not ips:
            ips = [ip for ip in IPV4.findall(b) if usable_ip(ip)]
        nb["ip"] = ips[0] if ips else ""
        if sre:
            m = sre.search(b)
            if m:
                nb["serial"] = (m.group(1) if m.groups() else m.group(0)).strip()
        if not nb["serial"] and re.fullmatch(r"[A-Z]{2}[A-Z0-9]{8}", nb["name"] or ""):
            nb["serial"] = nb["name"]  # Aruba serial used as hostname
        if nb["mac"] or nb["ip"]:
            out.append(nb)
    return out


def port_match(a, b):
    a, b = (a or "").strip().lower(), (b or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    ta, tb = re.search(r"[\d/.:]+$", a), re.search(r"[\d/.:]+$", b)
    return bool(ta and tb and ta.group() == tb.group())


def parse_power(text, ports):
    """Per watched port: True if PoE is delivering power, False if not, None if not in the output."""
    res = {p: None for p in ports}
    for ln in ANSI.sub("", text).replace("\r", "").splitlines():
        t = ln.split()
        if len(t) >= 3:
            for p in ports:
                if port_match(t[0], p):
                    res[p] = t[2].lower() == "on"
    return res


# --------------------------------------------------------------------------- engine
class Engine:
    def __init__(self):
        os.makedirs(LOGS, exist_ok=True)
        self.lock = threading.RLock()
        self.settings = dict(DEFAULT_SETTINGS)
        self.settings.update(self._load(SETTINGS_FILE, {}))
        # Instant 8.13 ignores "mgmt-user"; move saved settings off the old default.
        if self.settings.get("password_commands", "").replace("\r", "").strip() in OLD_PASSWORD_COMMANDS:
            self.settings["password_commands"] = DEFAULT_SETTINGS["password_commands"]
        self.secrets = {k: "" for k in SECRET_KEYS}
        self.records = self._load(STATE_FILE, {})
        self.serials = self._load(SERIALS_FILE, {})
        for r in self.records.values():
            if r.get("status") in ACTIVE:
                r["status"] = "paused"
                r["msg"] = "Program restarted - press Resume"
        self.running = False
        self.ports_view = {}
        self.switch = {"ok": None, "msg": "Not polled yet", "at": "", "raw": ""}
        self.events = []
        self.workers = {}
        self._poll_now = threading.Event()
        self.gate_lock = threading.Lock()
        self.pc_lock = threading.Lock()
        self.last_power_cycle = 0.0
        self.port_power = {}      # port -> True (PoE on) / False (off) / None (unknown)
        self.port_off_count = {}  # consecutive polls with PoE off
        self.pc_until = {}        # port -> time until which PoE-off is our own power-cycle
        threading.Thread(target=self._poll_loop, daemon=True).start()

    # ---- persistence
    @staticmethod
    def _load(path, default):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default

    @staticmethod
    def _dump(path, obj):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1)
        os.replace(tmp, path)

    def save(self):
        with self.lock:
            self._dump(STATE_FILE, self.records)

    def save_settings(self):
        with self.lock:
            self._dump(SETTINGS_FILE, self.settings)

    # ---- logging
    def mask(self, s):
        s = str(s)
        for k in SECRET_KEYS:
            v = self.secrets.get(k)
            if v and len(v) >= 4:
                s = s.replace(v, "****")
        return s

    def event(self, msg):
        with self.lock:
            self.events.append(f"{now()}  {self.mask(msg)}")
            self.events = self.events[-300:]

    def log(self, rec, msg, status=None):
        msg = self.mask(msg)
        line = f"{now()}  {msg}"
        with self.lock:
            rec["msg"] = msg.split("\n")[0][:200]
            rec["updated"] = now()
            if status:
                rec["status"] = status
            rec.setdefault("tail", []).append(line[:400])
            rec["tail"] = rec["tail"][-25:]
            self.save()
        try:
            with open(os.path.join(LOGS, rec["id"].replace(":", "") + ".log"), "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass
        self.event(f"[{rec.get('port') or '-'} {rec['mac'] or rec['ip']}] {msg.splitlines()[0] if msg else ''}")

    # ---- settings / validation
    def public_settings(self):
        s = dict(self.settings)
        for k in SECRET_KEYS:
            s[k + "_set"] = bool(self.secrets.get(k))
        return s

    def update_settings(self, data):
        with self.lock:
            for k, v in data.items():
                if k in SECRET_KEYS:
                    if v:
                        self.secrets[k] = v
                elif k in DEFAULT_SETTINGS:
                    d = DEFAULT_SETTINGS[k]
                    if isinstance(d, bool):
                        v = bool(v)
                    elif isinstance(d, int):
                        v = int(v)
                    elif k == "images":
                        v = [{"url": (i.get("url") or "").strip(),
                              "version": (i.get("version") or "").strip()} for i in v]
                    elif isinstance(v, str):
                        v = v.strip() if k not in ("password_commands", "switch_pre_commands",
                                                   "power_off_commands", "power_on_commands") else v
                    self.settings[k] = v
            self.save_settings()

    def problems(self):
        s, p = self.settings, []
        if not self.secrets["new_password"]:
            p.append("New AP password is not set")
        if not s["controller_ip"] or not IPV4.fullmatch(s["controller_ip"]):
            p.append("Controller IP is missing or invalid")
        if not [i for i in s["images"] if i["url"]]:
            p.append("No firmware image URL entered")
        return p

    def build_steps(self):
        steps = []
        for img in self.settings["images"]:
            if img["url"]:
                v = img.get("version") or version_from_url(img["url"])
                steps.append({"kind": "upgrade", "url": img["url"], "version": v,
                              "label": f"Upgrade to {v or img['url'].rsplit('/', 1)[-1]}"})
        steps.append({"kind": "password", "label": "Change admin password"})
        steps.append({"kind": "convert", "label": f"convert-aos-ap cap {self.settings['controller_ip']}"})
        return steps

    def ports(self):
        return [p.strip() for p in re.split(r"[,\s]+", self.settings["switch_ports"]) if p.strip()]

    # ---- switch polling
    def switch_shell(self):
        s = self.settings
        if not s["switch_host"]:
            raise StepError("Switch IP is not set")
        cls = TelnetShell if s["switch_protocol"] == "telnet" else Shell
        sh = cls(s["switch_host"], s["switch_ssh_port"], s["switch_user"], self.secrets["switch_password"])
        try:
            for c in s["switch_pre_commands"].splitlines():
                if c.strip():
                    sh.run(c.strip(), 15)
        except Exception:
            sh.close()
            raise
        return sh

    def query_switch(self):
        s = self.settings
        sh = self.switch_shell()
        raw, found = [], []
        try:
            tmpl = s["lldp_command"]
            if "{port}" in tmpl:
                for p in self.ports():
                    out, _ = sh.run(tmpl.replace("{port}", p), 60)
                    raw.append(f"### {tmpl.replace('{port}', p)}\n{out}")
                    for nb in parse_lldp(out, s["serial_regex"], forced_port=p):
                        nb["port"] = p
                        found.append(nb)
            else:
                out, _ = sh.run(tmpl, 90)
                raw.append(out)
                found = parse_lldp(out, s["serial_regex"])
                if self.ports() and any(not n["port"] for n in found):
                    # The switch didn't say which local port each neighbor is on
                    # (some Cisco IOS versions). Ask about each watched port instead.
                    for p in self.ports():
                        cmd = (tmpl.replace(" detail", f" {p} detail", 1) if " detail" in tmpl
                               else f"{tmpl} {p}")
                        out, _ = sh.run(cmd, 60)
                        raw.append(f"### Port not shown in the output above, so asked per port: {cmd}\n{out}")
                        if re.search(r"(?m)^\s*%|invalid input|unknown command", out, re.I):
                            continue
                        for nb in parse_lldp(out, s["serial_regex"], forced_port=p):
                            nb["port"] = p
                            found = [n for n in found if not (n["mac"] and n["mac"] == nb["mac"])]
                            found.append(nb)
            if s["detect_unplug"] and s["power_status_command"].strip() and self.ports():
                out, _ = sh.run(s["power_status_command"].strip(), 60)
                raw.append(f"### {s['power_status_command'].strip()}\n{out}")
                power = parse_power(out, self.ports())
                with self.lock:
                    self.port_power = power
        finally:
            sh.close()
        return "\n\n".join(raw), found

    def poll_switch(self):
        try:
            raw, found = self.query_switch()
        except Exception as e:
            with self.lock:
                self.switch = {"ok": False, "msg": self.mask(f"{type(e).__name__}: {e}"), "at": now(),
                               "raw": self.switch.get("raw", "")}
            return None
        watched = self.ports()
        view = {}
        for p in watched:
            nb = next((n for n in found if port_match(n["port"], p)), None)
            view[p] = nb
        with self.lock:
            self.switch = {"ok": True, "msg": f"{len(found)} LLDP neighbor(s) seen", "at": now(), "raw": raw,
                           "seen": [{"port": n["port"] or "(no port found)", "mac": n["mac"], "ip": n["ip"],
                                     "name": n["name"]} for n in found]}
            self.ports_view = view
        for p, nb in view.items():
            if nb and nb["mac"]:
                self.on_neighbor(p, nb)
        if self.settings["detect_unplug"]:
            for p in watched:
                if self.port_power.get(p) is False and time.time() > self.pc_until.get(p, 0):
                    self.port_off_count[p] = self.port_off_count.get(p, 0) + 1
                else:
                    self.port_off_count[p] = 0
                if self.port_off_count[p] == 2:  # two polls in a row: really unplugged
                    self.on_unplug(p)
        return raw, found

    def _mark_unplugged(self, r, port):
        with self.lock:
            if r["status"] == "done":
                if not r.get("unplugged"):
                    r["unplugged"] = True
                    self.log(r, f"Unplugged from {port}")
                return
            if r["status"] == "unplugged":
                return
            r["in_instant"] = False
            r["unplugged"] = True
            if self._alive(r["id"]):
                r["abort"], r["abort_reason"] = True, "unplugged"
                self.log(r, f"Unplugged from {port} before finishing - stopping. Plug it back in to resume "
                            f"at step {r['step'] + 1}")
            else:
                self.log(r, f"Unplugged from {port} - plug it back in to resume at step {r['step'] + 1}",
                         status="unplugged")

    def on_unplug(self, port):
        with self.lock:
            for r in list(self.records.values()):
                if r.get("port") == port and not r.get("unplugged"):
                    self._mark_unplugged(r, port)
            self.ports_view[port] = None
            self.save()

    def _poll_loop(self):
        while True:
            self._poll_now.wait(timeout=max(5, int(self.settings.get("poll_interval") or 15)))
            self._poll_now.clear()
            if self.running and self.settings["switch_host"]:
                try:
                    self.poll_switch()
                except Exception:
                    self.event("poll error: " + traceback.format_exc().splitlines()[-1])

    def new_record(self, mac, ip="", serial="", port=""):
        rid = mac or f"ip-{ip}"
        rec = {"id": rid, "mac": mac, "ip": ip, "serial": serial, "port": port, "name": "", "descr": "",
               "version": "", "status": "new", "msg": "", "step": 0, "steps": [], "attempts": 0,
               "pw_changed": False, "created": now(), "updated": now(), "finished": "", "tail": []}
        self.records[rid] = rec
        return rec

    def on_neighbor(self, port, nb):
        with self.lock:
            # A different AP on this port means the previous one was unplugged.
            # Older entries for this port move to History so the table shows one AP per port.
            for r in list(self.records.values()):
                if r.get("port") == port and r["mac"] != nb["mac"]:
                    if not r.get("unplugged"):
                        self._mark_unplugged(r, port)
                    if not r.get("archived"):
                        r["archived"] = True
                        self.log(r, f"Replaced on {port} by {nb['mac']} - moved to History")
            rec = self.records.get(nb["mac"])
            if not rec:
                rec = self.new_record(nb["mac"], port=port)
                self.log(rec, f"Detected on port {port}")
            if rec.get("archived"):
                rec["archived"] = False
                self.log(rec, f"Back on {port} - moved out of History")
            if rec.get("unplugged"):
                rec["unplugged"] = False
                if rec["status"] == "unplugged":
                    rec["status"] = "new"
                    self.log(rec, f"Plugged back in on {port} - resuming at step {rec['step'] + 1}")
            new_ip = nb["ip"] if usable_ip(nb["ip"]) else ""
            if new_ip and new_ip != rec["ip"]:
                if not usable_ip(rec["ip"]):
                    rec["ip"] = new_ip
                elif self._alive(rec["id"]):
                    # Mid-job: LLDP can report odd addresses while the AP reboots.
                    # Only switch if the old IP is dead and the new one answers SSH.
                    port = self.settings["ap_ssh_port"]
                    if not tcp_ok(rec["ip"], port, 2) and tcp_ok(new_ip, port, 2):
                        self.log(rec, f"IP changed {rec['ip']} -> {new_ip} (old one stopped answering)")
                        rec["ip"] = new_ip
                else:
                    self.log(rec, f"IP changed {rec['ip']} -> {new_ip}")
                    rec["ip"] = new_ip
            rec["port"] = port
            rec["name"] = nb["name"] or rec["name"]
            rec["descr"] = nb["descr"] or rec["descr"]
            rec["last_seen"] = now()
            if not rec["serial"]:
                rec["serial"] = nb["serial"] or self.serials.get(nb["mac"], "")
            if rec["status"] in ("new", "needs_info", "blocked"):
                self.try_start(rec)
            self.save()

    def try_start(self, rec):
        with self.lock:
            if not self.running:
                return False
            if not rec["serial"] or not rec["ip"]:
                missing = " and ".join(x for x, v in (("serial", rec["serial"]), ("IP", rec["ip"])) if not v)
                if rec["status"] != "needs_info":
                    self.log(rec, f"Need {missing} - enter it in the table", status="needs_info")
                return False
            p = self.problems()
            if p:
                if rec["status"] != "blocked":
                    self.log(rec, "Not started: " + "; ".join(p), status="blocked")
                return False
            t = self.workers.get(rec["id"])
            if t and t.is_alive():
                return False
            rec["abort"], rec["abort_reason"] = False, ""
            rec["steps"] = self.build_steps()
            rec["status"] = "working"
            t = threading.Thread(target=self._worker, args=(rec["id"],), daemon=True)
            self.workers[rec["id"]] = t
            t.start()
            return True

    # ---- worker
    def _check_abort(self, rec):
        if rec.get("abort"):
            raise Aborted()

    def _sleep(self, rec, secs):
        end = time.time() + secs
        while time.time() < end:
            self._check_abort(rec)
            time.sleep(1)

    def wait_up(self, rec, timeout=None, quiet=False):
        timeout = timeout or self.settings["up_timeout"]
        port = self.settings["ap_ssh_port"]
        if tcp_ok(rec["ip"], port):
            return
        if not quiet:
            self.log(rec, f"Waiting for AP to come up at {rec['ip']}", status="waiting")
        start, ok = time.time(), 0
        while time.time() - start < timeout:
            self._check_abort(rec)
            ok = ok + 1 if tcp_ok(rec["ip"], port) else 0
            if ok >= 2:
                self.log(rec, f"AP reachable after {int(time.time() - start)}s", status="working")
                self._sleep(rec, self.settings["boot_grace"])  # let the CLI finish booting
                return
            time.sleep(3)
        raise StepError(f"AP did not come back within {timeout}s")

    def wait_down(self, rec, timeout):
        port = self.settings["ap_ssh_port"]
        start, bad = time.time(), 0
        while time.time() - start < timeout:
            self._check_abort(rec)
            bad = bad + 1 if not tcp_ok(rec["ip"], port, timeout=1.5) else 0
            if bad >= 2:
                return True
            time.sleep(1)
        return False

    def wait_reboot(self, rec, down_timeout=None):
        self.log(rec, "Waiting for AP to reboot", status="rebooting")
        if not self.wait_down(rec, down_timeout or self.settings["down_timeout"]):
            return False
        self.log(rec, "AP went down (rebooting)", status="rebooting")
        self.wait_up(rec, quiet=True)
        return True

    def login(self, rec):
        new = self.secrets["new_password"]
        cands = [new, rec["serial"]] if rec.get("pw_changed") else [rec["serial"], new]
        cands = [c for i, c in enumerate(cands) if c and c not in cands[:i]]
        last = None
        for attempt in range(3):
            self._check_abort(rec)
            for pw in cands:
                try:
                    sh = Shell(rec["ip"], self.settings["ap_ssh_port"], self.settings["ap_user"], pw,
                               new_password=new)
                    if sh.changed_pw:
                        self.log(rec, "AP forced a password change at login - set it to the new password")
                        pw = new
                    rec["pw_changed"] = (pw == new)
                    return sh, pw
                except AuthFailed as e:
                    last = e
                except (OSError, paramiko.SSHException, EOFError, StepError) as e:
                    last = e
                    break  # connection-level problem; wait and retry
            self._sleep(rec, 20)
        if isinstance(last, AuthFailed):
            raise AuthFailed("Login failed with both the serial number and the new password")
        raise StepError(f"Could not log in to {rec['ip']}: {type(last).__name__}: {last}")

    def show_version(self, sh, rec):
        out, _ = sh.run("show version", 30)
        m = re.search(r"Version[:\s]+([\d.]+(?:_\d+)?)", out)
        if m:
            rec["version"] = m.group(1)
            if rec["version"].startswith("8."):
                rec["in_instant"] = True
        return out

    # ---- swarm avoidance: one AP on Instant at a time
    @staticmethod
    def instant_index(steps):
        for i, st in enumerate(steps):
            if st["kind"] == "upgrade" and ("instant" in st["url"].lower() or st["version"].startswith("8.")):
                return i
        return None

    def _seen_recently(self, r, secs=600):
        try:
            t = datetime.strptime(r.get("last_seen") or "", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False
        return (datetime.now() - t).total_seconds() < secs

    def _instant_blocker(self, rec):
        watched = self.ports()
        for r in self.records.values():
            if r is rec or not r.get("in_instant") or r["status"] == "done":
                continue
            if self._alive(r["id"]) or (r.get("port") in watched and self._seen_recently(r)):
                return r
        return None

    def wait_instant_gate(self, rec):
        announced = None
        while True:
            self._check_abort(rec)
            with self.gate_lock:
                blocker = self._instant_blocker(rec)
                if not blocker:
                    rec["in_instant"] = True
                    if announced:
                        self.log(rec, "Instant slot is free - continuing", status="working")
                    return
            if blocker["id"] != announced:
                announced = blocker["id"]
                self.log(rec, f"Queued: AP {blocker['mac'] or blocker['ip']} on {blocker['port']} is on Instant. "
                              "Only one AP at a time goes onto Instant so they can't form a swarm "
                              "(if that AP is finished or broken, unplug it or press Mark done / Remove on it)",
                         status="queued")
            time.sleep(5)

    # ---- swarm recovery: power-cycle stuck APs through switch PoE
    def power_cycle(self, rec, ports):
        with self.pc_lock:
            if time.time() - self.last_power_cycle < 300:
                self.log(rec, "Skipping power-cycle: one was already done in the last 5 minutes")
                return False
            s = self.settings
            self.log(rec, f"Power-cycling port(s) {', '.join(ports)} through the switch to clear the stuck swarm",
                     status="rebooting")
            for p in ports:
                self.pc_until[p] = time.time() + s["power_off_seconds"] + 180
            sh = self.switch_shell()

            def send(tmpl, port):
                for line in tmpl.splitlines():
                    if line.strip():
                        out, _ = sh.run(line.strip().replace("{port}", port), 20)
                        if re.search(r"(?m)^\s*%|invalid input|unknown command", out, re.I):
                            self.log(rec, f"Switch rejected '{line.strip().replace('{port}', port)}': "
                                          f"{out.strip()[-150:]}")

            try:
                try:
                    for p in ports:
                        send(s["power_off_commands"], p)
                    time.sleep(max(3, s["power_off_seconds"]))
                finally:
                    for p in ports:  # always turn power back on
                        send(s["power_on_commands"], p)
            finally:
                sh.close()
            self.last_power_cycle = time.time()
            self.event(f"Power-cycled {', '.join(ports)} to clear a stuck Instant swarm")
            return True

    def swarm_ports(self, rec, show_upgrade_out):
        macs = {norm_mac(m) for m in MAC_ANY.findall(show_upgrade_out)}
        watched = self.ports()
        ports = {rec["port"]} if rec.get("port") in watched else set()
        for r in self.records.values():
            if r["mac"] in macs and r.get("port") in watched and r["status"] != "done":
                ports.add(r["port"])
        return sorted(ports)

    def step_upgrade(self, rec, st):
        sh, _ = self.login(rec)
        try:
            ver = self.show_version(sh, rec)
            if st["version"] and st["version"] in ver:
                self.log(rec, f"Already running {st['version']} - skipping")
                return
            cmd = self.settings["upgrade_command"].replace("{url}", st["url"])
            self.log(rec, f"Running: {cmd}  (current version {rec['version'] or '?'})")
            out, closed = sh.run(cmd, self.settings["upgrade_cmd_timeout"])
            if out:
                self.log(rec, "AP said: " + " | ".join(out.splitlines()[-6:]))
            if not closed and ERRORS.search(out):
                raise StepError("upgrade-image reported an error")
        finally:
            sh.close()
        if not self.wait_reboot(rec):
            raise StepError("AP never rebooted after upgrade-image")
        if st["version"]:
            sh, _ = self.login(rec)
            try:
                ver = self.show_version(sh, rec)
            finally:
                sh.close()
            if st["version"] not in ver:
                raise StepError(f"After reboot AP reports {rec['version'] or 'unknown'}, expected {st['version']}")
            self.log(rec, f"Verified version {st['version']}")

    def _send_password_cmds(self, rec, sh):
        new = self.secrets["new_password"]
        for line in self.settings["password_commands"].splitlines():
            if not line.strip():
                continue
            cmd = line.strip().replace("{password}", new)
            out, closed = sh.run(cmd, 60)
            body = "\n".join(ln for ln in out.splitlines() if not DEFAULT_PW_WARN.search(ln))
            self.log(rec, f"> {cmd}" + (f"  => {body.splitlines()[-1]}" if body.strip() else ""))
            if closed:
                break
            if ERRORS.search(body):
                raise StepError(f"'{self.mask(cmd)}' returned an error: {body[-200:]}")

    def apply_password(self, rec, reason=""):
        """Run the password commands, wait out a possible reboot, and verify."""
        new = self.secrets["new_password"]
        sh, _ = self.login(rec)
        try:
            if reason:
                self.log(rec, reason)
            self._send_password_cmds(rec, sh)
        finally:
            sh.close()
        rec["pw_changed"] = True
        # Settings changes often trigger a reboot; give it a chance to go down.
        settle = self.settings["settle_after_password"]
        self.log(rec, f"Password applied; watching {settle}s for a reboot", status="rebooting")
        if self.wait_down(rec, settle):
            self.log(rec, "AP rebooted after password change")
            self.wait_up(rec, quiet=True)
        sh, pw = self.login(rec)
        try:
            probe, _ = sh.run("show version", 30)
        finally:
            sh.close()
        if pw != new:
            raise StepError("Password change did not stick (serial number still works)")
        if DEFAULT_PW_WARN.search(probe):
            raise StepError("AP still says to change the default password after the password commands - "
                            "check the password commands under 'Commands & AP login'")
        self.log(rec, "Verified: new password works and the AP no longer asks for it to be changed")

    def step_password(self, rec):
        if self.settings["password_required"]:
            return self._step_password(rec)
        try:
            self._step_password(rec)
        except StepError as e:
            rec["pw_warning"] = True
            self.log(rec, f"WARNING: password change didn't take ({e}). Carrying on - the controller sets the "
                          "password once the AP joins it.", status="working")

    def _step_password(self, rec):
        new = self.secrets["new_password"]
        sh, pw = self.login(rec)
        try:
            probe, _ = sh.run("show version", 30)
        finally:
            sh.close()
        warned = bool(DEFAULT_PW_WARN.search(probe))
        if pw == new and not warned:
            self.log(rec, "New password already active - skipping")
            return
        self.apply_password(rec, "AP says its default password must be changed - applying the password commands"
                            if warned else "")

    def step_convert(self, rec):
        ctrl = self.settings["controller_ip"]
        cmd = self.settings["convert_command"].replace("{controller}", ctrl)
        deadline = time.time() + self.settings["convert_busy_wait"]
        busy_since, cycles, pw_fixes = None, 0, 0
        while True:
            self.wait_up(rec)
            up = ""
            sh, _ = self.login(rec)
            try:
                self.log(rec, f"Running: {cmd}")
                out, closed = sh.run(cmd, 120)
                if out:
                    self.log(rec, "AP said: " + " | ".join(out.splitlines()[-6:]))
                if not closed and BUSY.search(out):
                    # Record what the AP is busy with (it suggests this command itself).
                    up, _ = sh.run("show upgrade", 30)
                    lines = [ln.strip() for ln in up.splitlines() if ln.strip()]
                    if lines:
                        self.log(rec, "show upgrade: " + " | ".join(lines[:16]))
            finally:
                sh.close()
            if (not closed and DEFAULT_PW_WARN.search(out) and pw_fixes < 2
                    and self.settings["password_required"]):
                # Instant refuses other operations until the default password is changed.
                pw_fixes += 1
                self.apply_password(rec, "AP refuses to convert until its default password is changed - "
                                         "applying the password commands first")
                busy_since = None
                continue
            if not closed and BUSY.search(out):
                # e.g. "Image/drt upgrade or sync is in process.Could not convert now."
                busy_since = busy_since or time.time()
                stuck_for = time.time() - busy_since
                if (self.settings["auto_power_cycle"] and cycles < 2
                        and stuck_for >= self.settings["stuck_after"]):
                    ports = self.swarm_ports(rec, up)
                    if not ports:
                        self.log(rec, "Swarm looks stuck but this AP's port isn't a watched port, "
                                      "so it can't be power-cycled automatically")
                    elif self.power_cycle(rec, ports):
                        cycles += 1
                        busy_since = None
                        deadline = time.time() + self.settings["convert_busy_wait"]
                        continue
                if time.time() > deadline:
                    raise NoRetry(f"AP was still busy after {self.settings['convert_busy_wait']}s and would not "
                                  "convert. Press 'Retry' to try again.")
                self.log(rec, "AP is busy (image/DRT sync after boot) - trying convert again in 60s",
                         status="waiting")
                if self.wait_down(rec, 60):
                    if self._joined_by_itself(rec):
                        return
                    busy_since = None
                continue
            if not closed and (ERRORS.search(out) or REFUSED.search(out)):
                raise StepError("convert-aos-ap reported an error")
            break
        if not self.settings["wait_after_convert"]:
            return
        # Once it joins the controller the AP no longer accepts SSH, so don't wait
        # for SSH to come back: the reboot after convert is the success signal.
        self.log(rec, "Waiting for AP to reboot into controller mode", status="rebooting")
        if self.wait_down(rec, self.settings["down_timeout"]):
            self.log(rec, "AP is rebooting to join the controller (it will update again and then show up "
                          "there; SSH to it won't work after that)")
        else:
            # Never re-send convert blindly: it may already be converting.
            raise NoRetry("convert-aos-ap was accepted but no reboot was seen. Check the controller; "
                          "if the AP is there press 'Mark done', otherwise 'Retry'.")

    def _joined_by_itself(self, rec):
        """The AP rebooted without us sending convert. Often it is joining the controller by itself."""
        wait = self.settings["self_join_wait"]
        self.log(rec, f"AP rebooted on its own while waiting to convert - watching {wait}s to see if SSH "
                      "comes back (if not, it has joined the controller)", status="rebooting")
        try:
            self.wait_up(rec, wait, quiet=True)
            return False
        except StepError:
            rec["self_joined"] = True
            self.log(rec, f"SSH didn't come back within {wait}s - the AP has most likely joined the controller "
                          "by itself. Check it there.")
            return True

    def _worker(self, rid):
        rec = self.records[rid]
        steps = rec["steps"]
        crit = self.instant_index(steps)
        try:
            self.log(rec, f"Starting at step {rec['step'] + 1}/{len(steps)}", status="working")
            while rec["step"] < len(steps):
                st = steps[rec["step"]]
                if not self.running:
                    self.log(rec, "Paused (global pause)", status="paused")
                    return
                self._check_abort(rec)
                if (self.settings["one_instant_at_a_time"] and crit is not None
                        and rec["step"] >= crit and not rec.get("in_instant")):
                    self.wait_instant_gate(rec)
                self.log(rec, f"Step {rec['step'] + 1}/{len(steps)}: {st['label']}", status="working")
                try:
                    self.wait_up(rec)
                    if st["kind"] == "upgrade":
                        self.step_upgrade(rec, st)
                    elif st["kind"] == "password":
                        self.step_password(rec)
                    elif st["kind"] == "convert":
                        self.step_convert(rec)
                    with self.lock:
                        rec["step"] += 1
                        rec["attempts"] = 0
                        self.save()
                except (Aborted, AuthFailed, NoRetry):
                    raise
                except Exception as e:
                    rec["attempts"] += 1
                    detail = f"{type(e).__name__}: {e}"
                    if rec["attempts"] >= self.settings["max_attempts"]:
                        self.log(rec, f"FAILED step {rec['step'] + 1} after {rec['attempts']} attempts: {detail}",
                                 status="error")
                        return
                    self.log(rec, f"Attempt {rec['attempts']} hit a problem ({detail}); retrying", status="waiting")
                    self._sleep(rec, 10)
            rec["finished"] = now()
            rec["in_instant"] = False
            self.log(rec, "DONE - unplug this AP and connect the next one", status="done")
        except Aborted:
            if rec.get("abort_reason") == "unplugged":
                self.log(rec, "Stopped: AP was unplugged", status="unplugged")
            else:
                self.log(rec, "Stopped by user", status="paused")
        except (AuthFailed, NoRetry) as e:
            self.log(rec, f"FAILED: {e}", status="error")
        except Exception as e:
            self.log(rec, f"FAILED (unexpected): {type(e).__name__}: {e}", status="error")
            self.event(traceback.format_exc())

    # ---- actions
    def start(self):
        with self.lock:
            self.running = True
            self.event("Started")
            for r in self.records.values():
                if r["status"] in ("new", "needs_info", "blocked"):
                    self.try_start(r)
        self._poll_now.set()

    def pause(self):
        self.running = False
        self.event("Paused: APs finish their current step, nothing new starts")

    def ap_action(self, rid, action, data):
        with self.lock:
            rec = self.records.get(rid)
            if not rec:
                raise KeyError("unknown AP")
            if action == "resume":
                rec["attempts"] = 0
                rec["status"] = "new"
                if not self.try_start(rec):
                    return "Not started (is the program Started? serial/IP set?)"
            elif action == "restart":
                if self._alive(rid):
                    return "Stop it first"
                rec.update(step=0, attempts=0, status="new", finished="", in_instant=False)
                self.log(rec, "Reset to step 1")
                self.try_start(rec)
            elif action == "stop":
                rec["abort"] = True
                if not self._alive(rid):
                    rec["status"] = "paused"
            elif action == "done":
                if self._alive(rid):
                    return "Stop it first"
                rec["in_instant"] = False
                self.log(rec, "Marked done by user", status="done")
            elif action == "forget":
                if self._alive(rid):
                    return "Stop it first"
                del self.records[rid]
            elif action == "set":
                for k in ("serial", "ip"):
                    if data.get(k) is not None:
                        rec[k] = data[k].strip()
                if rec["serial"] and rec["mac"]:
                    self.serials[rec["mac"]] = rec["serial"]
                    self._dump(SERIALS_FILE, self.serials)
                if rec["status"] in ("needs_info", "new", "blocked"):
                    rec["status"] = "new"
                    self.try_start(rec)
            self.save()
        return "ok"

    def _alive(self, rid):
        t = self.workers.get(rid)
        return bool(t and t.is_alive())

    def add_manual(self, data):
        mac = norm_mac(data.get("mac", ""))
        ip = (data.get("ip") or "").strip()
        if not IPV4.fullmatch(ip):
            raise ValueError("Enter a valid IP")
        with self.lock:
            rid = mac or f"ip-{ip}"
            rec = self.records.get(rid) or self.new_record(mac, ip=ip, port="manual")
            rec["ip"] = ip
            rec["serial"] = (data.get("serial") or rec["serial"]).strip()
            self.log(rec, "Added manually")
            self.try_start(rec)
            self.save()

    def import_serials(self, text):
        n = 0
        for row in csv.reader(io.StringIO(text)):
            if len(row) < 2:
                continue
            a, b = row[0].strip(), row[1].strip()
            mac, serial = (norm_mac(a), b) if norm_mac(a) else (norm_mac(b), a)
            if mac and serial:
                self.serials[mac] = serial
                n += 1
        with self.lock:
            self._dump(SERIALS_FILE, self.serials)
            for r in self.records.values():
                if not r["serial"] and r["mac"] in self.serials:
                    r["serial"] = self.serials[r["mac"]]
                    if r["status"] == "needs_info":
                        r["status"] = "new"
                        self.try_start(r)
            self.save()
        return n

    def state(self):
        with self.lock:
            recs = []
            for r in self.records.values():
                d = {k: v for k, v in r.items() if k != "steps"}
                d["total"] = len(r.get("steps") or []) or len(self.build_steps())
                d["step_label"] = (r["steps"][r["step"]]["label"]
                                   if r.get("steps") and r["step"] < len(r["steps"]) else "")
                d["alive"] = self._alive(r["id"])
                recs.append(d)
            return {"running": self.running, "settings": self.public_settings(), "problems": self.problems(),
                    "switch": {k: v for k, v in self.switch.items() if k != "raw"}, "ports": self.ports_view,
                    "records": recs, "events": self.events[-60:], "serial_count": len(self.serials),
                    "power": self.port_power,
                    "steps": self.build_steps()}

    def export_csv(self):
        f = io.StringIO()
        w = csv.writer(f)
        w.writerow(["mac", "serial", "ip", "port", "status", "step", "version", "created", "finished", "message"])
        for r in self.records.values():
            w.writerow([r["mac"], r["serial"], r["ip"], r["port"], r["status"], r["step"], r["version"],
                        r["created"], r["finished"], r["msg"]])
        return f.getvalue()


# --------------------------------------------------------------------------- HTTP
ENGINE = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, (bytes, str)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/state":
            return self._send(200, ENGINE.state())
        if path == "/api/switch_raw":
            return self._send(200, {"raw": ENGINE.switch.get("raw", "")})
        if path == "/api/export.csv":
            body = ENGINE.export_csv().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", "attachment; filename=ap_results.csv")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        m = re.fullmatch(r"/api/ap/([^/]+)/log", path)
        if m:
            p = os.path.join(LOGS, unquote(m.group(1)).replace(":", "") + ".log")
            txt = open(p, encoding="utf-8").read() if os.path.exists(p) else "(no log yet)"
            return self._send(200, txt, "text/plain; charset=utf-8")
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            data = {}
        try:
            if path == "/api/settings":
                ENGINE.update_settings(data)
                return self._send(200, {"ok": True})
            if path == "/api/start":
                ENGINE.start()
                return self._send(200, {"ok": True})
            if path == "/api/pause":
                ENGINE.pause()
                return self._send(200, {"ok": True})
            if path == "/api/test_switch":
                raw, found = ENGINE.query_switch()
                return self._send(200, {"ok": True, "raw": raw, "neighbors": found, "ports": ENGINE.ports()})
            if path == "/api/poll":
                ENGINE._poll_now.set()
                return self._send(200, {"ok": True})
            if path == "/api/add":
                ENGINE.add_manual(data)
                return self._send(200, {"ok": True})
            if path == "/api/serials":
                return self._send(200, {"ok": True, "imported": ENGINE.import_serials(data.get("csv", ""))})
            m = re.fullmatch(r"/api/ap/([^/]+)/(\w+)", path)
            if m:
                return self._send(200, {"ok": True, "msg": ENGINE.ap_action(unquote(m.group(1)), m.group(2), data)})
        except Exception as e:
            return self._send(400, {"ok": False, "error": ENGINE.mask(f"{type(e).__name__}: {e}")})
        self._send(404, {"error": "not found"})


def main():
    global ENGINE
    ap = argparse.ArgumentParser(description="Aruba AP batch provisioner")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (0.0.0.0 to allow other PCs)")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    ENGINE = Engine()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"AP provisioner running: http://{'127.0.0.1' if a.host == '0.0.0.0' else a.host}:{a.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
