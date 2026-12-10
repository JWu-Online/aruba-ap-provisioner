#!/usr/bin/env python3
"""
Fake lab for testing the provisioner without real hardware.

  Switch : SSH 127.0.0.1:2222 or telnet 127.0.0.1:2323, user sw / pass sw
  AP 1   : 127.0.0.11:2200 on port Gi1/0/1  serial shown in LLDP
  AP 2   : 127.0.0.12:2200 on port Gi1/0/2  serial NOT in LLDP (enter by hand)

APs reboot (stop answering SSH for REBOOT seconds) after upgrade-image,
after "commit apply", and after convert-aos-ap -- like the real ones.
In the provisioner set AP SSH port = 2200.
"""
import socket
import threading
import os
import re
import time

import paramiko

REBOOT = 8
HOSTKEY = paramiko.RSAKey.generate(2048)


class Srv(paramiko.ServerInterface):
    def __init__(self, check):
        self.check, self.shell = check, threading.Event()

    def get_allowed_auths(self, u):
        return "password"

    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL if self.check(u, p) else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, cid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, ch):
        self.shell.set()
        return True


class Device:
    def __init__(self, ip, port, name):
        self.ip, self.port, self.name = ip, port, name
        self.down_until = 0
        self.conns = []
        threading.Thread(target=self.listen, daemon=True).start()

    def set_power(self, on):
        self.poe = on
        if on:
            print(f"[{self.name}] PoE ON - booting")
            self.down_until = time.time() + REBOOT
            self.stuck = False
        else:
            print(f"[{self.name}] PoE OFF")
            self.down_until = time.time() + 10 ** 9
            for t in list(self.conns):
                try:
                    t.close()
                except Exception:
                    pass

    def reboot(self):
        print(f"[{self.name}] REBOOTING for {REBOOT}s")
        self.down_until = time.time() + REBOOT
        for t in list(self.conns):
            try:
                t.close()
            except Exception:
                pass

    def ssh_locked(self):
        # A real AP stops accepting SSH once it has joined the controller.
        return getattr(self, "converted", False)

    def listen(self):
        while True:
            if time.time() < self.down_until or self.ssh_locked():
                time.sleep(0.5)
                continue
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.ip, self.port))
            s.listen(5)
            s.settimeout(0.5)
            while time.time() >= self.down_until and not self.ssh_locked():
                try:
                    c, _ = s.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self.serve, args=(c,), daemon=True).start()
            s.close()

    def serve(self, sock):
        t = paramiko.Transport(sock)
        t.add_server_key(HOSTKEY)
        srv = Srv(self.check)
        try:
            t.start_server(server=srv)
        except Exception:
            return
        ch = t.accept(20)
        if not ch or not srv.shell.wait(10):
            t.close()
            return
        self.conns.append(t)
        try:
            self.session(ch)
        except Exception as e:
            pass
        finally:
            if t in self.conns:
                self.conns.remove(t)
            t.close()

    def readline(self, ch):
        buf = ""
        while True:
            d = ch.recv(1)
            if not d:
                raise EOFError
            c = d.decode(errors="ignore")
            if c in "\r\n":
                ch.send("\r\n")
                return buf
            buf += c
            ch.send(c)

    def session(self, ch):
        ch.send(f"\r\nWelcome to {self.name}\r\n")
        while True:
            ch.send(self.prompt())
            line = self.readline(ch).strip()
            if line:
                self.handle(ch, line)


class Switch(Device):
    def __init__(self, aps):
        self.aps = aps
        super().__init__("127.0.0.1", 2222, "lab-sw")

    def check(self, u, p):
        return u == "sw" and p == "sw"

    def prompt(self):
        return f"lab-sw{getattr(self, 'mode', '')}#"

    def handle(self, ch, line):
        if line.startswith("show lldp neighbors"):
            # Mimics a Cisco IOS that prints NO "Local Intf" line in detail output,
            # with an uplink switch listed first. "show lldp neighbors <port> detail" filters.
            parts = line.split()
            want = parts[3] if len(parts) >= 5 and parts[-1] == "detail" else None
            if want and not re.fullmatch(r"(Gi|Te|Fa)\d+/\d+/\d+", want):
                ch.send("% Invalid input detected at '^' marker.\r\n")
                return
            out, n = ["", "Capability codes:", "    (R) Router, (B) Bridge, (T) Telephone", ""], 0
            if not want or want == "Gi1/0/48":
                n += 1
                out += ["------------------------------------------------", "Chassis id: 00a7.42aa.bb01",
                        "Port id: Gi1/0/1", "Port Description: GigabitEthernet1/0/1", "System Name: CORE-SW-01",
                        "", "System Description:", "Cisco IOS Software, C3850 Software, Version 16.12.4", "",
                        "Time remaining: 95 seconds", "System Capabilities: B,R", "Enabled Capabilities: B,R",
                        "Management Addresses:", "    IP: 10.0.2.1", ""]
            for ap in self.aps:
                if not ap.plugged or not ap.poe:
                    continue
                if want and want != ap.swport:
                    continue
                n += 1
                ser = f", serial:{ap.serial}" if ap.serial_in_lldp else ""
                out += ["------------------------------------------------",
                        f"Chassis id: {ap.mac_cisco}", f"Port id: {ap.mac_cisco}", "Port Description: bond0",
                        f"System Name: {ap.mac}", "", "System Description:",
                        f"AOS-10 (MODEL: 725), Aruba AP, Version:{ap.version}_94048 SSR{ser}", "",
                        "Time remaining: 108 seconds", "System Capabilities: B,W", "Enabled Capabilities: W",
                        "Management Addresses:",
                        f"    IP: {'169.254.1.1' if time.time() < ap.down_until + 6 else ap.ip}",
                        "Auto Negotiation - supported, enabled", "Vlan ID: - not advertised", ""]
            out.append(f"Total entries displayed: {n}")
            ch.send("\r\n".join(out) + "\r\n")
        elif line == "configure terminal":
            self.mode = "(config)"
        elif line.startswith("interface ") and getattr(self, "mode", ""):
            self.mode, self.iface = "(config-if)", line.split(None, 1)[1]
        elif line in ("power inline never", "power inline auto") and getattr(self, "mode", "") == "(config-if)":
            for ap in self.aps:
                if ap.swport == self.iface:
                    ap.set_power(line.endswith("auto"))
        elif line in ("end", "exit"):
            self.mode = ""
        elif line == "show power inline":
            out = ["", "Interface Admin  Oper       Power   Device              Class Max",
                   "                            (Watts)",
                   "--------- ------ ---------- ------- ------------------- ----- ----"]
            for n in range(1, 5):
                port = f"Gi1/0/{n}"
                on = any(a.swport == port and a.plugged and a.poe for a in self.aps)
                out.append(f"{port:<9} auto   {'on' if on else 'off':<10} {'22.8' if on else '0.0':<7} "
                           f"{'Ieee PD' if on else 'n/a':<19} {'4' if on else 'n/a':<5} 30.0")
            ch.send("\r\n".join(out) + "\r\n")
        elif line in ("no page", "terminal length 0"):
            pass
        else:
            ch.send("% Invalid input detected\r\n")


class AP(Device):
    def __init__(self, ip, swport, mac, serial, serial_in_lldp):
        self.swport, self.mac, self.serial, self.serial_in_lldp = swport, mac, serial, serial_in_lldp
        h = mac.replace(":", "")
        self.mac_cisco = f"{h[0:4]}.{h[4:8]}.{h[8:12]}"
        self.version, self.password, self.pending_pw = "10.4.1.0", serial, None
        self.mode, self.converted = "", False
        self.stuck_on_instant, self.stuck = False, False
        self.plugged, self.poe = True, True
        self.stubborn = bool(os.environ.get("LAB_STUBBORN"))  # nag never clears; AP joins controller by itself
        self.nag = False  # Instant: "change default password" until mgmt-user + commit apply
        super().__init__(ip, 2200, mac)

    def check(self, u, p):
        return u == "admin" and p == self.password

    def session(self, ch):
        # Mimic firmware that forces a password change on the first login after the downgrade.
        if self.version.startswith("8.") and self.password == self.serial:
            ch.send("\r\nYou must change the default password before continuing.\r\nNew password: ")
            p1 = self.readline_hidden(ch)
            ch.send("Confirm new password: ")
            p2 = self.readline_hidden(ch)
            if not p1 or p1 != p2:
                ch.send("Passwords do not match.\r\n")
                return
            self.password = p1
            print(f"[{self.mac}] password changed at forced prompt")
        super().session(ch)

    def readline_hidden(self, ch):
        buf = ""
        while True:
            d = ch.recv(1)
            if not d:
                raise EOFError
            c = d.decode(errors="ignore")
            if c in "\r\n":
                ch.send("\r\n")
                return buf
            buf += c

    def prompt(self):
        return f"{self.mac}{self.mode}# "

    def handle(self, ch, line):
        if self.nag and line not in ("configure terminal", "end", "exit", "commit apply") \
                and not line.startswith("mgmt-user"):
            ch.send("Please change default password to private ones before any other operator.\r\n")
        if line == "show version":
            ch.send(f"Aruba Operating System Software.\r\nArubaOS (MODEL: 725), Version {self.version}\r\n")
        elif line.startswith("upgrade-image "):
            url = line.split(None, 1)[1]
            import re
            m = re.search(r"_(\d+\.\d+\.\d+\.\d+)_", url)
            if not m:
                ch.send("Error: bad url\r\n")
                return
            ch.send("Downloading image... 10% 50% 100%\r\nUpgrading flash... done. Rebooting.\r\n")
            time.sleep(2)
            self.version = m.group(1)
            self.nag = self.version.startswith("8.")
            if self.version.startswith("8.") and self.stuck_on_instant:
                self.stuck = True  # swarm sync that never finishes until power-cycled
            self.reboot()
        elif line == "configure terminal":
            self.mode = "(config)"
        elif line.startswith("hash-mgmt-user admin password cleartext ") and self.mode:
            self.bad_type = "usertype" in line  # real AP: "Type do not match" at commit apply
            if not self.bad_type:
                self.pending_pw = line.split()[4]
        elif line.startswith("mgmt-user admin ") and self.mode and self.version.startswith("8."):
            pass  # Instant 8.13 ignores the old command (it complains at commit apply)
        elif line.startswith("mgmt-user admin ") and self.mode:
            self.pending_pw = line.split(None, 2)[2]
        elif line == "end":
            self.mode = ""
        elif line == "commit apply":
            if getattr(self, "bad_type", False):
                self.bad_type = False
                ch.send("Type do not match\r\n")
                return
            if self.pending_pw:
                self.password = self.pending_pw
                self.nag = self.nag and self.stubborn  # real 8.13 APs kept nagging
                ch.send("committing configuration...\r\nconfiguration committed.\r\n")
                time.sleep(1)
                self.reboot()  # the annoying part
            elif self.version.startswith("8."):
                ch.send("please use 'hash-mgmt-user <user> passsword cleartext <password> [usertype <usertype>]' "
                        "command.\r\n")
        elif line == "show upgrade":
            ch.send("Image Upgrade Progress\r\n----------------------\r\nMac  IP  AP Class  Status  Image Info\r\n"
                    f"{self.mac}  {self.ip}  Aquila  image-ok  image file\r\n")
        elif line.startswith("convert-aos-ap cap ") and (time.time() < self.down_until + 30 or self.stuck
                                                          or self.nag):
            # Real APs refuse for a while after booting Instant while they sync.
            ch.send("Image/drt upgrade or sync is in process.Could not convert now.\r\n")
        elif line.startswith("convert-aos-ap cap "):
            ch.send("This will reboot the AP. Do you want to continue (y/n)? ")
            ans = self.readline(ch).strip()
            if ans.lower().startswith("y"):
                self.converted = True
                ch.send("Converting...\r\n")
                time.sleep(1)
                self.reboot()
        else:
            ch.send("% Invalid input detected\r\n")


class TelnetConn:
    """Minimal telnet side for the fake switch: drops IAC sequences, offers server echo."""

    def __init__(self, sock):
        self.sock = sock
        sock.sendall(bytes([255, 251, 1, 255, 251, 3]))  # IAC WILL ECHO, IAC WILL SGA

    def send(self, text):
        self.sock.sendall(text.encode())

    def recv(self, n):
        while True:
            b = self.sock.recv(1)
            if not b:
                return b""
            if b[0] == 255:
                c = self.sock.recv(1)
                if c and c[0] in (251, 252, 253, 254):
                    self.sock.recv(1)
                continue
            if b in (b"\x00", b"\n"):  # client sends CR LF; treat CR as end of line
                continue
            return b


class TelnetSwitch(Switch):
    """Same fake switch, reachable by telnet on 127.0.0.1:2323 (user sw / pass sw)."""

    def __init__(self, aps):
        self.aps, self.name = aps, "lab-sw (telnet)"
        threading.Thread(target=self.listen_telnet, daemon=True).start()

    def listen_telnet(self):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 2323))
        s.listen(5)
        while True:
            c, _ = s.accept()
            threading.Thread(target=self.serve_telnet, args=(c,), daemon=True).start()

    def serve_telnet(self, sock):
        ch = TelnetConn(sock)
        try:
            ch.send("\r\nUser Access Verification\r\n\r\nUsername: ")
            user = self.readline(ch).strip()
            ch.send("Password: ")
            pw = self.readline_hidden(ch).strip()
            if not self.check(user, pw):
                ch.send("\r\n% Authentication failed\r\n")
                return
            self.session(ch)
        except Exception:
            pass
        finally:
            sock.close()

    def readline_hidden(self, ch):
        buf = ""
        while True:
            d = ch.recv(1)
            if not d:
                raise EOFError
            c = d.decode(errors="ignore")
            if c in "\r\n":
                ch.send("\r\n")
                return buf
            buf += c


if __name__ == "__main__":
    aps = [AP("127.0.0.11", "Gi1/0/1", "f0:5c:19:aa:00:01", "CNK1AA0001", True),
           AP("127.0.0.12", "Gi1/0/2", "f0:5c:19:aa:00:02", "CNK1AA0002", False)]
    aps[1].stuck_on_instant = True  # AP 2's swarm sync hangs until its PoE is cycled
    if os.environ.get("LAB_AP2_AT_CONVERT"):
        # AP 2 already downgraded and logged into once: new password works, but it still nags
        aps[1].stuck_on_instant = False
        aps[1].version, aps[1].password, aps[1].nag = "8.13.3.2", os.environ["LAB_AP2_AT_CONVERT"], True
    Switch(aps)
    TelnetSwitch(aps)
    print("Fake lab running. Switch SSH 127.0.0.1:2222 / telnet 127.0.0.1:2323 (sw/sw). APs on .11 and .12 port 2200. Ctrl+C to stop.")
    print("Swap APs by writing lines to lab_control.txt:  unplug Gi1/0/1  |  plug <mac>  |  new Gi1/0/1")
    ctl, tick, made = "lab_control.txt", 0, 0
    while True:
        time.sleep(1)
        tick += 1
        if os.path.exists(ctl):
            cmds = open(ctl).read().split("\n")
            os.remove(ctl)
            for c in [c.split() for c in cmds if c.strip()]:
                if c[0] == "unplug":
                    for ap in aps:
                        if ap.swport == c[1] and ap.plugged:
                            ap.set_power(False)
                            ap.plugged = False
                            print(f"[lab] unplugged {ap.mac} from {c[1]}")
                elif c[0] == "plug":
                    for ap in aps:
                        if ap.mac == c[1]:
                            ap.plugged = True
                            ap.set_power(True)
                            print(f"[lab] plugged {ap.mac} back into {ap.swport}")
                elif c[0] == "new":
                    made += 1
                    n = 2 + made
                    ap = AP(f"127.0.0.{10 + n}", c[1], f"f0:5c:19:aa:00:{n:02x}", f"CNK1AA{n:04d}", True)
                    aps.append(ap)
                    print(f"[lab] new AP {ap.mac} ({ap.ip}) plugged into {c[1]}")
        for ap in aps:
            if (ap.stubborn and ap.version.startswith("8.") and not ap.converted
                    and time.time() > ap.down_until + 75):
                print(f"[{ap.name}] joined the controller by itself")
                ap.converted = True
                ap.reboot()
        if tick % 5:
            continue
        for ap in aps:
            print(f"  {ap.mac}: version={ap.version} pw={'serial' if ap.password == ap.serial else 'NEW'} "
                  f"converted={ap.converted} {'DOWN' if time.time() < ap.down_until else 'up'}")
