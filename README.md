# Aruba AP Provisioner

A small local web app that takes each Aruba AP through these steps:

1. `upgrade-image <url>`: one step for each firmware URL you enter, in order
2. Change the admin password (`configure terminal` / `hash-mgmt-user admin password cleartext <pw>` / `end` / `commit apply`)
3. `convert-aos-ap cap <controller IP>`

It finds APs by connecting to the switch over telnet (the default) or SSH and running `show lldp neighbors detail` on the port(s) you name. The APs themselves are always reached over SSH. It logs in as `admin` with the serial number as the password.

## Handling reboots

Each AP's progress is saved by MAC address, and DHCP gives it the same IP every time. After each command the program does the following:

- Watches SSH on the AP until it goes down and comes back.
- Logs in again, trying both the serial number and the new password.
- Checks that the step worked: `show version` shows the expected firmware, or the new password works.
- Moves on to the next step.

If a step fails, it waits and tries again, up to *Attempts per step*. Steps that are already done get skipped. For example, an AP that already runs the target version skips that upgrade.

The one step it never repeats on its own is `convert-aos-ap`. If it can't see the reboot after that command, the AP is marked as failed with a note to check the controller. If the AP is there, press **Mark done**.

## Password change is optional

Once an AP joins the controller, the controller sets its password. So by default, a password change that doesn't take is only a **warning**: the AP is marked "pw not changed" and carries on to convert. To make it an error again, tick **Fail the AP if the password change doesn't take** under *Commands & AP login*.

Sometimes an AP joins the controller by itself while the program is waiting to retry convert. The program notices the reboot and waits up to 10 minutes for SSH to come back (you can change this under *Timing & retries*). If SSH doesn't come back, the AP has joined the controller, and the program marks it **Done**. Check it on the controller.

## Swapping APs

Each poll also runs `show power inline` on the switch. Power stays on while an AP reboots, so a port with no power means the AP was unplugged.

- **When an AP finishes**, its port card says "Done — swap in the next AP". Once you unplug it, the card says **Empty — plug in the next AP** and shows the last AP's result.
- **When you plug in a new AP**, the card shows **AP plugged in — booting**. The job starts on its own once the AP shows up in LLDP.
- **If you unplug an AP before it finishes**, its job stops and it's marked **Unplugged**. Plug the same AP back in, on any watched port, and it carries on from the same step.
- **Swapping APs quickly** also works. A different AP showing up on the port counts as the previous one being unplugged.
- **The table shows one AP per port.** When a new AP shows up on a port, the previous ones move to a collapsed **History** section under the table. They keep their logs and still count in the totals and the CSV export. Plugging an AP from History back in moves it back.

If your switch uses a different command, change it in the settings. If you leave the command empty, the program detects swaps by MAC address only.

## Instant swarms

Instant APs on the same network automatically join into one swarm. A swarm can block `convert-aos-ap` with "Image/drt upgrade or sync is in process". The program handles this in two ways. Both can be turned off under *Instant swarms* in the settings.

- **Only one AP on Instant at a time.** AOS-10 steps still run in parallel. An AP waits, shown as "Waiting turn", before its Instant firmware step until no other AP on the watched ports is on Instant. If an AP that's finished or broken is holding the slot, unplug it or press **Mark done** or **Remove** on it.
- **Power-cycling a stuck swarm.** If convert keeps being refused as busy for 10 minutes, the program turns PoE off and back on for the swarm members it detected on watched ports. It uses the switch commands in the settings, `power inline never` and `power inline auto` by default. Then it tries convert again. It does this at most twice per AP, and at most once every 5 minutes overall.

## Run it

Double-click `run.bat`. On first run it installs Python's `paramiko` package. Then open http://127.0.0.1:8080.

To let other PCs on the network use it: `run.bat --host 0.0.0.0`.

## Update it

Double-click `update.bat`. It downloads the latest version from GitHub and lists what changed. Then close the provisioner window and start `run.bat` again. Your settings, AP progress and logs are kept. This needs the folder to have been cloned with `git clone`, not downloaded as a ZIP.

## Daily use

1. Fill in the switch IP, login, the port(s) the APs plug into, the firmware URL(s), the new password and the controller IP.
2. Press **Save & test switch**. A table shows what was parsed from LLDP: port, MAC, IP and serial. Check that the serial column is filled in.
3. Press **Start** and plug in an AP. When the port card turns green ("Done — swap in the next AP"), plug in the next one. You can list several ports, separated by commas, to do several APs at once.

If LLDP doesn't show the serial, the AP shows as **Needs info**. Click **Edit** to type it in, or paste a `MAC,serial` list under *Extras*.

Passwords are kept only in memory and never written to disk. After restarting the program, enter them again and press **Retry** on any AP that was mid-way. The rest of the progress is in `data/state.json`. Each AP's full log is in `data/logs/`. Use **Download results CSV** for a summary.

## Tuning

- *Commands & AP login* lets you edit the upgrade, password and convert command templates. `{url}`, `{password}` and `{controller}` get filled in.
- *Timing & retries* has the timeouts. The defaults allow 15 min for an AP to start rebooting after `upgrade-image` (that time includes the download) and 30 min to come back.
- Yes/no prompts such as "continue (y/n)?" are answered with yes automatically.

## Practice without hardware

`fake_lab.py` runs a fake switch and two fake APs that reboot like real ones:

```
.venv\Scripts\python.exe fake_lab.py
```

Then use these settings:

- Switch `127.0.0.1`: Telnet on port `2323`, or SSH on port `2222`. User and password `sw`
- Ports `Gi1/0/1, Gi1/0/2`
- AP SSH port `2200`

Firmware URLs must contain a version, as in `..._10.8.1.2_97223.bin`. AP 2's serial is `CNK1AA0002`, which you enter by hand.
