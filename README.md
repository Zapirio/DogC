# 🐶 DogC

A small home network guard on a tiny ESP32 board. DogC sits on your Wi-Fi,
watches it all day and tells you in plain words when something looks wrong:
on its own web page and, if you want, instantly on Telegram.

It's built for people who are not network experts: every check explains what it
found and what to do, with ✅ fine, ⚠️ worth a look, 🔴 act now.

- **Boards:** ESP32-C3 (DevKitM-1, SuperMini) and ESP32-S3 SuperMini, 4 MB flash.
  👉 **[Get what you need](https://www.zapirio.com/esp32-shop/)**: the tested boards and the 3D-print files of the cases
  · ❤️ **[Support the project](https://brev.link/donation)**
- **Install:** from the browser, with the USB cable: **[zapirio.github.io/DogC](https://zapirio.github.io/DogC/)**
  (Chrome or Edge on a computer). Choose the board, press Install. The same page updates
  DogC (settings and lists stay), and brings back a board that doesn't start.
- **Updates:** DogC looks for a new version on GitHub once a day and tells you
  (*System › Update* in the dashboard, and on Telegram). Install it with the cable,
  from the page above.
- **Setup:** power it, join the `DogC-Setup` Wi-Fi (password `Fido123456`), give it a name, a password
  and your home Wi-Fi. Then open `http://<name>.local`.
- **Changing the Wi-Fi:** *System › Wi-Fi* in the dashboard. If DogC can't reach
  its Wi-Fi for 2 minutes (new router, new password, too far), it turns on a hotspot:
  `DogC-Rescue` with the same password as that Wi-Fi, if DogC already joined it with
  that password, otherwise `DogC-Setup` with `Fido123456` (as at the first setup).
  Join it, log in and change the Wi-Fi there, no reset needed. The hotspot goes away
  once the Wi-Fi works again.
- **Internet & router check:** every 5 minutes (choose how often, or turn it off, in
  *System › Internet & router check*) DogC checks it can reach the internet, and its
  router: a router can cut a device off the home network while still letting it reach
  the internet (then you also get a Telegram alert). No answer, and again none 10
  seconds later: the same hotspot comes on, so you can still reach the dashboard; it
  goes away as soon as everything answers again.
- **Telegram commands:** send `/ip` to your bot for DogC's address (when the `.local`
  name doesn't open), `/hotspot` for DogC's own Wi-Fi for 15 minutes (`/hotspot off`
  to turn it off). DogC asks Telegram for them every 30 seconds over the internet, so
  they work even when the router hides DogC from the home network.
- **Light by design:** one task at a time, short steps, low RAM. Nothing to install
  on your router or your phone.
- **Optional companion, compatible with QuasiPC** (the micro NAS running QuasiOS): it keeps the history and the backups,
  since DogC itself has very little memory.

## Features

### Your home network
| Feature | What it does |
|---|---|
| 🛡️ **Network Devices** | Lists every device on your Wi-Fi, with its name when the network knows it. Mark yours as trusted: you're warned when an unknown one shows up. Gentle on the router: DogC **listens** to the devices that talk on the network and asks nothing (you can pause it). It asks all 254 addresses (one a second, about 4 minutes) only the very first time, then only when you press **Start**. |
| 🔌 **Router Ports Checker** | Checks the 60 most common "doors" (ports) of your router, slowly, and explains each one, when you press **Start**. Optional very slow deep scan of all 65,535 ports in idle time (about 9 days a round at the default speed), with Start / Pause / Restart. |
| 🌐 **Online Ports Checker** | Asks the router (UPnP) which ports apps and devices opened to the internet by themselves, and who opened them, when you press **Start**. Read only. |
| 📡 **Bluetooth Radar** | Shows the Bluetooth devices around DogC. The watch remembers devices that keep coming back and warns about unknown tracker tags (AirTag, Tile, SmartTag) that stay near you. |
| 📶 **Wi-Fi security** | Checks how your Wi-Fi is protected (WPA2/WPA3, old WPA, WEP, no password) and whether WPS is on. Warns if it suddenly gets weaker. |

### Advanced Security
| Feature | What it does |
|---|---|
| 🍯 **Decoy Services** | Pretend old Telnet and FTP services: nothing at home should touch them, so any visit is a warning sign. Reports what the visitor typed. |
| 🐤 **Decoy Login Page** | A hidden pretend login page: anyone opening it, or typing a password, is reported. |
| 🌊 **Router Overload Checker** | Watches how your router responds and warns if it stops answering or becomes very slow. |
| 🕵️ **Router Identity Guardian** | Warns if your router suddenly answers from a different device. |
| 👯 **Wi-Fi Lookalike Checker** | Warns if a copy of your Wi-Fi name appears nearby, especially an open one. |
| 🧭 **Website Address Checker** | Checks that a famous internet address still leads to the right place. |
| 🌙 **Unknown Device at Night** | An untrusted device joining your Wi-Fi between midnight and 6 am is reported right away. |
| 🚪 **Risky Services on Your Devices** | When you press Start, looks for Telnet, network ADB, remote desktop, VNC, FTP and MQTT left open on your devices. |
| 🎭 **Second Router Checker** | Checks that the network settings DogC receives still come from your router (DHCP). Plus an experimental on-request check for a second router on the network. |

### Online
| Feature | What it does |
|---|---|
| 🔗 **Link Checking** | Checks your websites regularly: down, errors, slow, untrusted or expiring certificates. |
| ₿ **Bitcoin Watch** | Watch-only: warns the moment coins move on your addresses, even before confirmation. Uses your own node (recommended) or mempool.space. |

### Alerts, backup and system
| Feature | What it does |
|---|---|
| 📲 **Telegram Alerts** | Instant messages on your phone, with a queue that survives outages and restarts, priorities, and a silent daily "still guarding" check-in. |
| 🗄️ **NAS Backup** (compatible with QuasiPC) | Over ESP-NOW, no router setup: every log line goes into a daily log on the QuasiPC; lists and settings are copied and can be restored after a reset. Passwords, Wi-Fi name and Telegram details never leave DogC. |
| 🎛️ **Commands from QuasiPC** | Optional, off by default: QuasiPC's Q Automate can start a check on DogC (links, router ports, Bitcoin, a backup), write a note in its log, or ask it a value (status, alerts, devices, Bluetooth, router time, memory, uptime) and use the answer in its rules. Nothing can change Wi-Fi, passwords, lists or Telegram. |
| 🔘 **Reset notice** | A factory reset (button or dashboard) is reported to the NAS and Telegram before everything is erased. |
| ⚙️ **Dashboard** | Activity, alerts, CPU / RAM / storage use, closable banners for things to fix, name and password. Login protected, per-device lockout after wrong passwords. |

**Gentle on your router.** Some routers cut off a device that asks them a lot, so the
checks that ask the router (all the network addresses, router ports, deep scan, online
ports, risky services on your devices) run only when you press **Start**, and can be stopped. The other periodic checks
have their own "every…" setting in the dashboard (links, Bitcoin at most once every 10
minutes, Wi-Fi lookalikes, router identity, DNS), and the port checks their
speed in ports a minute. Each check itself runs as fast as it safely
can; if your router is touchy and cuts DogC off, space the checks out without touching
the code. Times are approximate: a check waits while another one runs.

Features that only make sense as instant alerts need Telegram. The checks (UPnP,
risky services, second router, Wi-Fi security) also work without it: results on
the dashboard and in the logs.

## For developers

- `src/`, `include/`: the firmware (PlatformIO, Arduino-ESP32 3.x).
- `web/`: the dashboard, login and setup pages. They're gzipped into the firmware
  by `tools/build_web.py` before each build.
- `tools/`: checks that run on the PC, no board needed. They use the real code:
  - `web_check/check.py` checks the pages (JavaScript syntax, element ids).
  - `nas_sim/` runs DogC ↔ NAS, with both firmwares' code.
  - `upnp_sim/` runs the UPnP, device and second-router checks against simulated routers.
- `installer/`: the web installer (esptool-js), published on GitHub Pages with the files
  of the latest release by `.github/workflows/pages.yml`.
- A release: raise `DOGC_VERSION` in `include/config.h`, run `python3 tools/release.py`
  (builds every board into `release/`), then
  `gh release create $(cat release/TAG) release/dogc* release/version.txt --title "DogC $(cat release/TAG)"`.
  Boards tell their owners; the web installer is redeployed.
- `DEV_NOTES.txt`: ideas for the next versions (Telegram commands…) and decisions to keep.

## Tested hardware and support

DogC is free and open source.

👉 **[Get what you need](https://www.zapirio.com/esp32-shop/)**: the boards DogC is tested on, ESP32 gadgets
and the **3D-print files of the DogC cases**. Buying from its links helps the project at no extra cost to you.

❤️ **[Support the project](https://brev.link/donation)**: a donation keeps it going.

Also on [YouTube](https://www.youtube.com/@Zapirio), [Telegram](https://t.me/zapirio) and [GitHub](https://github.com/Zapirio).

The same links are at the bottom of the dashboard.

## License

The code is released under the [Apache License 2.0](LICENSE): you may use,
change, share and sell it, keeping [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
The name **DogC** and the Zapirio brand are not part of that license, and the
3D-print files of the cases are sold separately. Everything about licenses,
names, 3D files and third-party software is in [`LICENSING.md`](LICENSING.md).

Use DogC only on networks you own or are allowed to check.
