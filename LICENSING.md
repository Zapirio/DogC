# DogC: licenses, names and what you may do

Everything about the licenses of DogC in one place. The legal text of the code's
license is in [`LICENSE`](LICENSE) (Apache License 2.0); the short notice to keep
is [`NOTICE`](NOTICE).

## 1. In short

| What | License | You may |
|---|---|---|
| **The code** (firmware, web pages, tools) | **Apache License 2.0** | use, change, share and sell it, also commercially, keeping `LICENSE` and `NOTICE` |
| **The name "DogC"**, "Zapirio" and their logos | © Zapirio, all rights reserved | use them freely for personal and non-commercial use; commercial use needs a license |
| **The 3D-print files of the cases** | sold separately by Zapirio, not in this repository | print them for yourself once bought; not share or sell them |
| **Third-party components** | their own licenses (section 5) | as their licenses say |

DogC is made and kept going by Zapirio. It is free: if it is useful to you,
a [donation](https://brev.link/donation) or a case from the
[shop](https://www.zapirio.com/esp32-shop/) is what keeps it going.

## 2. The code: Apache License 2.0

Copyright 2026 Zapirio. Licensed under the Apache License, Version 2.0: you may
not use these files except in compliance with the License, a copy of which is in
[`LICENSE`](LICENSE) and at http://www.apache.org/licenses/LICENSE-2.0.

This covers everything in this repository that is code or text: `src/`,
`include/`, `web/`, `updater/`, `installer/` (except `installer/esptool-js/`,
section 5), `tools/`, `.github/`, `platformio.ini`, `partitions_dogc.csv`, the
documentation. The firmware images of the releases (DogC, the DogC Updater) are
built from it.

**You may**, also for money: use DogC, change it, build it into your own
products, share it, sell boards with it.

**Conditions** (from the License, section 4):
- Give a copy of `LICENSE` to whoever receives the code or the firmware from you.
- Keep the `NOTICE` file (or its text) in what you distribute.
- Mark the files you changed.
- Keep the copyright and license notices in the files.

**No warranty** (sections 7 and 8): DogC is provided "as is". It helps you watch
your home network, but it can't promise to see every intruder, device or
attack, and it isn't a replacement for keeping your router and devices up to
date. Zapirio is not liable for damages coming from its use.

## 3. The name "DogC" and the brand

The **code** is free; the **name** is not part of the Apache License (Apache 2.0,
section 6, does not grant trademarks). **DogC**, **Zapirio**, their logos and
names that look like them belong to Zapirio. The same names are listed in the
sister project QuasiOS (`TRADEMARKS.md` there): DogC also appears as a
character of QuasiPets, and that drawing is QuasiOS artwork, not part of this
repository.

**Free, without asking:**
- Build and run the official firmware, name included, on your own boards, for
  yourself, your family, school, club or non-profit.
- Share the **unchanged** project for non-commercial purposes.
- Show it and talk about it: articles, videos, reviews, tutorials, lessons,
  screenshots.
- Say, in plain text, that your product **works with DogC** (describing
  compatibility).

**Needs a commercial license from Zapirio:**
- Selling, renting or giving away as part of a business **boards, kits or
  devices called DogC** or running the official firmware with the DogC name,
  including the **unchanged official firmware**.
- Using the name in a product name, packaging, store page, advertising or a
  paid service.

**Your own version, without a license:** the code is yours under Apache 2.0,
also commercially, if you **give your version its own name** (not DogC, nor
something that looks like it) and your own logo. Keep the `NOTICE` file; saying
where it comes from is welcome: *"based on DogC by Zapirio"*, with a link.
Nothing here limits changing, rebuilding or relinking the firmware (the LGPL of
the Arduino core, section 5): it only covers the name.

**Never:** present a changed or different product as the official DogC or as
made or approved by Zapirio; use the name in domain names, app stores or
social accounts that look official; use it for malware, scams or anything
illegal.

## 4. The 3D-print files of the cases

The cases for DogC are designed by Zapirio and their 3D-print files (STL, 3MF,
STEP...) are **sold separately** in the [shop](https://www.zapirio.com/esp32-shop/).
They are **not** in this repository and **not** under the Apache License.

Unless the shop page says otherwise, buying them lets you:
- print them as many times as you like **for yourself**, for your own DogC
  boards, and change them for your own use;
- **not** share, upload or resell the files (changed ones included), and not
  sell printed cases, without a license from Zapirio.

You are of course free to design and share or sell **your own** cases for DogC.

## 5. Third-party software

The DogC firmware and the DogC Updater are built with the components below. Their licenses allow
publishing this project and distributing the firmware with the conditions
noted. Firmware images must be distributed together with this file, `LICENSE`,
`NOTICE` and the source code of this project.

### Built into the firmware

| Component | License | Conditions |
|---|---|---|
| Arduino core for ESP32 (Espressif): WiFi, WebServer, HTTPClient, Preferences, LittleFS, DNSServer, ESPmDNS, BLE | LGPL-2.1-or-later | Linked statically: the full source of this project is published, so anyone can rebuild and relink the firmware. Keep it that way for every binary you distribute. |
| ESP-IDF (Espressif): Wi-Fi and Bluetooth drivers, ESP-NOW, NVS, mDNS, partitions | Apache-2.0 | Keep the notices; include the license text with binaries. |
| NimBLE Bluetooth stack (Apache Mynewt), in ESP-IDF | Apache-2.0 | As above. |
| mbedTLS (TLS for Telegram and HTTPS; ECDH, AES-GCM, SHA-256 for the NAS link) | Apache-2.0 | As above. |
| lwIP (TCP/IP, ARP, DHCP) | BSD-3-Clause | Keep the copyright notice and disclaimer. |
| FreeRTOS | MIT | Keep the copyright notice. |
| littlefs (ARM) and esp_littlefs (joltwallet) | BSD-3-Clause / MIT | Keep the copyright notices. |
| newlib C library | BSD-style | Keep the notices. |

### Data inside the firmware

| What | Note |
|---|---|
| Root certificates in `include/core/telegram_ca.h` (Go Daddy Root Certificate Authority - G2 and the chain Telegram uses) | Public certificates, included so DogC can check it really talks to Telegram. |
| The root certificate bundle of the Arduino core / ESP-IDF (`x509_crt_bundle`, from the Mozilla CA list), used by Link Checking and Bitcoin Watch | Mozilla CA certificate data, MPL-2.0; included unchanged by the framework. |
| The port list and service descriptions of the port check, the vendor names of devices | Facts and descriptions written for this project. |

### In the web installer (`installer/`, zapirio.github.io/DogC)

| Component | License | Note |
|---|---|---|
| esptool-js 0.7.1 (Espressif), `installer/esptool-js/bundle.js`, unchanged | Apache-2.0 | Its license is next to it (`LICENSE`). |
| pako 2.1.0 and atob-lite 2.0.0, inlined in that bundle | MIT | Their licenses are next to it (`LICENSE-pako`, `LICENSE-atob-lite.md`). |

The installer site also serves the firmware files of the latest release, with this
file, `LICENSE` and `NOTICE` in the release's zips and the source on GitHub.

### Used only on the computer

| Component | Used by | License |
|---|---|---|
| PlatformIO, esptool, GitHub CLI | building, flashing and releasing (`tools/release.py`) | Apache-2.0 / GPL-2.0 (tools, not distributed with the firmware) |
| Python | `tools/build_web.py`, `tools/web_check/` | PSF |
| mbedTLS 3.6.2 (downloaded by the script, not in this repository) | `tools/nas_sim/` (PC simulation of the NAS link) | Apache-2.0 |
| QuasiOS's own source (read from the sister project, not copied here) | `tools/nas_sim/` | Apache-2.0 |

### Services DogC can talk to

They are not part of DogC and have their own terms; DogC only uses them when
you turn on the feature that needs them: **Telegram** (alerts, with your own
bot), **GitHub** (the daily check for a new version, and the download when you
press Install in System › Update; nothing about you or your network is sent),
**mempool.space** or your own Bitcoin node (Bitcoin Watch), the sites
you list in Link Checking, and **QuasiPC/QuasiOS** (NAS Backup, over ESP-NOW).
The shared link protocol `include/core/nas_link_proto.h` is the same file as in
QuasiOS, by the same author, under Apache-2.0.

### Emoji and icons

The pages use emoji, drawn by the viewer's own device fonts; no icon or font
files are included. The names YouTube, Telegram and GitHub in the page footer
are plain text links.

## 6. Use it on your own network

DogC looks at the network it is connected to: it lists the devices, knocks on
the router's ports, reads its UPnP list, listens for Bluetooth devices and
offers fake services as a trap. Do this **only on networks you own or are
allowed to check**: scanning other people's networks may be illegal where you
live. The checks are slow and rare on purpose, so routers don't take DogC for
an attacker.

## 7. Contributing

Code sent to this project (pull requests, patches) is accepted under the
Apache License 2.0, as section 5 of the License says. Logos, case designs or
other artwork are accepted only if their author gives Zapirio the rights to
use and license them, commercially included: say so in the pull request.

## 8. Support the project, keep the links

The DogC dashboard has **Shop** and **Donate** buttons at the bottom, like
QuasiOS: they keep the project going. This is a kind request, not a condition
of the License: if your version is based on DogC, please keep a link to the
original project, its [shop](https://www.zapirio.com/esp32-shop/) and its
[donations page](https://brev.link/donation).

## 9. Contact

Commercial licenses, questions and permissions: https://www.zapirio.com, or
open an issue on the project's GitHub page.
