# UPnP check and device checks simulation (on the PC)

Runs the **real** `src/monitor/upnp_watch.cpp` against fake routers that answer
the way the common families do:

| Scenario | What it checks |
|---|---|
| miniupnpd | OpenWrt / TP-Link / Asus style; ports opening and closing, messages only for new ones, banner ✕ |
| fritz | FRITZ!Box style: WANIPConnection refuses, WANPPPConnection answers; `&amp;` in descriptions |
| isp | chunked answers cutting tags in half, URLBase + relative control URL, prefixed SOAP tags |
| v2 | IGD version 2 only |
| off | no answer = UPnP off, then turned on later |
| two | a second UPnP device answers first: the router's list is used |
| many | more rules than DogC keeps |
| tv / tvonly | a TV answering every search first; UPnP off on the router with such a TV (must say "off") |
| keepalive | a router that doesn't close the connection after answering (stop at Content-Length) |
| bigdesc | an ISP modem with a description of 60+ KB |
| refused | the router refuses the list: the reason (HTTP code) is shown and logged |
| broken | the router answers but its description is missing |

```
./build.sh && ./upnp_sim        # all
./upnp_sim -v isp               # one, with every log line and message
```

Not covered: real routers' quirks we haven't met yet. If one doesn't work at
someone's home, add its answers here as a new fake router.

## lan_sim: risky services on the home devices, untrusted device at night

The **real** `src/monitor/lan_watch.cpp` with a fake home network and a fake clock:
findings remembered / closed / new, a home with nothing risky (one silent ✅),
a whole night of scans (arrivals, absences, a flaky device missing one scan,
trusted devices, devices already in the network scan's own message, daytime),
no Telegram, no clock, switched off, DogC starting in the middle of the night.

```
./lan_sim            ./lan_sim -v night
```

## dhcp_sim: second router check (another DHCP server, passive)

The **real** `src/monitor/dhcp_watch.cpp` with a fake lease, router and DNS:
learning, a fake DHCP server at a reconnection (🔴), no repeats every 10 min,
back to normal (✅), a DNS-only change seen by the 10-minute look (⚠️), two DNS
servers in the other order, no lease, a new router re-learned, switched off.

```
./dhcp_sim           ./dhcp_sim -v
```
