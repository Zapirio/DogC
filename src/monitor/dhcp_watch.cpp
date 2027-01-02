#include "monitor/dhcp_watch.h"
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include "core/lwip_lock.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"

extern "C" {
  #include "lwip/dhcp.h"
  #include "lwip/netif.h"
  #include "lwip/udp.h"
  #include "lwip/pbuf.h"
  #include "lwip/ip.h"
}
#include "security/arp_scanner.h"

namespace DhcpWatchModule {

static SystemConfig* _cfg = nullptr;
static bool     _connected = false, _checkedLink = false;
static uint32_t _connectedAt = 0, _lastCheckMs = 0;
static uint8_t  _state = 0;
static uint32_t _srv = 0, _gw = 0, _dns1 = 0, _dns2 = 0;      // Seen now
static uint32_t _alerted = 0;                                 // Signature of the last change reported
static const uint32_t SETTLE_MS = 5000UL, EVERY_MS = 600000UL;

// ---------- 🧪 the active check (on request) ----------
static const uint32_t PROBE_MS = 4000UL;
static const uint8_t  MAX_SERVERS = 4;
struct Offer { uint32_t server, from, offered; };
static Offer    s_off[MAX_SERVERS];
static volatile uint8_t s_offN = 0;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static struct udp_pcb* s_pcb = nullptr;
static struct udp_pcb* s_dhcpPcb = nullptr;     // DogC's own DHCP client
static bool     s_dhcpHadReuse = false;
static uint32_t s_xid = 0, s_probeAt = 0;
static uint8_t  s_probe = 0;
static String   s_probeTxt;

// The DHCP server that gave DogC its current address (0 = none: static address, not bound yet)
static uint32_t dhcpServer() {
    esp_netif_t* n = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = n ? (struct netif*)esp_netif_get_netif_impl(n) : nullptr;
    if (!nif) return 0;
    TcpipCoreLock lock;
    if (!dhcp_supplied_address(nif)) return 0;
    struct dhcp* d = netif_dhcp_data(nif);
    return d ? ip4_addr_get_u32(ip_2_ip4(&d->server_ip_addr)) : 0;
}

static String ip(uint32_t v) { return v ? IPAddress(v).toString() : String("-"); }

String info() {
    if (!_srv) return String();
    String s = "DHCP " + ip(_srv) + " · router " + ip(_gw) + " · DNS " + ip(_dns1);
    if (_dns2 && _dns2 != _dns1) s += ", " + ip(_dns2);
    return s;
}

uint8_t state() { return _state; }

void resetBaseline() {
    Storage.saveUInt("dh_srv", 0);
    Storage.saveUInt("dh_gw", 0);
    Storage.saveUInt("dh_dns", 0);
    Storage.saveUInt("dh_dns2", 0);
    _state = 0;
    _alerted = 0;
    _checkedLink = false;                    // Learn at the next look (in a few seconds)
    _connectedAt = millis();
}

static void check() {
    uint32_t srv = dhcpServer();
    if (!srv) return;                        // No DHCP lease right now: nothing to compare
    _srv  = srv;
    _gw   = (uint32_t)WiFi.gatewayIP();
    _dns1 = (uint32_t)WiFi.dnsIP(0);
    _dns2 = (uint32_t)WiFi.dnsIP(1);

    uint32_t lSrv = Storage.loadUInt("dh_srv", 0), lGw = Storage.loadUInt("dh_gw", 0);
    uint32_t lDns = Storage.loadUInt("dh_dns", 0), lDns2 = Storage.loadUInt("dh_dns2", 0);

    if (!lSrv) {                             // First look: learn the normal values
        Storage.saveUInt("dh_srv", _srv);
        Storage.saveUInt("dh_gw", _gw);
        Storage.saveUInt("dh_dns", _dns1);
        Storage.saveUInt("dh_dns2", _dns2);
        _state = 1;
        ActivityLog.note("DHCP", LVL_OK, "Learned your network settings: " + info());
        if (Storage.loadUInt("dh_init", 0) == 0) {
            Storage.saveUInt("dh_init", 1);
            TelegramQueue.enqueue("✅ *Unexpected network settings check*\n\nLearned how your network hands out addresses:\n" +
                                  info() + "\n\nIf another device ever answers in place of your router, I'll tell you.", LVL_OK);
        }
        return;
    }

    // Two DNS servers in any order are the same thing
    bool dnsSame = (_dns1 == lDns && _dns2 == lDns2) || (_dns1 == lDns2 && _dns2 == lDns);
    bool srvSame = _srv == lSrv, gwSame = _gw == lGw;
    if (srvSame && gwSame && dnsSame) {
        if (_state == 2) {
            ActivityLog.alert("DHCP", "Network settings back to normal", LVL_OK);
            TelegramQueue.enqueue("✅ *Your network settings are back to normal*\n" + info(), LVL_OK);
        }
        _state = 1;
        _alerted = 0;
        return;
    }

    _state = 2;
    uint32_t sig = _srv ^ (_gw * 31) ^ (_dns1 * 131) ^ (_dns2 * 1031);
    if (sig == _alerted) return;             // Already reported this exact situation
    _alerted = sig;

    AlertLevel lv = (!srvSame || !gwSame) ? LVL_DANGER : LVL_WARN;
    String what;
    if (!srvSame) what += "• Address given by: " + ip(_srv) + " (normally " + ip(lSrv) + ")\n";
    if (!gwSame)  what += "• Router: " + ip(_gw) + " (normally " + ip(lGw) + ")\n";
    if (!dnsSame) what += "• DNS: " + ip(_dns1) + (_dns2 && _dns2 != _dns1 ? ", " + ip(_dns2) : String()) +
                          " (normally " + ip(lDns) + (lDns2 && lDns2 != lDns ? ", " + ip(lDns2) : String()) + ")\n";
    ActivityLog.alert("DHCP", lv == LVL_DANGER ? "Network settings came from a different device: possible second router"
                                               : "The DNS servers of your network changed", lv);
    String msg = lv == LVL_DANGER
        ? "🔴 *Possible second router on your network*\n\nWhen DogC joined your Wi-Fi, its settings came from "
          "a different device than usual:\n" + what +
          "\nA device pretending to be your router can read and redirect the traffic of everything that connects "
          "to it, not only DogC. If you didn't replace or reset your router, look for unknown devices and "
          "change your Wi-Fi password. If you did, turn this check off and on to learn the new settings."
        : "⚠️ *Your network's DNS changed*\n\n" + what +
          "\nThe DNS decides where website names lead. It can change after a router update or a change by your "
          "provider; it can also be a sign of tampering. If you didn't change anything, check your router's DNS "
          "settings. To accept the new values, turn this check off and on.";
    TelegramQueue.enqueue(msg, lv);
}

// Runs in the network task: a DHCPOFFER for our question (same transaction id)
static void onOffer(void*, struct udp_pcb*, struct pbuf* p, const ip_addr_t* addr, u16_t) {
    uint8_t b[300];
    u16_t n = pbuf_copy_partial(p, b, sizeof(b), 0);
    pbuf_free(p);
    if (n < 240 || b[0] != 2) return;                               // A reply
    uint32_t xid = (uint32_t)b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7];
    if (xid != s_xid || b[236] != 99 || b[237] != 130 || b[238] != 83 || b[239] != 99) return;
    uint8_t type = 0;
    uint32_t server = 0;
    for (u16_t i = 240; i + 1 < n && b[i] != 255;) {               // Options
        if (b[i] == 0) { i++; continue; }
        uint8_t code = b[i], len = b[i + 1];
        if (i + 2 + len > n) break;
        if (code == 53 && len == 1) type = b[i + 2];
        if (code == 54 && len == 4) memcpy(&server, b + i + 2, 4);   // Server identifier (network order = lwIP order)
        i += 2 + len;
    }
    if (type != 2) return;                                          // DHCPOFFER only
    uint32_t from = addr ? ip4_addr_get_u32(ip_2_ip4(addr)) : 0, offered;
    memcpy(&offered, b + 16, 4);
    if (!server) server = from;
    portENTER_CRITICAL(&s_mux);
    bool known = false;
    for (uint8_t i = 0; i < s_offN && !known; i++) known = s_off[i].server == server;
    if (!known && s_offN < MAX_SERVERS) s_off[s_offN++] = {server, from, offered};
    portEXIT_CRITICAL(&s_mux);
}

static void probeCleanup() {
    TcpipCoreLock lock;
    if (s_pcb) { udp_remove(s_pcb); s_pcb = nullptr; }
    if (s_dhcpPcb && !s_dhcpHadReuse) ip_reset_option(s_dhcpPcb, SOF_REUSEADDR);   // As it was
    s_dhcpPcb = nullptr;
}

bool startProbe(String& err) {
    if (s_probe == 1) { err = "Already checking, wait a few seconds."; return false; }
    if (!NetManager.isUplinkConnected()) { err = "DogC must be connected to your Wi-Fi."; return false; }
    esp_netif_t* en = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = en ? (struct netif*)esp_netif_get_netif_impl(en) : nullptr;
    if (!nif) { err = "This check isn't possible on this board right now."; return false; }

    // The question: a standard DHCPDISCOVER, asking for a broadcast answer
    uint8_t m[300] = {0};
    m[0] = 1; m[1] = 1; m[2] = 6;                                   // Request, Ethernet, MAC length
    s_xid = esp_random();
    m[4] = s_xid >> 24; m[5] = s_xid >> 16; m[6] = s_xid >> 8; m[7] = s_xid;
    m[10] = 0x80;                                                   // "Answer by broadcast"
    WiFi.macAddress(m + 28);
    m[236] = 99; m[237] = 130; m[238] = 83; m[239] = 99;            // Magic cookie
    uint8_t* o = m + 240;
    *o++ = 53; *o++ = 1; *o++ = 1;                                  // DHCPDISCOVER
    *o++ = 55; *o++ = 3; *o++ = 1; *o++ = 3; *o++ = 6;              // Asks for mask, router, DNS
    *o++ = 255;

    portENTER_CRITICAL(&s_mux);
    s_offN = 0;
    portEXIT_CRITICAL(&s_mux);
    {
        TcpipCoreLock lock;
        // Share port 68 with DogC's own DHCP client for a moment
        s_dhcpPcb = nullptr;
        for (struct udp_pcb* u = udp_pcbs; u; u = u->next) if (u->local_port == 68) { s_dhcpPcb = u; break; }
        if (s_dhcpPcb) {
            s_dhcpHadReuse = ip_get_option(s_dhcpPcb, SOF_REUSEADDR);
            ip_set_option(s_dhcpPcb, SOF_REUSEADDR);
        }
        s_pcb = udp_new();
        if (s_pcb) {
            ip_set_option(s_pcb, SOF_REUSEADDR | SOF_BROADCAST);
            if (udp_bind(s_pcb, IP_ADDR_ANY, 68) != ERR_OK) { udp_remove(s_pcb); s_pcb = nullptr; }
        }
        if (s_pcb) {
            udp_recv(s_pcb, onOffer, nullptr);
            struct pbuf* p = pbuf_alloc(PBUF_TRANSPORT, sizeof(m), PBUF_RAM);
            if (p) {
                memcpy(p->payload, m, sizeof(m));
                udp_sendto_if(s_pcb, p, IP_ADDR_BROADCAST, 67, nif);
                pbuf_free(p);
            }
        }
    }
    if (!s_pcb) {
        probeCleanup();
        s_probe = 2;
        s_probeTxt = "This check isn't possible on this board: the network stack didn't let DogC listen.";
        err = s_probeTxt;
        return false;
    }
    s_probe = 1;
    s_probeAt = millis();
    s_probeTxt = "Listening…";
    ActivityLog.add("DHCP", true, "Looking for a second router (asked the network for an address)");
    return true;
}

static void finishProbe() {
    probeCleanup();
    Offer off[MAX_SERVERS];
    uint8_t n;
    portENTER_CRITICAL(&s_mux);
    n = s_offN;
    memcpy(off, s_off, sizeof(off));
    portEXIT_CRITICAL(&s_mux);
    s_probe = 2;

    uint32_t gw = (uint32_t)WiFi.gatewayIP(), learned = Storage.loadUInt("dh_srv", 0), mine = dhcpServer();
    auto legit = [&](uint32_t s) { return s == gw || s == learned || s == mine; };
    auto who = [](uint32_t a) { String mac; return ArpScannerModule::describeIp(a, mac); };
    if (!n) {
        s_probeTxt = "⚠️ Nobody answered. Some routers don't answer a device that already has an address: that's not a problem in itself.";
        ActivityLog.add("DHCP", true, "Second router check: nobody answered");
        return;
    }
    String fakes, list, ips;
    uint8_t fakeN = 0;
    for (uint8_t i = 0; i < n; i++) {
        bool ok = legit(off[i].server);
        if (list.length()) { list += ", "; ips += ", "; }
        list += IPAddress(off[i].server).toString() + (ok ? " (your router)" : "");
        ips  += IPAddress(off[i].server).toString();
        if (!ok) { fakeN++; fakes += "• " + who(off[i].server) + (off[i].from && off[i].from != off[i].server ? ", sent from " + IPAddress(off[i].from).toString() : String()) + "\n"; }
    }
    if (!fakeN) {
        s_probeTxt = "✅ Only your router answered (" + ips + ").";
        ActivityLog.add("DHCP", true, "Second router check: only your router answered");
        return;
    }
    s_probeTxt = "🔴 " + String(n) + " device" + (n > 1 ? "s" : "") + " answered: " + list +
                 ". A device that isn't your router is handing out addresses.";
    ActivityLog.alert("DHCP", "Second router found: " + String(fakeN) + " device(s) hand out addresses besides your router", LVL_DANGER);
    TelegramQueue.enqueue("🔴 *Second router found on your network*\n\nWhen DogC asked \"who gives me an address?\", "
                          "this answered besides your router:\n" + fakes +
                          "\nA device handing out addresses can pretend to be your router and read or redirect the traffic "
                          "of the devices that join your Wi-Fi. If it isn't a second router or a mesh point you set up, "
                          "disconnect it and change your Wi-Fi password.", LVL_DANGER);
}

uint8_t probeState() { return s_probe; }
String  probeResult() { return s_probeTxt; }

void begin(SystemConfig* cfg) { _cfg = cfg; }

void loop() {
    uint32_t now = millis();
    if (s_probe == 1 && now - s_probeAt >= PROBE_MS) finishProbe();
    if (!_cfg || !_cfg->isConfigured || !_cfg->dhcpWatchEnabled) return;
    bool up = NetManager.isUplinkConnected();
    if (up != _connected) {                  // A new connection: look once it settled
        _connected = up;
        _connectedAt = now;
        _checkedLink = false;
    }
    if (!up) return;
    if (!_checkedLink) {
        if (now - _connectedAt < SETTLE_MS) return;
        _checkedLink = true;
        _lastCheckMs = now;
        check();
    } else if (now - _lastCheckMs >= EVERY_MS) {   // A renewed address: costs nothing to look
        _lastCheckMs = now;
        check();
    }
}

}  // namespace DhcpWatchModule
