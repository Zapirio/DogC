#include "monitor/net_guard.h"
#include "core/timing.h"
#include "core/lwip_lock.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"

extern "C" {
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
  #include "lwip/ip4_addr.h"
}

SystemConfig* NetGuardModule::_cfg = nullptr;
NetGuardModule::Phase NetGuardModule::_phase = NetGuardModule::PH_IDLE;
bool NetGuardModule::_doCopy = false, NetGuardModule::_doRouterId = false, NetGuardModule::_doDns = false;
unsigned long NetGuardModule::_lastCopyMs = 0, NetGuardModule::_lastRouterIdMs = 0, NetGuardModule::_lastDnsMs = 0;
unsigned long NetGuardModule::_copyStartMs = 0;

String  NetGuardModule::_copies[NG_MAX_COPIES];
uint8_t NetGuardModule::_copyCount = 0;
String  NetGuardModule::_copySig = "";
uint8_t NetGuardModule::_known[NG_MAX_KNOWN][6];
uint8_t NetGuardModule::_knownCount = 0;

uint8_t NetGuardModule::_gwMac[6] = {0};
bool    NetGuardModule::_gwMacKnown = false;
bool    NetGuardModule::_routerIdAlarm = false;

int8_t NetGuardModule::_dnsState = -1;
String NetGuardModule::_dnsInfo = "";

// ============================================================================
// HELPERS
// ============================================================================
static bool due(unsigned long last, unsigned long interval) {
    return millis() - last >= interval;
}

static String hex12(const uint8_t* m) {
    char b[13];
    snprintf(b, sizeof(b), "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    return String(b);
}

// Parses 12 hex chars (separators allowed) into 6 bytes
static bool parseMacBytes(const String& s, uint8_t* out) {
    uint8_t n = 0, hi = 0;
    bool half = false;
    for (unsigned int i = 0; i < s.length() && n < 6; i++) {
        char c = s[i];
        if (!isxdigit((unsigned char)c)) continue;
        uint8_t v = isdigit((unsigned char)c) ? c - '0' : (toupper((unsigned char)c) - 'A' + 10);
        if (!half) { hi = v; half = true; }
        else       { out[n++] = (hi << 4) | v; half = false; }
    }
    return n == 6;
}

void NetGuardModule::begin(SystemConfig* cfg) {
    _cfg = cfg;

    // Real router MAC saved at first learning (so a reboot at the wrong time can't fool us)
    String gw = Storage.loadString("gw_mac", "");
    _gwMacKnown = gw.length() && parseMacBytes(gw, _gwMac);

    // Own access points (router, mesh nodes, extenders)
    String known = Storage.loadString("evil_known", "");
    _knownCount = 0;
    int pos = 0;
    while (pos < (int)known.length() && _knownCount < NG_MAX_KNOWN) {
        int end = known.indexOf(',', pos);
        if (end < 0) end = known.length();
        if (parseMacBytes(known.substring(pos, end), _known[_knownCount])) _knownCount++;
        pos = end + 1;
    }
}

String NetGuardModule::getGatewayMac() {
    return _gwMacKnown ? ArpScannerModule::formatMac(_gwMac) : String("not learned yet");
}

void NetGuardModule::resetGatewayBaseline() {
    _gwMacKnown = false;
    _routerIdAlarm  = false;
    Storage.saveString("gw_mac", "");
}

void NetGuardModule::resetCopyBaseline() {
    _knownCount = 0;
    _copyCount = 0;
    _copySig   = "";
    Storage.saveString("evil_known", "");
    _lastCopyMs = millis() - Timing::ms(Timing::WIFI_COPY);   // Learn right away
}

void NetGuardModule::abort() {
    if (_phase == PH_COPY_WAIT) WiFi.scanDelete();
    _phase = PH_IDLE;
}

bool NetGuardModule::isDue() {
    if (!_cfg) return false;
    if (_cfg->wifiCopyEnabled && due(_lastCopyMs, Timing::ms(Timing::WIFI_COPY))) return true;
    if (_cfg->routerIdEnabled     && due(_lastRouterIdMs, Timing::ms(Timing::ROUTER_ID)))     return true;
    if (_cfg->dnsCheckEnabled && due(_lastDnsMs, Timing::ms(Timing::DNS)))       return true;
    return false;
}

// ============================================================================
// STEP MACHINE: one action per call, the Wi-Fi scan is asynchronous
// ============================================================================
bool NetGuardModule::runStep() {
    if (!NetManager.isUplinkConnected()) {
        if (_phase == PH_COPY_WAIT) WiFi.scanDelete();
        _phase = PH_IDLE;
        return true;
    }

    if (_phase == PH_IDLE) {
        _doCopy = _cfg->wifiCopyEnabled && due(_lastCopyMs, Timing::ms(Timing::WIFI_COPY));
        _doRouterId = _cfg->routerIdEnabled     && due(_lastRouterIdMs, Timing::ms(Timing::ROUTER_ID));
        _doDns  = _cfg->dnsCheckEnabled && due(_lastDnsMs, Timing::ms(Timing::DNS));
        if (_doCopy) { startCopyScan(); _copyStartMs = millis(); _phase = PH_COPY_WAIT; return false; }
        if (_doRouterId) { _phase = PH_ROUTER_ID; return false; }
        if (_doDns)  { _phase = PH_DNS;  return false; }
        return true;
    }

    if (_phase == PH_COPY_WAIT) {
        if (WiFi.scanComplete() == WIFI_SCAN_RUNNING) {
            if (millis() - _copyStartMs < 15000UL) return false;
            WiFi.scanDelete();   // The driver never finished the scan: give up, try next time
        } else {
            finishCopyScan();
        }
        _lastCopyMs = millis();
        if (_doRouterId) { _phase = PH_ROUTER_ID; return false; }
        if (_doDns)  { _phase = PH_DNS;  return false; }
        _phase = PH_IDLE;
        return true;
    }

    if (_phase == PH_ROUTER_ID) {
        checkRouterId();
        _lastRouterIdMs = millis();
        if (_doDns) { _phase = PH_DNS; return false; }
        _phase = PH_IDLE;
        return true;
    }

    // PH_DNS
    checkDns();
    _lastDnsMs = millis();
    _phase = PH_IDLE;
    return true;
}

// ============================================================================
// WI-FI LOOKALIKES
// ============================================================================
void NetGuardModule::startCopyScan() {
    WiFi.scanDelete();
    WiFi.scanNetworks(true, false);    // async, hidden networks excluded
}

bool NetGuardModule::isKnown(const uint8_t* bssid) {
    for (uint8_t i = 0; i < _knownCount; i++) {
        if (memcmp(_known[i], bssid, 6) == 0) return true;
    }
    return false;
}

void NetGuardModule::saveKnown() {
    String csv;
    for (uint8_t i = 0; i < _knownCount; i++) {
        if (i) csv += ',';
        csv += hex12(_known[i]);
    }
    Storage.saveString("evil_known", csv);
}

void NetGuardModule::finishCopyScan() {
    int n = WiFi.scanComplete();
    if (n < 0) {
        WiFi.scanDelete();
        return;
    }

    const String& ssid   = _cfg->wifiSsid;
    bool ownHasPassword  = _cfg->wifiPass.length() > 0;
    uint8_t* current     = WiFi.BSSID();   // The access point we are connected to (authenticated: legit)

    // First scan after enabling: learn the user's own access points
    if (_knownCount == 0) {
        if (current) memcpy(_known[_knownCount++], current, 6);
        for (int i = 0; i < n && _knownCount < NG_MAX_KNOWN; i++) {
            if (WiFi.SSID(i) != ssid) continue;
            if (ownHasPassword && WiFi.encryptionType(i) == WIFI_AUTH_OPEN) continue;   // Never learn an open copy
            uint8_t* b = WiFi.BSSID(i);
            if (b && !isKnown(b)) memcpy(_known[_knownCount++], b, 6);
        }
        WiFi.scanDelete();
        saveKnown();
        ActivityLog.note("COPY", LVL_OK, "Learned " + String(_knownCount) + " access point(s) with your Wi-Fi name");
        return;
    }

    // The access point we are connected to is legit: remember it (e.g. a new mesh node)
    if (current && !isKnown(current) && _knownCount < NG_MAX_KNOWN) {
        memcpy(_known[_knownCount++], current, 6);
        saveKnown();
    }

    _copyCount = 0;
    String sig, tgList;
    AlertLevel worst = LVL_WARN;
    for (int i = 0; i < n && _copyCount < NG_MAX_COPIES; i++) {
        if (WiFi.SSID(i) != ssid) continue;
        uint8_t* b = WiFi.BSSID(i);
        if (!b) continue;
        bool open = ownHasPassword && WiFi.encryptionType(i) == WIFI_AUTH_OPEN;
        if (!open && isKnown(b)) continue;

        if (open) worst = LVL_DANGER;
        String mac = ArpScannerModule::formatMac(b);
        _copies[_copyCount++] = mac + (open ? " · open, no password!" : " · new access point") +
                                " · " + String(WiFi.RSSI(i)) + " dBm";
        tgList += "• `" + mac + "`" + (open ? " open, no password" : "") + " (" + String(WiFi.RSSI(i)) + " dBm)\n";
        sig += hex12(b) + (open ? "o," : ",");
    }
    WiFi.scanDelete();

    if (_copyCount == 0) {
        if (_copySig.length()) {
            ActivityLog.alert("COPY", "The suspicious copy of your Wi-Fi is gone", LVL_OK);
            TelegramQueue.enqueue("✅ *The suspicious copy of your Wi-Fi is gone*", LVL_OK);
        } else {
            ActivityLog.note("COPY", LVL_OK, "No copy of your Wi-Fi nearby");
        }
        _copySig = "";
        return;
    }

    if (sig == _copySig) {   // Same situation as last time: no new alert
        ActivityLog.note("COPY", worst, "Still " + String(_copyCount) + " suspicious copy of your Wi-Fi nearby");
        return;
    }
    _copySig = sig;

    String safeSsid = TelegramQueueManager::escapeMarkdown(ssid);
    if (worst == LVL_DANGER) {
        ActivityLog.alert("COPY", "Open copy of your Wi-Fi nearby: possible lookalike", LVL_DANGER);
        TelegramQueue.enqueue("🔴 *Careful: an open copy of your Wi-Fi is nearby!*\n\n"
                              "An access point without a password is using your network name \"" + safeSsid + "\":\n" + tgList +
                              "\nCopies like this are made to get Wi-Fi passwords. Don't connect to it, and if a device "
                              "suddenly asks for your Wi-Fi password again, don't type it.", LVL_DANGER);
    } else {
        ActivityLog.alert("COPY", "New access point with your Wi-Fi name", LVL_WARN);
        TelegramQueue.enqueue("⚠️ *New access point with your Wi-Fi name*\n\n" + tgList +
                              "\nIf you just added a Wi-Fi extender or mesh point, it's fine: turn the Wi-Fi Lookalike "
                              "Checker off and on in the dashboard to re-learn your access points. "
                              "Otherwise someone may be imitating your network.", LVL_WARN);
    }
}

// ============================================================================
// ROUTER IDENTITY (router MAC)
// ============================================================================
bool NetGuardModule::readGatewayMac(uint8_t* out) {
    IPAddress gw = WiFi.gatewayIP();
    TcpipCoreLock lock;
    for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
        ip4_addr_t* ip = nullptr;
        struct netif* nif = nullptr;
        struct eth_addr* eth = nullptr;
        if (etharp_get_entry(i, &ip, &nif, &eth) != 1) continue;
        if (IPAddress(ip4_addr_get_u32(ip)) == gw) {
            memcpy(out, eth->addr, 6);
            return true;
        }
    }
    return false;
}

void NetGuardModule::checkRouterId() {
    uint8_t mac[6];
    if (!readGatewayMac(mac)) return;   // Router not in the ARP table right now: try next time

    if (!_gwMacKnown) {
        memcpy(_gwMac, mac, 6);
        _gwMacKnown = true;
        Storage.saveString("gw_mac", ArpScannerModule::formatMac(mac));
        ActivityLog.note("ROUTER", LVL_OK, "Learned your router's MAC " + ArpScannerModule::formatMac(mac));
        return;
    }

    if (memcmp(mac, _gwMac, 6) == 0) {
        if (_routerIdAlarm) {
            _routerIdAlarm = false;
            ActivityLog.alert("ROUTER", "Router MAC back to normal", LVL_OK);
            TelegramQueue.enqueue("✅ *Your router is back to normal*\nIts MAC address matches the original again.", LVL_OK);
        }
        return;
    }

    if (_routerIdAlarm) return;   // Already reported
    _routerIdAlarm = true;
    String was = ArpScannerModule::formatMac(_gwMac);
    String now = ArpScannerModule::formatMac(mac);
    ActivityLog.alert("ROUTER", "Router identity changed: another device may be answering for it", LVL_DANGER);
    Storage.logEvent("ROUTER", "Gateway MAC changed from " + was + " to " + now);
    TelegramQueue.enqueue("🔴 *Your router's identity changed!*\n\n"
                          "Your router (" + WiFi.gatewayIP().toString() + ") suddenly answers from a different device:\n"
                          "• Was: `" + was + "`\n• Now: `" + now + "`\n\n"
                          "Someone on your network may be reading your traffic. "
                          "If you didn't just replace or reset your router, disconnect devices you don't know "
                          "and change your Wi-Fi password. If you did replace it, turn the check off and on to re-learn.", LVL_DANGER);
}

// ============================================================================
// WEBSITE ADDRESS (DNS) CHECK
// ============================================================================
void NetGuardModule::checkDns() {
    IPAddress ip;
    if (!WiFi.hostByName(NG_DNS_HOST, ip) || ip == IPAddress((uint32_t)0)) {
        _dnsInfo = "No answer from your DNS";
        ActivityLog.note("DNS", LVL_WARN, "DNS check: no answer, will retry");
        return;   // Keep the previous state: a missing answer isn't proof of tampering
    }

    _dnsInfo = String(NG_DNS_HOST) + " -> " + ip.toString();
    bool ok = (ip == IPAddress(1, 1, 1, 1) || ip == IPAddress(1, 0, 0, 1));

    if (ok) {
        if (_dnsState == 1) {
            ActivityLog.alert("DNS", "DNS back to normal", LVL_OK);
            TelegramQueue.enqueue("✅ *Your DNS is back to normal*", LVL_OK);
        } else {
            ActivityLog.note("DNS", LVL_OK, "DNS looks clean");
        }
        _dnsState = 0;
        return;
    }

    if (_dnsState == 1) return;   // Already reported
    _dnsState = 1;
    ActivityLog.alert("DNS", "DNS gives a wrong address: " + _dnsInfo, LVL_DANGER);
    TelegramQueue.enqueue("🔴 *Your DNS gives a wrong address*\n\n"
                          "A well-known address resolved to the wrong place:\n`" + _dnsInfo + "` (expected 1.1.1.1)\n\n"
                          "This can send you to fake websites. Check the DNS settings of your router: if you didn't "
                          "change them, someone may have tampered with it.", LVL_DANGER);
}
