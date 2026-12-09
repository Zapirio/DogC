#include "monitor/lan_watch.h"
#include "core/timing.h"
#include "core/probe_gate.h"
#include <WiFi.h>
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"

SystemConfig* LanWatchModule::_cfg = nullptr;
uint32_t LanWatchModule::_lastSec = 0;

// ---------------------------------------------------------------------------
// The ports. Left out on purpose: SMB, SSH, RTSP cameras (often legit at home).
// ---------------------------------------------------------------------------
struct RiskyPort { uint16_t port; uint8_t level; const char* name; const char* note; };
static const RiskyPort PORTS[LANP_PORTS] = {
    {23,   LVL_DANGER, "Telnet",         "old remote login without encryption, a classic way in for malware (Mirai)"},
    {2323, LVL_DANGER, "Telnet (2323)",  "the second Telnet port malware uses on cameras and routers"},
    {5555, LVL_DANGER, "Android ADB",    "remote control of an Android device or TV box, often abused by malware"},
    {21,   LVL_WARN,   "FTP",            "file sharing without encryption: fine if you use it"},
    {3389, LVL_WARN,   "Remote Desktop", "Windows remote control: fine if you use it"},
    {5900, LVL_WARN,   "VNC",            "remote screen control: fine if you use it"},
    {1883, LVL_WARN,   "MQTT",           "smart-home messages without encryption: fine for a home server you set up"},
};
static const uint32_t LANP_FIRST_MS   = 1800000UL;    // First run 30 min after start (the network scan ran by then)
static const uint16_t LANP_TIMEOUT_MS = 250;
static const uint8_t  LANP_SEEN_MAX   = 64;

struct Found { uint8_t mac[6]; uint8_t mask; };
static Found   s_found[MAX_LAN_DEVICES];        // Published results (what the dashboard shows)
static uint8_t s_foundN = 0;

// While a check runs (heap)
struct Target { uint32_t ip; uint8_t mac[6]; uint8_t mask; };
static Target*  s_t = nullptr;
static uint8_t  s_tN = 0, s_dev = 0, s_port = 0;
static bool     s_running = false, s_ranOnce = false;
static uint32_t s_lastRunMs = 0;

static uint32_t nowSec() { return millis() / 1000; }

void LanWatchModule::begin(SystemConfig* cfg) { _cfg = cfg; }

uint8_t LanWatchModule::maskOf(const uint8_t* mac) {
    for (uint8_t i = 0; i < s_foundN; i++) if (!memcmp(s_found[i].mac, mac, 6)) return s_found[i].mask;
    return 0;
}
String LanWatchModule::servicesOf(uint8_t mask) {
    String s;
    for (uint8_t b = 0; b < LANP_PORTS; b++) if (mask & (1 << b)) { if (s.length()) s += ", "; s += PORTS[b].name; }
    return s;
}
uint8_t LanWatchModule::levelOf(uint8_t mask) {
    uint8_t lv = LVL_OK;
    for (uint8_t b = 0; b < LANP_PORTS; b++) if ((mask & (1 << b)) && PORTS[b].level > lv) lv = PORTS[b].level;
    return lv;
}
uint8_t LanWatchModule::foundCount() { return s_foundN; }
uint8_t LanWatchModule::dangerCount() {
    uint8_t n = 0;
    for (uint8_t i = 0; i < s_foundN; i++) n += levelOf(s_found[i].mask) == LVL_DANGER;
    return n;
}
uint8_t LanWatchModule::progress() {
    if (!s_running || !s_tN) return 100;
    return (uint8_t)(((uint32_t)s_dev * LANP_PORTS + s_port) * 100UL / ((uint32_t)s_tN * LANP_PORTS));
}

uint32_t LanWatchModule::etaSec() {
    if (!s_running || !s_tN || s_dev >= s_tN) return 0;
    uint32_t left = ((uint32_t)(s_tN - s_dev) * LANP_PORTS) - s_port;
    return left * (PROBE_GAP_MS / 1000UL);
}

bool LanWatchModule::isDue() {
    if (!_cfg || !_cfg->lanPortsEnabled || ArpScannerModule::getLastScanSec() == 0) return false;
    uint32_t now = millis();
    if (!s_ranOnce) return now >= LANP_FIRST_MS;
    return now - s_lastRunMs >= Timing::ms(Timing::LANP);
}

void LanWatchModule::abort() {
    delete[] s_t;
    s_t = nullptr;
    s_tN = 0;
    s_running = false;
    s_ranOnce = true;
    s_lastRunMs = millis();
}

static bool tcpOpen(uint32_t ip, uint16_t port) {
    WiFiClient c;
    bool open = c.connect(IPAddress(ip), port, LANP_TIMEOUT_MS);
    if (open) c.stop();
    return open;
}

// "Telnet on Camera (192.168.1.40): old remote login..."
static String lineFor(const Target& t, uint8_t bit) {
    String mac;
    String who = ArpScannerModule::describeIp(t.ip, mac);
    return String(PORTS[bit].level == LVL_DANGER ? "🔴 " : "⚠️ ") + PORTS[bit].name + " open on " + who + ": " + PORTS[bit].note;
}

static void finishCheck() {
    // What was already reported (flash: device MAC + port bit, 7 bytes each)
    struct Seen { uint8_t mac[6]; uint8_t bit; };
    Seen* seen = new (std::nothrow) Seen[LANP_SEEN_MAX];
    uint8_t seenN = 0;
    if (seen) {
        File f = LittleFS.open(PATH_LANP_SEEN, FILE_READ);
        if (f) { seenN = f.read((uint8_t*)seen, sizeof(Seen) * LANP_SEEN_MAX) / sizeof(Seen); f.close(); }
    }
    bool firstEver = Storage.loadUInt("lanp_init", 0) == 0;
    String lines;
    uint8_t newN = 0, listed = 0, open = 0;
    AlertLevel worst = LVL_WARN;
    bool seenDirty = false;

    for (uint8_t i = 0; i < s_tN; i++) {
        const Target& t = s_t[i];
        uint8_t before = LanWatchModule::maskOf(t.mac);
        for (uint8_t b = 0; b < LANP_PORTS; b++) {
            bool now = t.mask & (1 << b), was = before & (1 << b);
            if (now) open++;
            if (now && !was) ActivityLog.add("LANP", PORTS[b].level != LVL_DANGER, lineFor(t, b));
            if (!now && was) {
                String mac;
                ActivityLog.add("LANP", true, String(PORTS[b].name) + " closed on " + ArpScannerModule::describeIp(t.ip, mac));
            }
            if (!now) continue;
            bool known = false;
            for (uint8_t j = 0; j < seenN && !known; j++) known = !memcmp(seen[j].mac, t.mac, 6) && seen[j].bit == b;
            if (known || !seen) continue;
            if (seenN >= LANP_SEEN_MAX) { memmove(seen, seen + 1, sizeof(Seen) * (LANP_SEEN_MAX - 1)); seenN--; }
            memcpy(seen[seenN].mac, t.mac, 6);
            seen[seenN++].bit = b;
            seenDirty = true;
            newN++;
            if (PORTS[b].level == LVL_DANGER) worst = LVL_DANGER;
            if (listed < 8) { lines += TelegramQueueManager::escapeMarkdown(lineFor(t, b)) + "\n"; listed++; }
        }
    }
    if (seenDirty) {
        File f = LittleFS.open(PATH_LANP_SEEN, FILE_WRITE);
        if (f) { f.write((const uint8_t*)seen, sizeof(Seen) * seenN); f.close(); }
    }
    delete[] seen;

    // Publish (devices not in this round keep no result: they were offline)
    s_foundN = 0;
    for (uint8_t i = 0; i < s_tN && s_foundN < MAX_LAN_DEVICES; i++) {
        if (!s_t[i].mask) continue;
        memcpy(s_found[s_foundN].mac, s_t[i].mac, 6);
        s_found[s_foundN++].mask = s_t[i].mask;
    }

    ActivityLog.note("LANP", open ? (LanWatchModule::dangerCount() ? LVL_DANGER : LVL_WARN) : LVL_OK,
                     String(s_tN) + " devices checked: " +
                     (open ? String(open) + " risky service(s) open" : String("no risky service open")));

    if (firstEver) {
        Storage.saveUInt("lanp_init", 1);
        if (!newN) {
            TelegramQueue.enqueue("✅ *Risky services on your devices*\n\nI checked " + String(s_tN) +
                                  " devices on your network: none of them has Telnet, remote desktop, VNC, network ADB, "
                                  "FTP or MQTT open. Everything looks fine to me.", LVL_OK);
            return;
        }
    }
    if (newN) {
        String msg = String(worst == LVL_DANGER ? "🔴" : "⚠️") + " *Risky service" + (newN > 1 ? "s" : "") +
                     " on your devices*\n\n" + lines;
        if (newN > listed) msg += "...and " + String(newN - listed) + " more (see the dashboard)\n";
        msg += worst == LVL_DANGER
            ? "\n🔴 These are typical ways in for malware: if you don't use them, turn them off in the device's "
              "settings, update it, or disconnect it."
            : "\nFine if you use them yourself. Otherwise turn them off in the device's settings.";
        ActivityLog.alert("LANP", String(newN) + " risky service(s) found on your devices", worst);
        TelegramQueue.enqueue(msg, worst);
    }
}

bool LanWatchModule::runStep() {
    if (!NetManager.isUplinkConnected()) { abort(); return true; }
    if (!s_running) {
        s_ranOnce = true;
        s_lastRunMs = millis();
        // The devices of the last network scan, without DogC and the router
        uint8_t n = ArpScannerModule::getDeviceCount();
        s_t = n ? new (std::nothrow) Target[n] : nullptr;
        if (!s_t) return true;
        IPAddress gw = WiFi.gatewayIP();
        s_tN = 0;
        for (uint8_t i = 0; i < n; i++) {
            const LanDevice& d = ArpScannerModule::getDevice(i);
            if (IPAddress(d.ip) == gw) continue;
            s_t[s_tN].ip = d.ip;
            memcpy(s_t[s_tN].mac, d.mac, 6);
            s_t[s_tN++].mask = 0;
        }
        s_dev = s_port = 0;
        s_running = true;
        return false;
    }
    if (s_dev < s_tN) {                                   // One port per step: never blocks for long
        if (!ProbeGate::take()) return false;             // One probe of the network at a time, for all of DogC
        if (tcpOpen(s_t[s_dev].ip, PORTS[s_port].port)) s_t[s_dev].mask |= 1 << s_port;
        if (++s_port >= LANP_PORTS) { s_port = 0; s_dev++; }
        return false;
    }
    finishCheck();
    _lastSec = nowSec() | 1;
    delete[] s_t;
    s_t = nullptr;
    s_tN = 0;
    s_running = false;
    return true;
}

// ---------------------------------------------------------------------------
// 🌙 Night watch
// ---------------------------------------------------------------------------
struct NightEntry { uint32_t lastSec; uint16_t night; uint8_t mac[6]; };   // 12 bytes
static NightEntry s_night[MAX_LAN_DEVICES];   // Untrusted devices: when last seen, last night reported
static uint8_t    s_nightN = 0;
static bool       s_seeded = false;
// Away this long, then back = an arrival: at least 1 h, and at least 2 network scans
// (their interval is chosen by the user), so a device is never "new" just because it was
// seen one scan later.
static uint32_t absentSec() {
    uint32_t two = 2 * (Timing::ms(Timing::ARP) / 1000UL) + 300;
    return two > 3600 ? two : 3600;
}
static const uint8_t  NIGHT_FROM = 0, NIGHT_TO = 6;

bool LanWatchModule::nightNow() {
    if (!TelegramQueueManager::clockSynced()) return false;
    time_t local = TelegramQueue.localNow();
    struct tm tm;
    gmtime_r(&local, &tm);
    return tm.tm_hour >= NIGHT_FROM && tm.tm_hour < NIGHT_TO;
}

bool LanWatchModule::nightActive() {
    return _cfg && _cfg->nightWatchEnabled && TelegramQueue.isConfigured() && nightNow();
}

void LanWatchModule::onScan(const uint8_t* const* newMacs, uint8_t newCount) {
    uint32_t now = nowSec();
    bool active = nightActive();
    uint16_t tonight = (uint16_t)(TelegramQueue.localNow() / 86400);
    String lines;
    uint8_t found = 0;

    for (uint8_t i = 0; i < ArpScannerModule::getDeviceCount(); i++) {
        const LanDevice& d = ArpScannerModule::getDevice(i);
        if (d.trusted) continue;
        NightEntry* e = nullptr;
        for (uint8_t j = 0; j < s_nightN && !e; j++) if (!memcmp(s_night[j].mac, d.mac, 6)) e = &s_night[j];
        bool arrived = !e || now - e->lastSec >= absentSec();
        if (!e) {
            if (s_nightN < MAX_LAN_DEVICES) e = &s_night[s_nightN++];
            else {                                    // Full: forget the one not seen for the longest time
                e = &s_night[0];
                for (uint8_t j = 1; j < s_nightN; j++) if (s_night[j].lastSec < e->lastSec) e = &s_night[j];
            }
            memcpy(e->mac, d.mac, 6);
            e->night = 0;
        }
        e->lastSec = now;
        if (!s_seeded || !arrived || !active || e->night == tonight) continue;
        bool reportedByScan = false;                  // Already in the scan's own (night) message
        for (uint8_t k = 0; k < newCount && !reportedByScan; k++) reportedByScan = !memcmp(newMacs[k], d.mac, 6);
        e->night = tonight;
        if (reportedByScan) continue;
        String mac = ArpScannerModule::formatMac(d.mac);
        const char* name = ArpScannerModule::getDeviceName(d.mac);
        String label = name[0] ? String(name) : String(ArpScannerModule::lookupVendor(d.mac));
        if (found < 8) lines += "• " + TelegramQueueManager::escapeMarkdown(label) + " - `" + IPAddress(d.ip).toString() + "` `" + mac + "`\n";
        found++;
    }
    s_seeded = true;
    if (!found) return;

    ActivityLog.alert("NIGHT", String(found) + " untrusted device(s) joined your Wi-Fi at night", LVL_DANGER);
    TelegramQueue.enqueue("🔴 *🌙 Untrusted device" + String(found > 1 ? "s" : "") + " joined your Wi-Fi at night*\n\n" + lines +
                          (found > 8 ? "...and " + String(found - 8) + " more\n" : String()) +
                          "\nIf it's yours (a phone coming home, a device waking up), open http://" + String(MDNS_HOSTNAME) +
                          ".local and press Trust. If not, someone may be using your Wi-Fi: change its password.", LVL_DANGER);
}
