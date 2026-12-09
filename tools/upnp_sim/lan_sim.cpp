// Risky services on the home devices + untrusted device at night, on the PC.
// The REAL src/monitor/lan_watch.cpp, with a fake home network and a fake clock.
//   ./build.sh && ./lan_sim        ./lan_sim -v NAME
#include <Arduino.h>
#include <FS.h>
#include <WiFi.h>
#include <set>
#include <vector>
#include <unistd.h>
#include <sys/wait.h>
#include "monitor/lan_watch.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/network_manager.h"
#include "security/arp_scanner.h"

bool simVerbose = false, simTg = true, simClock = true, simUp = true;
time_t simLocal = 0;
SimSerial Serial;
SimEsp ESP;
fs::FS dogFS;
static uint32_t g_now = 1000;
uint32_t millis() { return g_now; }
void delay(uint32_t ms) { g_now += ms; }
StorageManager Storage;
TelegramQueueManager TelegramQueue;
ActivityLogManager ActivityLog;
SimNet NetManager;
SimWiFiGw WiFi;
static SystemConfig cfg;
static IPAddress g_gw(192, 168, 1, 1);
IPAddress SimWiFiGw::gatewayIP() { return g_gw; }

// ---------- the home network ----------
struct Dev { LanDevice d; std::set<uint16_t> open; };
static std::vector<Dev> g_net;            // Everything that exists
static std::vector<LanDevice> g_scan;     // What the last network scan saw
static std::vector<std::pair<uint32_t, uint16_t>> g_knocks;
static Dev& dev(uint8_t last, bool trusted, std::set<uint16_t> open = {}) {
    Dev x{};
    x.d.ip = IPAddress(192, 168, 1, last);
    uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0, 0, last};
    memcpy(x.d.mac, mac, 6);
    x.d.trusted = trusted;
    x.open = open;
    g_net.push_back(x);
    return g_net.back();
}
static Dev* byLast(uint8_t last) { for (auto& x : g_net) if (IPAddress(x.d.ip)[3] == last) return &x; return nullptr; }
static void scanAll() { g_scan.clear(); for (auto& x : g_net) g_scan.push_back(x.d); }

uint32_t ArpScannerModule::getLastScanSec() { return 5; }
uint8_t ArpScannerModule::getDeviceCount() { return g_scan.size(); }
const LanDevice& ArpScannerModule::getDevice(uint8_t i) { return g_scan[i]; }
String ArpScannerModule::formatMac(const uint8_t* m) { char t[18]; snprintf(t, sizeof t, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]); return String(t); }
const char* ArpScannerModule::getDeviceName(const uint8_t*) { return ""; }
const char* ArpScannerModule::lookupVendor(const uint8_t*) { return "Unknown vendor"; }
String ArpScannerModule::describeIp(uint32_t ip, String& macOut) {
    IPAddress a(ip);
    macOut = "";
    return String("Device-") + String((unsigned)a[3]) + " (" + a.toString() + ")";
}

bool WiFiClient::connect(const IPAddress& ip, uint16_t port, int) {
    g_knocks.push_back({(uint32_t)ip, port});
    g_now += 3;
    for (auto& x : g_net) if (x.d.ip == (uint32_t)ip) return x.open.count(port) > 0;
    g_now += 250;                                   // Nobody there: the timeout
    return false;
}
int WiFiClient::available() { return 0; }
int WiFiClient::read() { return -1; }

// ---------- helpers ----------
static int fails = 0;
#define CHECK(cond, ...) do { bool _c = (cond); printf("    %s ", _c ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) fails++; } while (0)
static size_t tgCount() { return TelegramQueue.sent.size(); }
static const std::string& lastTg() { static std::string none; return TelegramQueue.sent.empty() ? none : TelegramQueue.sent.back().second; }
static bool logged(const char* w) { for (auto& l : ActivityLog.lines) if (l.find(w) != std::string::npos) return true; return false; }
static bool runCheck() {
    for (int i = 0; i < 2000; i++) { if (LanWatchModule::runStep()) return true; g_now += 20; }
    return false;
}
// Local clock: hh:mm of day `day`
static void clockAt(int day, int hh, int mm) { simLocal = (time_t)(20000 + day) * 86400 + hh * 3600 + mm * 60; }
// One network scan every 2 minutes, from hh:mm for `minutes`, with the given devices present
static void scans(int day, int hh, int mm, int minutes, std::set<uint8_t> present, std::set<uint8_t> isNew = {}) {
    for (int t = 0; t < minutes; t += 2) {
        int m = mm + t;
        clockAt(day, hh + m / 60, m % 60);
        g_now += 120000;
        g_scan.clear();
        for (auto& x : g_net) if (present.count(IPAddress(x.d.ip)[3])) g_scan.push_back(x.d);
        std::vector<const uint8_t*> nm;
        for (auto& d : g_scan) if (isNew.count(IPAddress(d.ip)[3])) nm.push_back(d.mac);
        LanWatchModule::onScan(nm.data(), nm.size());
    }
}

// ---------- scenarios ----------
static void sc_ports() {
    dev(1, true, {80, 23});                         // The router: has its own check, never knocked
    dev(20, false, {23, 80});                       // A camera with Telnet
    dev(30, true, {3389});                          // A PC with remote desktop
    dev(40, false);
    scanAll();
    g_now = 1900000;
    CHECK(LanWatchModule::isDue(), "due 30 min after start");
    CHECK(runCheck(), "the check ends");
    bool router = false;
    for (auto& k : g_knocks) if (k.first == (uint32_t)g_gw) router = true;
    CHECK(!router, "the router is left out");
    CHECK(g_knocks.size() == 3 * LANP_PORTS, "one knock per port per device (%zu)", g_knocks.size());
    CHECK(LanWatchModule::foundCount() == 2 && LanWatchModule::dangerCount() == 1, "2 devices with something open, 1 🔴");
    CHECK(LanWatchModule::servicesOf(LanWatchModule::maskOf(byLast(20)->d.mac)) == "Telnet", "camera: Telnet");
    CHECK(tgCount() == 1 && TelegramQueue.sent[0].first == LVL_DANGER, "one 🔴 message");
    CHECK(lastTg().find("Telnet open on Device-20") != std::string::npos && lastTg().find("Remote Desktop open on Device-30") != std::string::npos,
          "it names both findings");
    g_now += 86400000UL;
    CHECK(LanWatchModule::isDue(), "due again a day later");
    runCheck();
    CHECK(tgCount() == 1, "same findings: no new message");
    byLast(20)->open.erase(23);
    byLast(40)->open.insert(5555);                 // A TV box with network ADB
    scanAll();
    g_now += 86400000UL;
    runCheck();
    CHECK(logged("Telnet closed on Device-20"), "Telnet closed: logged");
    CHECK(tgCount() == 2 && TelegramQueue.sent[1].first == LVL_DANGER && lastTg().find("Android ADB") != std::string::npos,
          "network ADB on a new device: 🔴");
}

static void sc_clean() {
    dev(1, true); dev(20, true, {80, 443}); dev(30, false, {445, 22});   // Only ordinary services
    scanAll();
    g_now = 700000;
    runCheck();
    CHECK(LanWatchModule::foundCount() == 0, "nothing risky found (SMB, SSH, web are not reported)");
    CHECK(tgCount() == 1 && TelegramQueue.sent[0].first == LVL_OK, "first time: one silent ✅ message");
    g_now += 86400000UL;
    runCheck();
    CHECK(tgCount() == 1, "then silence");
}

static void sc_night() {
    dev(1, true); dev(10, true); dev(50, false); dev(60, false); dev(70, false); dev(80, true);
    scans(0, 22, 0, 60, {1, 10, 50});               // Evening: the router, a phone, an untrusted plug
    CHECK(tgCount() == 0, "evening: nothing");
    scans(0, 23, 30, 30, {1, 10, 50});
    scans(1, 0, 0, 60, {1, 10, 50});                // After midnight: the plug was there all along
    CHECK(tgCount() == 0, "an untrusted device that was already there: no alert");
    scans(1, 1, 0, 10, {1, 10, 50, 60});            // 01:00 an untrusted device arrives
    CHECK(tgCount() == 1 && TelegramQueue.sent[0].first == LVL_DANGER && lastTg().find("192.168.1.60") != std::string::npos,
          "01:00 an untrusted device arrives: 🔴");
    scans(1, 1, 10, 40, {1, 10, 50});               // It leaves...
    scans(1, 1, 50, 10, {1, 10, 50, 60});           // ...and comes back the same night
    CHECK(tgCount() == 1, "back the same night: no second alert");
    scans(1, 2, 0, 2, {1, 10});                     // The plug misses one scan (a flaky one)
    scans(1, 2, 2, 10, {1, 10, 50});
    CHECK(tgCount() == 1, "a device missing from one scan is not an arrival");
    scans(1, 3, 0, 10, {1, 10, 50, 60, 80});        // A trusted device arrives
    CHECK(tgCount() == 1, "a trusted device arriving: no alert");
    scans(1, 4, 0, 10, {1, 10, 50, 60, 70}, {70});  // A brand new device: the network scan reports it itself
    CHECK(tgCount() == 1, "a new device already in the scan's own night message: not repeated");
    scans(1, 10, 0, 60, {1, 10, 50});               // Day: 60 and 70 gone
    scans(1, 12, 0, 10, {1, 10, 50, 60});           // 60 back at noon
    CHECK(tgCount() == 1, "an arrival during the day: no alert");
    scans(1, 13, 0, 60, {1, 10, 50});
    scans(2, 1, 30, 10, {1, 10, 50, 60});           // Next night it arrives again
    CHECK(tgCount() == 2, "next night: alert again");
}

static void sc_nightOff() {
    dev(1, true); dev(60, false);
    scans(0, 0, 0, 10, {1});
    simTg = false;
    scans(0, 1, 0, 10, {1, 60});
    CHECK(tgCount() == 0, "without Telegram: no alert");
    simTg = true;
    simClock = false;
    scans(0, 2, 0, 40, {1});
    scans(0, 3, 0, 10, {1, 60});
    CHECK(tgCount() == 0, "without the clock: no alert (it can't know it's night)");
    simClock = true;
    cfg.nightWatchEnabled = false;
    scans(0, 4, 0, 40, {1});
    scans(0, 5, 0, 10, {1, 60});
    CHECK(tgCount() == 0, "switch off: no alert");
}

static void sc_firstScan() {
    dev(1, true); dev(60, false);
    scans(0, 1, 0, 2, {1, 60});                     // DogC starts at 01:00 with the device already there
    CHECK(tgCount() == 0, "the first scan after a start only learns who is there");
}

struct Sc { const char* name; const char* what; void (*fn)(); };
static const Sc SCS[] = {
    {"ports",   "risky services found, remembered, closed, new",  sc_ports},
    {"clean",   "a home with nothing risky",                      sc_clean},
    {"night",   "a night: arrivals, absences, flaky devices",     sc_night},
    {"nightoff","no Telegram, no clock, switched off",            sc_nightOff},
    {"first",   "DogC starts in the middle of the night",     sc_firstScan},
};

int main(int argc, char** argv) {
    const char* only = nullptr;
    for (int i = 1; i < argc; i++) { if (!strcmp(argv[i], "-v")) simVerbose = true; else only = argv[i]; }
    setvbuf(stdout, nullptr, _IONBF, 0);
    int bad = 0, n = 0;
    for (auto& s : SCS) {
        if (only && strcmp(only, s.name)) continue;
        n++;
        printf("\n== %s: %s\n", s.name, s.what);
        pid_t p = fork();
        if (p == 0) { LanWatchModule::begin(&cfg); s.fn(); _exit(fails ? 1 : 0); }
        int st = 0;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) { bad++; if (!WIFEXITED(st)) printf("    CRASH (signal %d)\n", WTERMSIG(st)); }
    }
    printf("\n%d of %d scenarios passed\n", n - bad, n);
    return bad ? 1 : 0;
}
