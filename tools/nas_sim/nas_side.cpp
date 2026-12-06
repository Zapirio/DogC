// QuasiPC: the REAL nas_espnow.h of the QuasiOS project, plus the real pieces
// of nas_devices.h it needs (extracted by build.sh into gen/), with a tiny kernel.
// Built with -DSIM_NAS, so its radio and Wi-Fi are nas_esp_now_send, nas_WiFi...
#include <Arduino.h>
#include <FS.h>
#include <WiFi.h>
#include <Preferences.h>
#include <vector>
#include <sys/time.h>
#include "nas_link_proto.h"

// ---------- kernel.h / accounts.h stand-ins ----------
enum NetState { NET_AP, NET_JOINING, NET_STA, NET_FALLBACK };
static NetState netState = NET_STA;
static uint8_t apChannel = 1;
static char apSsid[32] = "QuasiPC-SIM";
static String apPass = "password";
static String hostName = "quasipc";
static Preferences prefs;
static void storeChanged() {}
static String baseName(const String& p) { return p.substring(p.lastIndexOf('/') + 1); }
static void mkdirs(fs::FS& f, const String& dir) {           // Same as kernel.h
    int i = 0;
    while ((i = dir.indexOf('/', i + 1)) > 0) {
        String p = dir.substring(0, i);
        if (!f.exists(p)) f.mkdir(p);
    }
    if (dir.length() > 1 && !f.exists(dir)) f.mkdir(dir);
}
static bool validName(const String& n) {                    // Same as accounts.h
    if (n.length() < 1 || n.length() > 24) return false;
    for (char c : n) if (!isalnum((unsigned char)c) && c != '.' && c != '_' && c != '-') return false;
    return true;
}
static int sim_settimeofday(const struct timeval*, const void*) { return 0; }   // Never touch the PC's clock
#define settimeofday sim_settimeofday
bool simNasClock = true;

template <class T> static T constrain(T v, T lo, T hi) { return v < lo ? lo : v > hi ? hi : v; }

// ---------- Q Automate stand-in: what it would get from the boards ----------
struct SimAnswer { std::string dev, name, text; uint8_t kind, res; };
std::vector<SimAnswer> simAnswers;
namespace autom {
static void devStatus(const String&, const String&, bool) {}
static void devLog(const String&, const String&) {}
static void devFile(const String&, const String&) {}
static void devAnswer(const String& dev, uint8_t kind, const String& name, uint8_t res, const String& text, const String&) {
    simAnswers.push_back({dev.s, name.s, text.s, kind, res});
}
}

namespace devs {
#include "gen/dev_struct.h"        // struct Dev, from nas_devices.h
static std::vector<Dev> list;
static const size_t MAX_DEVICES = 16;
static const uint32_t MAX_LOG_BODY = 64 * 1024, MAX_FILE_BODY = 1024 * 1024, ROTATE_LOG = 1024 * 1024;
static const char* ROOT = "/.sys/devices";
static const char* SHARED = "/Shared";
enum : uint8_t { PERM_SEND = 1, PERM_READ = 2, PERM_CMD = 4 };
static bool on = true;   // the ESP Server (nlink::begin/end stand for it here)
static uint8_t pinPerm = PERM_SEND;
static String pin;
static uint8_t pinFails = 0;
fs::FS* simFs = nullptr;
static fs::FS* fsys() { return simFs; }
static String devDir(const Dev& d) { return String(ROOT) + "/" + d.name; }
static void save() {}
static Dev* byName(const String& n) { for (auto& d : list) if (d.name == n) return &d; return nullptr; }
static bool clockOk(struct tm& t) {
    if (!simNasClock) return false;
    time_t now = time(nullptr);
    gmtime_r(&now, &t);
    return true;
}
static String stampNow() {
    char b[24];
    struct tm t;
    if (clockOk(t)) strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S ", &t);
    else snprintf(b, sizeof b, "+%lus ", (unsigned long)(millis() / 1000));
    return b;
}
#include "gen/dev_funcs.h"         // nameOk, segOk, devPath, mayRead, openLog, setStatus, from nas_devices.h
#include "gen/dev_mail.h"          // the mailbox of commands and questions (Q Automate), from nas_devices.h
static void closePin() { pin = ""; pinFails = 0; }
static void afterPair(Dev& d) {     // The real one also hides /.sys/devices from guests (accounts: not simulated)
    d.seen = millis() | 1;
    d.perm = pinPerm;
    save();
    if (fsys()) { mkdirs(*fsys(), devDir(d) + "/logs"); mkdirs(*fsys(), devDir(d) + "/files"); }
}
}  // namespace devs

// ---------- the HTTP check of the presence watcher (nas_espnow.h) ----------
// No real network: sim.cpp says whether DogC's web server would answer.
bool (*simHttpUp)() = nullptr;
int simHttpChecks = 0;
struct IPAddress {
    uint32_t v = 0;
    IPAddress() {}
    IPAddress(uint8_t a, uint8_t b, uint8_t c, uint8_t d) : v((uint32_t)a << 24 | b << 16 | c << 8 | d) {}
    bool operator==(const IPAddress& o) const { return v == o.v; }
    bool operator!=(const IPAddress& o) const { return v != o.v; }
    bool fromString(const String& s) { unsigned a, b, c, d; if (sscanf(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false; *this = IPAddress(a, b, c, d); return true; }
};
struct SimMDNS { IPAddress queryHost(const String&, uint32_t) { simHttpChecks++; return simHttpUp && simHttpUp() ? IPAddress(192, 168, 1, 50) : IPAddress(); } };
static SimMDNS MDNS;
struct WiFiClient {
    bool connect(IPAddress ip, uint16_t, int) { return ip != IPAddress() && simHttpUp && simHttpUp(); }
    void stop() {}
};
// A FreeRTOS task: runs right away, to the end (the clock doesn't move meanwhile)
#define pdPASS 1
inline void vTaskDelete(void*) {}
inline int xTaskCreate(void (*fn)(void*), const char*, uint32_t, void* arg, int, void*) { fn(arg); return pdPASS; }

#include "nas_espnow.h"            // THE REAL ONE

// ---------- what sim.cpp may do with the NAS ----------
void nas_init(fs::FS* f, bool hotspot, uint8_t ch) {
    devs::simFs = f;
    netState = hotspot ? NET_AP : NET_STA;
    apChannel = ch;
    nas_esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    nlink::begin();
}
static String watched;               // In the firmware QuasiPets watches its DogC
void nas_tick() { nlink::tick(); nlink::watch(watched); devs::mailTick(); }
void nas_watch(const char* name) { watched = name; }
bool nas_online() { return nlink::online(); }
void nas_serverOff() { nlink::end(); }                  // ESP Server turned off / an app runs
void nas_serverOn() { nlink::begin(); }
void nas_openPin(const char* p, uint8_t perm) { devs::pin = p; devs::pinPerm = perm; devs::pinFails = 0; }
bool nas_pinOpen() { return devs::pin.length() > 0; }
uint8_t nas_pinFails() { return devs::pinFails; }
void nas_setStorage(fs::FS* f) { devs::simFs = f; }
void nas_restart() {                                    // Sessions and a file being received are lost
    nlink::abortFile();
    for (auto& d : devs::list) { d.live = false; d.lastSeq = 0; d.ackLen = 0; }
}
size_t nas_devices() { return devs::list.size(); }
bool nas_setPerm(const char* name, uint8_t perm) { auto* d = devs::byName(name); if (!d) return false; d->perm = perm; return true; }
bool nas_remove(const char* name) {
    for (size_t i = 0; i < devs::list.size(); i++) if (devs::list[i].name == name) { devs::list.erase(devs::list.begin() + i); return true; }
    return false;
}
std::string nas_status(const char* name) { auto* d = devs::byName(name); return d ? d->st.s : std::string("-"); }
std::string nas_statusText(const char* name) { auto* d = devs::byName(name); return d ? d->stText.s : std::string(); }
uint8_t nas_apChannel() { return apChannel; }

// ---------- commands and questions (Q Automate) ----------
void nas_mailOn(bool v) { devs::mailOn = v; }
std::string nas_mailAdd(const char* dev, uint8_t kind, const char* name, const char* text, uint32_t secs) {
    return devs::mailAdd(dev, kind, name, text, secs, "sim").s;
}
size_t nas_mailCount() { return devs::mail.size(); }
