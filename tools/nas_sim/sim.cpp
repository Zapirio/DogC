// DogC <-> NAS simulation on the PC.
//
// Two real firmwares talk over a simulated radio:
//   DogC: src/core/nas_link.cpp            (dog_side.cpp)
//   NAS:      micro NAS src/nas_espnow.h       (nas_side.cpp)
// with real crypto (X25519, AES-GCM, HMAC via the system's libcrypto), one
// virtual clock, Wi-Fi channels, lost and damaged frames, NAS restarts.
// Each scenario runs in its own process, so it starts from a clean board.
//
//   ./nas_sim              all scenarios
//   ./nas_sim -v NAME      one scenario, with every log line
//   ./nas_sim -s 42 lossy  another random seed (lost/damaged frames, keys)
//   SIM_LOSS=0.2 SIM_CORRUPT=0.02 ./nas_sim   every scenario on a worse radio
#include <Arduino.h>
#include <FS.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_random.h>
#include <array>
#include <deque>
#include <random>
#include <functional>
#include <unistd.h>
#include <sys/wait.h>
#include "core/nas_link.h"
#include "core/scheduler.h"
#include "core/activity_log.h"
#include "core/nas_link_proto.h"
#include "monitor/ble_radar.h"

// ---------- the NAS (nas_side.cpp) ----------
void nas_init(fs::FS* f, bool hotspot, uint8_t ch);
void nas_tick();
void nas_serverOff();
void nas_serverOn();
void nas_openPin(const char* p, uint8_t perm);
bool nas_pinOpen();
uint8_t nas_pinFails();
void nas_setStorage(fs::FS* f);
void nas_restart();
size_t nas_devices();
bool nas_setPerm(const char* name, uint8_t perm);
void nas_mailOn(bool v);
std::string nas_mailAdd(const char* dev, uint8_t kind, const char* name, const char* text, uint32_t secs);
size_t nas_mailCount();
struct SimAnswer { std::string dev, name, text; uint8_t kind, res; };
extern std::vector<SimAnswer> simAnswers;
extern std::vector<std::string> simDogRan;
bool nas_remove(const char* name);
std::string nas_status(const char* name);
std::string nas_statusText(const char* name);
uint8_t nas_apChannel();
void nas_watch(const char* name);
bool nas_online();
extern bool (*simHttpUp)();
extern int simHttpChecks;

// ---------- globals the stand-ins use ----------
bool simVerbose = false, simDogClock = true, simBleListening = false;
SimSerial Serial;
SimEsp ESP;
fs::FS dogFS, nasSd;
static uint32_t g_now = 1000;
uint32_t millis() { return g_now; }

static std::mt19937 rngKeys(12345), rngAir(777);
uint32_t esp_random() { return rngKeys(); }
void esp_fill_random(void* b, size_t n) { for (size_t i = 0; i < n; i++) ((uint8_t*)b)[i] = rngKeys(); }

// ---------- the air ----------
typedef std::array<uint8_t, 6> Mac;
static const Mac BCAST = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
struct Radio {
    Mac mac;
    bool up = false;
    esp_now_recv_cb_t cb = nullptr;
    esp_now_send_cb_t sendCb = nullptr;
    bool power = true;                     // false = the board is unplugged
    bool blocked = false;                  // true = no ESP-NOW frame gets to or from it (its HTTP may still work)
    uint32_t ackedOff = 0;                 // PINGs its chip acknowledged while its ESP-NOW was off
    uint8_t ch = 1, homeCh = 1;
    bool connected = true;
    uint32_t reconnectAt = 0;
    uint32_t sent = 0, disconnects = 0;
};
static Radio R[2];                         // [0] DogC, [1] NAS
struct AirFrame { int from; Mac to; std::vector<uint8_t> data; uint32_t at; uint8_t ch; };
static std::deque<AirFrame> air;
static double lossRate = 0, corruptRate = 0;
static std::mt19937 rngAck(4242);          // Losses of frames only the chip sees (ESP-NOW off there)

static int airSend(int side, const uint8_t* mac, const uint8_t* d, size_t n) {
    if (!R[side].up || !R[side].power) return -1;
    Mac m;
    memcpy(m.data(), mac, 6);
    air.push_back({side, m, std::vector<uint8_t>(d, d + n), g_now + 1, R[side].ch});
    R[side].sent++;
    return ESP_OK;
}
static void pump() {
    for (auto& r : R)
        if (r.reconnectAt && (int32_t)(g_now - r.reconnectAt) >= 0) { r.reconnectAt = 0; r.ch = r.homeCh; r.connected = true; }
    while (!air.empty() && (int32_t)(g_now - air.front().at) >= 0) {
        AirFrame f = air.front();
        air.pop_front();
        Radio& to = R[1 - f.from];
        Radio& from = R[f.from];
        bool bc = f.to == BCAST, forMe = bc || f.to == to.mac;
        bool heard = forMe && to.power && !to.blocked && !from.blocked && to.ch == f.ch;   // its chip gets it
        bool acked = false;
        std::uniform_real_distribution<double> u(0, 1);
        if (heard && to.up && to.cb) {                  // ESP-NOW on there: delivered (same draws as before)
            if (u(rngAir) >= lossRate) {
                acked = true;
                if (u(rngAir) < corruptRate && !f.data.empty()) f.data[rngAir() % f.data.size()] ^= (uint8_t)(1 + rngAir() % 255);
                Mac src = from.mac;
                esp_now_recv_info_t info{src.data(), to.mac.data(), nullptr};
                to.cb(&info, f.data.data(), (int)f.data.size());
            }
        } else if (heard && u(rngAck) >= lossRate) {    // ESP-NOW off there: only its chip acknowledges
            acked = true;
            if (f.data.size() > 3 && f.data[3] == nlp::T_PING) to.ackedOff++;
        }
        if (from.sendCb) {                              // Broadcasts are never acknowledged: always "sent"
            esp_now_send_info_t si{f.to.data(), from.mac.data()};
            from.sendCb(&si, (bc || acked) ? ESP_NOW_SEND_SUCCESS : ESP_NOW_SEND_FAIL);
        }
    }
    nas_tick();
}
void delay(uint32_t ms) { for (uint32_t i = 0; i < ms; i++) { g_now++; pump(); } }

// The radio functions of each board
#define RADIO_FUNCS(P, S)                                                                         \
    int P##esp_now_init() { R[S].up = true; return ESP_OK; }                                      \
    int P##esp_now_deinit() { R[S].up = false; R[S].cb = nullptr; R[S].sendCb = nullptr; return ESP_OK; } \
    int P##esp_now_register_recv_cb(esp_now_recv_cb_t cb) { R[S].cb = cb; return ESP_OK; }        \
    int P##esp_now_unregister_recv_cb() { R[S].cb = nullptr; return ESP_OK; }                     \
    int P##esp_now_register_send_cb(esp_now_send_cb_t cb) { R[S].sendCb = cb; return ESP_OK; }    \
    int P##esp_now_unregister_send_cb() { R[S].sendCb = nullptr; return ESP_OK; }                 \
    int P##esp_now_add_peer(const esp_now_peer_info_t*) { return ESP_OK; }                        \
    int P##esp_now_mod_peer(const esp_now_peer_info_t*) { return ESP_OK; }                        \
    int P##esp_now_del_peer(const uint8_t*) { return ESP_OK; }                                    \
    bool P##esp_now_is_peer_exist(const uint8_t*) { return false; }                               \
    int P##esp_now_fetch_peer(bool, esp_now_peer_info_t*) { return -1; }                          \
    int P##esp_now_send(const uint8_t* m, const uint8_t* d, size_t n) { return airSend(S, m, d, n); } \
    int P##esp_wifi_set_channel(uint8_t ch, wifi_second_chan_t) { R[S].ch = ch; return ESP_OK; }  \
    int P##esp_wifi_get_channel(uint8_t* ch, wifi_second_chan_t*) { *ch = R[S].ch; return ESP_OK; }
RADIO_FUNCS(dog_, 0)
RADIO_FUNCS(nas_, 1)

SimWiFi dog_WiFi{0}, nas_WiFi{1};
bool SimWiFi::isConnected() { return R[side].connected; }
uint8_t SimWiFi::channel() { return R[side].ch; }
bool SimWiFi::disconnect(bool, bool) { R[side].connected = false; R[side].disconnects++; return true; }
void SimWiFi::begin(const char*, const char*) { R[side].reconnectAt = g_now + 800; }
bool SimWiFi::softAP(const char*, const char*, int ch) { R[side].ch = ch; R[side].homeCh = ch; return true; }

// ---------- running DogC ----------
static SystemConfig cfg;
static bool restarted = false;
static void run(uint32_t ms) {
    uint32_t end = g_now + ms;
    while ((int32_t)(g_now - end) < 0) {
        try {
            NasLink::loop();
        } catch (SimRestart&) {
            restarted = true;
            return;
        }
        for (int k = 0; k < 5; k++) { g_now++; pump(); }
    }
}
static std::string js() { String j; NasLink::appendJson(j); return j.s; }
static std::string jval(const char* key) {
    std::string j = js(), k = std::string("\"") + key + "\":";
    size_t p = j.find(k);
    if (p == std::string::npos) return "?";
    p += k.size();
    if (j[p] == '"') { size_t e = j.find('"', p + 1); return j.substr(p + 1, e - p - 1); }
    size_t e = j.find_first_of(",}", p);
    return j.substr(p, e == std::string::npos ? std::string::npos : e - p);
}
static long jnum(const char* key) { return atol(jval(key).c_str()); }

static const char* DEV = "Cyber-Dog-Home";          // What deviceName() makes of "Cyber Dog Home"
static std::string devDir() { return std::string("/.sys/devices/") + DEV; }
static std::string nasFile(const char* name) { return nasSd.text(devDir() + "/files/" + name); }
static bool nasHas(const char* name) { return nasSd.files.count(devDir() + "/files/" + name) > 0; }
static std::string nasLogs() {
    std::string all, pre = devDir() + "/logs/log";
    for (auto& f : nasSd.files) if (f.first.compare(0, pre.size(), pre) == 0) all += std::string(f.second.begin(), f.second.end());
    return all;
}
static int count(const std::string& hay, const std::string& needle) {
    int n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) n++;
    return n;
}
static void put(const char* path, const std::string& s) { dogFS.files[path] = std::vector<uint8_t>(s.begin(), s.end()); }
static std::string dogFile(const char* path) { return dogFS.text(path); }
static std::string bigList(int lines, const char* tag) {
    std::string s;
    char b[64];
    for (int i = 0; i < lines; i++) { snprintf(b, sizeof b, "AA:BB:CC:%02X:%02X:%02X|%s device %d\n", i >> 8, i & 255, i * 7 & 255, tag, i); s += b; }
    return s;
}
static void probes(int from, int to, uint32_t gapMs = 0) {
    char b[32];
    for (int i = from; i < to; i++) {
        snprintf(b, sizeof b, "probe-%04d-end", i);
        ActivityLog.add("TEST", true, b);
        if (gapMs) run(gapMs);
    }
}
static int probesOnce(int from, int to, int* missing = nullptr, int* dup = nullptr) {
    std::string logs = nasLogs();
    int ok = 0, miss = 0, dp = 0;
    char b[32];
    for (int i = from; i < to; i++) {
        snprintf(b, sizeof b, "probe-%04d-end", i);
        int c = count(logs, b);
        if (c == 1) ok++; else if (c == 0) miss++; else dp++;
    }
    if (missing) *missing = miss;
    if (dup) *dup = dp;
    return ok;
}

// ---------- checks ----------
static int fails = 0;
#define CHECK(cond, ...) do { bool _c = (cond); printf("    %s ", _c ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) fails++; } while (0)

static void world(bool hotspot, uint8_t nasCh, uint8_t dogCh) {
    R[0].mac = {0x24, 0x0A, 0xC4, 0x11, 0x22, 0x33};
    R[1].mac = {0x40, 0x4C, 0xCA, 0x44, 0x55, 0x66};
    R[0].ch = R[0].homeCh = dogCh;
    R[1].homeCh = nasCh;
    put(PATH_WHITELIST, "AA:BB:CC:00:00:01|Phone\nAA:BB:CC:00:00:02|TV\n");
    put(PATH_LINKS, "Blog|https://example.org\n");
    put(PATH_CRYPTO, "bc1qexample|Savings|1500\n");
    if (getenv("SIM_LOSS")) lossRate = atof(getenv("SIM_LOSS"));          // Any scenario on a worse radio
    if (getenv("SIM_CORRUPT")) corruptRate = atof(getenv("SIM_CORRUPT"));
    nas_init(&nasSd, hotspot, nasCh);
    NasLink::begin(&cfg);
    NasLink::setEnabled(true);
    if (getenv("SIM_CMD")) { nas_mailOn(true); NasLink::setCommands(true); }   // Every scenario with Commands on too
}
static bool pair(const char* pin = "123456", uint8_t perm = 1, int tries = 1) {
    for (int t = 0; t < tries; t++) {
        nas_openPin(pin, perm);
        String err;
        if (!NasLink::startPairing(pin, err)) { printf("    startPairing: %s\n", err.c_str()); return false; }
        run(15000);
        if (jval("nasPaired") == "true") return true;
        if (simVerbose) printf("      pairing try %d: %s\n", t + 1, jval("nasMsg").c_str());
    }
    return false;
}

// ---------- scenarios ----------
static void sc_crypto() {
    // RFC 7748, 6.1: the X25519 used by both boards gives the published values
    auto hex = [](const char* h, uint8_t* o) { for (int i = 0; i < 32; i++) sscanf(h + 2 * i, "%2hhx", &o[i]); };
    uint8_t a[32], b[32], pa[32], pb[32], z[32];
    hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a);
    hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b);
    hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", pa);
    hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", pb);
    hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", z);
    static uint8_t* next;
    auto fixed = [](void*, unsigned char* o, size_t n) { memcpy(o, next, n); return 0; };
    nlp::KeyPair ka, kb;
    mbedtls_ecp_group_init(&ka.grp); mbedtls_ecp_group_load(&ka.grp, MBEDTLS_ECP_DP_CURVE25519);
    mbedtls_ecp_group_init(&kb.grp); mbedtls_ecp_group_load(&kb.grp, MBEDTLS_ECP_DP_CURVE25519);
    next = a; mbedtls_ecp_gen_keypair(&ka.grp, &ka.d, &ka.q, fixed, nullptr);
    next = b; mbedtls_ecp_gen_keypair(&kb.grp, &kb.d, &kb.q, fixed, nullptr);
    CHECK(!memcmp(ka.q.b, pa, 32) && !memcmp(kb.q.b, pb, 32), "X25519 public keys match RFC 7748");
    mbedtls_mpi s;
    mbedtls_ecdh_compute_shared(&ka.grp, &s, &kb.q, &ka.d, nullptr, nullptr);
    CHECK(!memcmp(s.b, z, 32), "X25519 shared secret matches RFC 7748");
    // AES-GCM: a sealed frame opens; one changed bit anywhere makes it fail
    uint8_t key[16], base[7], f[nlp::FRAME_MAX], g[nlp::FRAME_MAX];
    esp_fill_random(key, 16); esp_fill_random(base, 7);
    nlp::putHdr(f, nlp::T_LOG, key, 5);
    memcpy(f + nlp::HDR, "\x03loghello", 9);
    size_t n = nlp::seal(key, base, 0, f, nlp::HDR, 9);
    memcpy(g, f, n);
    CHECK(nlp::unseal(key, base, 0, g, n, nlp::HDR) == 9 && !memcmp(g + nlp::HDR, "\x03loghello", 9), "sealed frame opens");
    int bad = 0;
    for (size_t i = 0; i < n; i++) { memcpy(g, f, n); g[i] ^= 0x10; if (nlp::unseal(key, base, 0, g, n, nlp::HDR) >= 0) bad++; }
    CHECK(bad == 0, "every damaged byte is caught (%d accepted of %zu)", bad, n);
    memcpy(g, f, n);
    CHECK(nlp::unseal(key, base, 1, g, n, nlp::HDR) < 0, "a frame can't be reflected back (direction in the nonce)");
}

static void sc_basic() {
    world(false, 6, 6);                    // NAS and DogC on the same home Wi-Fi
    CHECK(pair(), "pairs on the same Wi-Fi");
    CHECK(nas_devices() == 1, "the NAS lists one board");
    run(60000);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "whitelist copied");
    CHECK(nasFile("links.txt") == dogFile(PATH_LINKS), "links copied");
    CHECK(nasFile("btc.txt") == dogFile(PATH_CRYPTO), "Bitcoin list copied");
    CHECK(!nasHas("events.log"), "events.log is not copied any more");
    probes(0, 50, 2000);
    run(6 * 60000);
    int miss, dup;
    int ok = probesOnce(0, 50, &miss, &dup);
    CHECK(ok == 50, "50 log lines on the NAS exactly once (missing %d, twice %d)", miss, dup);
    CHECK(jnum("nasQ") == 0, "nothing left waiting in DogC (%ld bytes)", jnum("nasQ"));
    CHECK(jnum("nasSt") == 3, "dashboard: OK (state %ld)", jnum("nasSt"));
}

static void sc_pin() {
    world(false, 6, 6);
    nas_openPin("111111", 1);
    String err;
    NasLink::startPairing("222222", err);
    run(15000);
    CHECK(jval("nasPaired") == "false", "wrong PIN: not paired");
    CHECK(jval("nasMsg").find("Wrong PIN") != std::string::npos, "message: %s", jval("nasMsg").c_str());
    CHECK(nas_pinFails() == 1, "the NAS counted the wrong try once (%d)", nas_pinFails());
    if (nas_pinFails() > 1)   // Server gap: PAIR_NO is not cached like PAIR_OK, so a repeated request counts again
        printf("         note (NAS side): one wrong PIN counted %d times, its answer was lost and DogC asked again\n", nas_pinFails());
    nas_openPin("", 1);                     // Pairing closed on the NAS
    NasLink::startPairing("111111", err);
    run(15000);
    CHECK(jval("nasMsg").find("closed") != std::string::npos, "closed pairing: %s", jval("nasMsg").c_str());
}

static void sc_hotspot() {
    world(true, 11, 3);                    // NAS on its own hotspot, channel 11; DogC's router on 3
    CHECK(pair("123456", 1, 3), "pairs although the NAS is on another channel (DogC searches; like a user, tries again)");
    run(2000);
    CHECK(nas_apChannel() == 3 && R[1].ch == 3, "the NAS hotspot moved to DogC's channel (%d)", R[1].ch);
    uint32_t d0 = R[0].disconnects;
    probes(0, 20);
    run(6 * 60000);
    CHECK(probesOnce(0, 20) == 20, "logs arrive afterwards");
    CHECK(R[0].disconnects == d0, "no more searching: DogC stayed on its Wi-Fi (%u extra)", R[0].disconnects - d0);
}

static void sc_denied() {
    world(false, 6, 6);
    CHECK(pair("123456", 0), "pairs with no permissions (Send off)");
    run(30000);
    CHECK(jnum("nasSt") == 7, "dashboard: not allowed to save (state %ld)", jnum("nasSt"));
    probes(0, 30);
    run(10 * 60000);
    CHECK(probesOnce(0, 30) == 0, "nothing written on the NAS");
    CHECK(jnum("nasQ") > 0, "the lines wait in DogC (%ld bytes)", jnum("nasQ"));
    CHECK(!nasHas("whitelist.txt"), "no list written");
    nas_setPerm(DEV, 1);                    // The owner turns Send on
    run(35 * 60000);
    int miss, dup;
    CHECK(probesOnce(0, 30, &miss, &dup) == 30, "after Send is on, all lines arrive once (missing %d, twice %d)", miss, dup);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "and the lists too");
    CHECK(jnum("nasSt") == 3, "dashboard back to OK (state %ld)", jnum("nasSt"));
}

static void sc_lossy() {
    world(false, 6, 6);
    put(PATH_WHITELIST, bigList(getenv("SIM_BIG") ? 600 : 120, "lossy"));   // ~4 KB (SIM_BIG: ~20 KB)
    lossRate = getenv("SIM_LOSS") ? atof(getenv("SIM_LOSS")) : 0.3;
    corruptRate = getenv("SIM_CORRUPT") ? atof(getenv("SIM_CORRUPT")) : 0.05;
    CHECK(pair("123456", 1, 5), "pairs with 30%% of frames lost and 5%% damaged");
    probes(0, 200, 6000);
    run(60 * 60000);
    int miss, dup;
    CHECK(probesOnce(0, 200, &miss, &dup) == 200, "200 lines exactly once (missing %d, twice %d)", miss, dup);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "big list intact (%zu bytes)", nasFile("whitelist.txt").size());
    CHECK(nasFile("links.txt") == dogFile(PATH_LINKS), "other lists intact");
}

static void sc_nasRestart() {
    world(false, 6, 6);
    put(PATH_WHITELIST, bigList(600, "big"));     // ~20 KB: ~100 pieces
    CHECK(pair("123456", 1, 5), "pairs");
    run(7000);                              // The copy has started
    nas_restart();                          // The NAS restarts in the middle of it
    probes(0, 10);
    run(5 * 60000);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "20 KB list complete after the NAS restarted (%zu bytes)", nasFile("whitelist.txt").size());
    CHECK(!nasSd.files.count(devDir() + "/files/.part-whitelist.txt"), "no half file left on the NAS");
    CHECK(probesOnce(0, 10) == 10, "logs fine too");
}

static void sc_urgent() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    nas_serverOff();                        // ESP Server turned off (or an app runs)
    probes(0, 5);
    run(45 * 60000);
    CHECK(jnum("nasSt") == 4, "dashboard: NAS not reachable (state %ld)", jnum("nasSt"));
    // Still off: one danger alert = one extra try, then the old wait goes on (no flood)
    uint32_t s0 = R[0].sent;
    ActivityLog.note("TEST", LVL_DANGER, "DANGER-1");
    run(5 * 60000);
    CHECK(R[0].sent - s0 <= 16, "with the NAS still off, an alert costs a few short tries (%u frames)", R[0].sent - s0);
    nas_serverOn();
    run(61000);
    uint32_t t0 = millis();
    ActivityLog.note("TEST", LVL_DANGER, "DANGER-2");
    std::string l;
    while (millis() - t0 < 60000 && count(l = nasLogs(), "DANGER-2") == 0) run(500);
    uint32_t took = millis() - t0;
    CHECK(count(nasLogs(), "DANGER-2") == 1, "a danger alert reaches the NAS without waiting for the retry (%.1f s)", took / 1000.0);
    uint32_t limit = lossRate > 0 ? 30000 : 15000;   // On a lossy radio up to 3 tries, 5 s apart
    CHECK(took < limit, "within %u s", limit / 1000);
    CHECK(nas_status(DEV) == "-" || nas_status(DEV).empty(), "DogC sends no state (the NAS checks it by itself)");
    run(60000);
    CHECK(probesOnce(0, 5) == 5 && count(nasLogs(), "DANGER-1") == 1, "the lines kept during the outage arrive too, once");
}

static void sc_restore() {
    world(false, 6, 6);
    put(PATH_BLE_TAGS, "name:Watch|My watch\n");
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    put(PATH_ARP_SEEN, std::string("\x11\x22\x33\x44\x55\x66", 6));
    NasLink::backupNow();
    run(60000);
    CHECK(nasHas("arp_seen.bin"), "reported devices on the NAS");
    std::string oldW = nasFile("whitelist.txt"), oldL = nasFile("links.txt"), oldT = nasFile("ble_tags.txt");
    CHECK(oldW == dogFile(PATH_WHITELIST) && !oldT.empty(), "lists on the NAS");
    // Factory reset: the pairing and the lists are gone
    NasLink::unpair();
    put(PATH_WHITELIST, "");
    put(PATH_LINKS, "");
    dogFS.files.erase(PATH_BLE_TAGS);
    dogFS.files.erase(PATH_ARP_SEEN);
    for (int i = 0; i < 12; i++) Storage.u["nas_f" + std::to_string(i)] = 0;
    CHECK(pair("123456", 1, 5), "pairs again with the same name");
    run(3 * 60000);
    CHECK(jnum("nasAsk") > 0, "DogC asks what to do (%ld lists on the NAS)", jnum("nasAsk"));
    CHECK(nasFile("whitelist.txt") == oldW && nasFile("links.txt") == oldL, "the NAS copy was NOT overwritten by the empty lists");
    String err;
    CHECK(NasLink::restoreNow(err), "restore starts");
    for (int i = 0; i < 120 && !restarted; i++) run(1000);
    CHECK(restarted, "DogC restarts to load the lists");
    CHECK(dogFile(PATH_WHITELIST) == oldW, "whitelist restored");
    CHECK(dogFile(PATH_LINKS) == oldL, "links restored");
    CHECK(dogFile(PATH_BLE_TAGS) == oldT, "trusted Bluetooth devices restored");
    CHECK(dogFile(PATH_ARP_SEEN) == std::string("\x11\x22\x33\x44\x55\x66", 6), "devices already reported restored (no repeat alerts)");
    CHECK(!dogFS.files.count("/nas_rs.tmp"), "no temporary file left");
    CHECK(Storage.u["nas_ask"] == 0, "the question is not asked again after the restart");
}

static void sc_keep() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    NasLink::unpair();
    put(PATH_WHITELIST, "AA:BB:CC:00:00:99|New phone\n");
    CHECK(pair("123456", 1, 5), "pairs again");
    run(60000);
    CHECK(jnum("nasAsk") > 0, "DogC asks");
    NasLink::keepLocal();
    run(60000);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "Keep: this DogC's list replaced the NAS copy");
    CHECK(jnum("nasAsk") == 0, "no question any more");
}

static void sc_edit() {
    world(false, 6, 6);
    put("/ble_rec.bin", std::string("\x01\x02\x03", 3));
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    CHECK(nasHas("ble_rec.bin"), "radar records copied at the first backup");
    put(PATH_WHITELIST, dogFile(PATH_WHITELIST) + "AA:BB:CC:00:00:03|Laptop\n");
    run(4 * 60000);
    CHECK(nasFile("whitelist.txt") == dogFile(PATH_WHITELIST), "an edited whitelist reaches the NAS within 4 min");
    put("/ble_rec.bin", std::string("\x04\x05\x06\x07", 4));
    run(10 * 60000);
    CHECK(nasFile("ble_rec.bin").size() == 3, "radar records: not copied on each change (daily only)");
    put(PATH_LINKS, "");
    run(4 * 60000);
    CHECK(nasHas("links.txt") && nasFile("links.txt").empty(), "an emptied list is copied too (empty on the NAS)");
    put(PATH_ARP_SEEN, std::string("\xAA\xBB\xCC\x01\x02\x03", 6));   // A device reported once
    put(PATH_PORT_SEEN, "23 Telnet");
    run(10 * 60000);
    CHECK(!nasHas("arp_seen.bin"), "what was reported: not copied on each change");
    run(24 * 3600000UL);
    CHECK(nasFile("ble_rec.bin").size() == 4, "radar records copied by the daily round");
    CHECK(nasFile("arp_seen.bin") == dogFile(PATH_ARP_SEEN) && nasFile("port_seen.txt") == "23 Telnet",
          "what was already reported is copied by the daily round");
}

static void sc_noStorage() {
    world(false, 6, 6);
    nas_setStorage(nullptr);                // No microSD, no internal memory
    CHECK(pair("123456", 1, 5), "pairs");
    run(30000);
    CHECK(jnum("nasSt") == 5, "dashboard: NAS storage problem (state %ld)", jnum("nasSt"));
}

static void sc_removed() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    nas_remove(DEV);                        // The owner removes DogC on the NAS
    probes(0, 5);
    int at = -1;                            // When DogC tries to send them, the NAS answers UNPAIRED
    for (int t = 0; t < 15 * 60 && at < 0; t++) { run(1000); if (jval("nasMsg").find("doesn't know this DogC") != std::string::npos) at = t; }
    CHECK(at >= 0, "DogC is told it was removed, not just 'not reachable' (after %d s): %s", at, jval("nasMsg").c_str());
    CHECK(jnum("nasSt") == 4 && jval("nasPaired") == "true", "shown as a problem; the key is kept (that answer is not encrypted)");
    uint32_t sent = R[0].sent;
    run(25 * 60000);
    CHECK(R[0].sent - sent == 0, "then DogC waits quietly (%u frames in 25 min)", R[0].sent - sent);
    run(10 * 60000);
    CHECK(R[0].sent - sent > 0 && R[0].sent - sent < 10, "and asks again after 30 min (%u frames)", R[0].sent - sent);
}

// Another QuasiPC in range (one that never paired DogC) answers DogC's broadcast HELLO
// with UNPAIRED: DogC must not believe it. Modelled as the NAS forgetting DogC and
// showing up with another MAC address.
static void sc_stranger() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    nas_remove(DEV);
    R[1].mac = {0x40, 0x4C, 0xCA, 0x99, 0x99, 0x99};
    probes(0, 5);
    run(15 * 60000);
    CHECK(jval("nasMsg").find("doesn't know this DogC") == std::string::npos, "an UNPAIRED from another QuasiPC is ignored: %s", jval("nasMsg").c_str());
}

// The NAS watches DogC (QuasiPets): online / unreachable, ESP-NOW ping first, HTTP as a backup.
// Samples nas_online() every second for `ms`; returns how many seconds it was offline.
static int offlineSecs(uint32_t ms, int* firstOff = nullptr) {
    int off = 0;
    if (firstOff) *firstOff = -1;
    for (uint32_t t = 0; t < ms; t += 1000) {
        run(1000);
        if (!nas_online()) { if (firstOff && *firstOff < 0) *firstOff = t / 1000; off++; }
    }
    return off;
}
static void sc_presence() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    nas_watch(DEV);
    run(3000);
    CHECK(nas_online(), "online right after pairing");
    int off = offlineSecs(15 * 60000);
    CHECK(off == 0, "15 min with DogC idle: always online (%d s not)", off);
    CHECK(R[0].ackedOff > 0, "pings acknowledged by DogC's chip with its ESP-NOW off (%u)", R[0].ackedOff);
    R[0].power = false;                     // Unplugged
    int first;
    offlineSecs(4 * 60000, &first);
    CHECK(first >= 80 && first <= 150, "unplugged: unreachable after %d s (4 pings 8 s apart, 2 HTTP 30 s apart)", first);
    CHECK(simHttpChecks == 2, "the HTTP backup was tried twice (%d)", simHttpChecks);
    R[0].power = true;
    offlineSecs(0);
    int back = -1;
    for (int t = 0; t < 300 && back < 0; t++) { run(1000); if (nas_online()) back = t; }
    CHECK(back >= 0 && back <= 150, "plugged in again: online after %d s (at the next round of pings)", back);
}
static void sc_presenceHttp() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    nas_watch(DEV);
    run(3000);
    static bool http = true;
    simHttpUp = [] { return http; };
    R[0].blocked = true;                    // ESP-NOW can't get through, DogC's web page still answers
    int off = offlineSecs(15 * 60000);
    CHECK(off == 0, "no ESP-NOW but HTTP answers: stays online (%d s not)", off);
    CHECK(simHttpChecks > 0, "thanks to the HTTP backup (%d checks)", simHttpChecks);
    http = false;
    int first;
    offlineSecs(4 * 60000, &first);
    CHECK(first >= 0 && first <= 150, "neither answers: unreachable after %d s", first);
}

static void sc_burst() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    probes(0, 100);                         // 100 lines in the same loop round (~5 KB, the RAM buffer is 1 KB)
    run(8 * 60000);
    int miss, dup;
    CHECK(probesOnce(0, 100, &miss, &dup) == 100, "a burst of 100 lines: all on the NAS once (missing %d, twice %d)", miss, dup);
    CHECK(jnum("nasDrop") == 0, "none skipped (%ld)", jnum("nasDrop"));
}

static void sc_flood() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    nas_serverOff();
    for (int i = 0; i < 1200; i += 20) { probes(i, i + 20); run(30000); }   // ~60 KB while the NAS is away
    CHECK(jnum("nasQ") <= 2 * 12288 + 1024, "the queue in flash stays small (%ld bytes)", jnum("nasQ"));
    CHECK(jnum("nasDrop") > 0, "the oldest lines were dropped, and counted (%ld)", jnum("nasDrop"));
    nas_serverOn();
    run(40 * 60000);
    int miss, dup;
    probesOnce(0, 1200, &miss, &dup);
    CHECK(dup == 0, "no line twice (%d)", dup);
    CHECK(probesOnce(1100, 1200) == 100, "the newest 100 lines all arrived");
    CHECK(jnum("nasQ") == 0, "queue empty at the end (%ld bytes)", jnum("nasQ"));
    CHECK(jnum("nasSt") == 3 && jval("nasMsg") == "", "back to normal, no old warning left on the dashboard (state %ld, \"%s\")", jnum("nasSt"), jval("nasMsg").c_str());
}

static void sc_settings() {
    world(false, 6, 6);
    Storage.set = {{"mod_trap", "1"}, {"ble_every", "7"}, {"mod_arp", "0"}};
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    std::string first = nasFile("settings.txt");
    CHECK(first == "ble_every=7\nmod_arp=0\nmod_trap=1\n", "settings copied: %s", first.c_str());
    Storage.set["mod_dns"] = "1";            // The user turns on a check
    run(4 * 60000);
    CHECK(nasFile("settings.txt").find("mod_dns=1") != std::string::npos, "a changed setting reaches the NAS within 4 min");
    // Factory reset: settings back to defaults, pair again, restore
    NasLink::unpair();
    Storage.set.clear();
    for (int i = 0; i < 12; i++) Storage.u["nas_f" + std::to_string(i)] = 0;
    CHECK(pair("123456", 1, 5), "pairs again");
    run(60000);
    CHECK(jnum("nasAsk") > 0, "DogC asks");
    CHECK(nasFile("settings.txt").find("mod_dns=1") != std::string::npos, "the NAS settings were not overwritten by the defaults");
    String err;
    NasLink::restoreNow(err);
    for (int i = 0; i < 120 && !restarted; i++) run(1000);
    CHECK(restarted, "restarts after the restore");
    CHECK(Storage.set["mod_trap"] == "1" && Storage.set["ble_every"] == "7" && Storage.set["mod_dns"] == "1" && Storage.set["mod_arp"] == "0",
          "settings applied (%zu values)", Storage.set.size());
    bool said = false;
    for (auto& l : ActivityLog.lines) if (l.find("and the settings") != std::string::npos) said = true;
    CHECK(said, "the activity feed says the settings were restored");
}

static void sc_resetNotice() {
    world(false, 6, 6);
    CHECK(pair("123456", 1, 5), "pairs");
    run(60000);
    nas_serverOff();                        // The NAS was away a while: DogC is in its long wait
    run(20 * 60000);
    nas_serverOn();
    uint32_t t0 = millis();
    probes(0, 60);                          // Lines waiting from the outage (sent after the reset line)
    bool ok = NasLink::sendNow("Factory reset: the BOOT button was held for 5 seconds", 4000);   // As announceFactoryReset()
    if (!ok && simVerbose) printf("      (the NAS wrote it, its answer was lost)\n");
    uint32_t took = millis() - t0;
    CHECK(count(nasLogs(), "Factory reset") == 1, "the reset reaches the NAS before the erase (%.1f s)", took / 1000.0);
    CHECK(took <= 4100, "within the 4 s limit");
}

static void sc_newPartitions() {
    world(false, 6, 6);
    put(PATH_BLE_TAGS, "name:Watch|My watch\n");
    CHECK(pair(), "pairs");
    run(60000);
    std::string goodW = nasFile("whitelist.txt"), goodL = nasFile("links.txt");
    CHECK(goodW.size() > 10, "the lists are on the NAS");
    // Flash with a new partition table: the files are erased, NVS (settings, pairing) stays
    for (auto it = dogFS.files.begin(); it != dogFS.files.end();) it = dogFS.files.erase(it);
    put(PATH_WHITELIST, ""); put(PATH_LINKS, ""); put(PATH_CRYPTO, ""); put(PATH_BLE_TAGS, "");   // As Storage.begin() creates them
    Storage.erased = getenv("NO_GUARD") ? false : true;
    NasLink::begin(&cfg);                    // The restart
    NasLink::setEnabled(true);
    run(10 * 60000);
    CHECK(nasFile("whitelist.txt") == goodW && nasFile("links.txt") == goodL, "the empty lists did NOT replace the copy on the NAS");
    CHECK(jnum("nasAsk") > 0, "DogC asks what to do (%ld lists on the NAS)", jnum("nasAsk"));
    String err;
    NasLink::restoreNow(err);
    for (int i = 0; i < 120 && !restarted; i++) run(1000);
    CHECK(restarted && dogFile(PATH_WHITELIST) == goodW && dogFile(PATH_LINKS) == goodL, "Restore brings the lists back");
}

static void sc_radarOn() {
    world(false, 6, 6);
    CHECK(pair(), "pairs");
    run(60000);
    probes(0, 40, 3000);
    uint32_t onMs = 0;
    for (int r = 0; r < 6; r++) {            // A radar round every 5 min: Bluetooth on ~6 s
        simBleListening = true;  run(1500); onMs += 1500;
        simBleListening = false; run(298500);
    }
    int miss, dup;
    CHECK(probesOnce(0, 40, &miss, &dup) == 40, "with a radar round every 5 min, all logs reach the NAS (missing %d, twice %d)", miss, dup);
    CHECK(onMs == 9000, "Bluetooth was on only during the rounds (%u s in 30 min)", onMs / 1000);
}

// ---------- main ----------

// Commands and questions from QuasiPC's Q Automate (both sides off by default)
static void sc_commands() {
    world(false, 6, 6);
    CHECK(pair(), "pairs (Send only)");
    run(60000);
    nas_mailOn(true);
    CHECK(nas_mailAdd(DEV, nlp::K_CMD, "ping", "", 300) != "", "without the Commands permission QuasiPC refuses to queue it");
    nas_setPerm(DEV, 1 | 4);
    CHECK(nas_mailAdd(DEV, nlp::K_CMD, "ping", "", 300) == "", "with Commands it is queued");
    run(6 * 60000);
    CHECK(simDogRan.empty(), "DogC with Commands off never takes it");
    CHECK(simAnswers.size() == 1 && simAnswers[0].res == 255, "on QuasiPC it expires: \"%s\"", simAnswers.size() ? simAnswers[0].text.c_str() : "-");
    CHECK(jnum("nasSt") == 3, "the backup is not disturbed (state %ld)", jnum("nasSt"));

    simAnswers.clear();
    NasLink::setCommands(true);
    run(30000);
    CHECK(jnum("nasCmdP") == 1, "Commands on: QuasiPC says it is allowed (%ld)", jnum("nasCmdP"));
    uint32_t t0 = g_now;
    nas_mailAdd(DEV, nlp::K_CMD, "ping", "hello", 1800);
    for (int i = 0; i < 80 && simAnswers.empty(); i++) run(5000);
    CHECK(simAnswers.size() == 1 && simAnswers[0].res == 0 && simAnswers[0].text == "pong", "a command arrives and is answered: \"%s\" after %u s",
          simAnswers.size() ? simAnswers[0].text.c_str() : "-", (unsigned)((g_now - t0) / 1000));
    CHECK(g_now - t0 <= 330000, "within the 5 minutes of the regular check");
    CHECK(simDogRan.size() == 1 && simDogRan[0] == "cmd ping hello", "DogC ran it once, with its text (%s)", simDogRan.size() ? simDogRan[0].c_str() : "-");

    simAnswers.clear(); simDogRan.clear();
    nas_mailAdd(DEV, nlp::K_ASK, "temp", "", 1800);
    nas_mailAdd(DEV, nlp::K_CMD, "fail", "", 1800);
    nas_mailAdd(DEV, nlp::K_CMD, "dance", "", 1800);
    t0 = g_now;
    NasLink::backupNow();                       // DogC talks to QuasiPC for other reasons: the answer says something waits
    for (int i = 0; i < 60 && simAnswers.size() < 3; i++) run(1000);
    CHECK(simAnswers.size() == 3, "three waiting: all answered in one round (%u in %u s, not 5 min later)", (unsigned)simAnswers.size(), (unsigned)((g_now - t0) / 1000));
    bool q = false, f = false, u = false;
    for (auto& a : simAnswers) {
        if (a.name == "temp" && a.kind == nlp::K_ASK && a.res == 0 && a.text == "21") q = true;
        if (a.name == "fail" && a.res == 1) f = true;
        if (a.name == "dance" && a.res == 2) u = true;
    }
    CHECK(q, "question answered with its value");
    CHECK(f, "a command that fails says so");
    CHECK(u, "an unknown name is answered \"unknown\"");
    CHECK(nas_mailCount() == 0, "nothing left waiting on QuasiPC");

    simAnswers.clear(); simDogRan.clear();
    lossRate = 0.3;
    for (int k = 0; k < 5; k++) nas_mailAdd(DEV, nlp::K_CMD, "ping", "", 3600);
    for (int i = 0; i < 40 && simAnswers.size() < 4; i++) run(30000);
    lossRate = 0;
    run(10 * 60000);
    int ok = 0;
    for (auto& a : simAnswers) if (a.res == 0) ok++;
    CHECK(ok == 4 && simDogRan.size() == 4, "30%% of frames lost: 4 commands (the most QuasiPC keeps for one board) answered %d, run %u times, never twice",
          ok, (unsigned)simDogRan.size());

    simAnswers.clear(); simDogRan.clear();
    nas_setPerm(DEV, 1);                       // The owner takes Commands away
    NasLink::setCommands(false); NasLink::setCommands(true);
    run(60000);
    CHECK(jnum("nasCmdP") == 2, "permission taken away: the dashboard says so (%ld)", jnum("nasCmdP"));
    probes(0, 10, 1000);
    run(6 * 60000);
    CHECK(probesOnce(0, 10) == 10 && jnum("nasSt") == 3, "and the logs still go (Send is a different permission)");
}

struct Sc { const char* name; const char* what; void (*fn)(); };
static const Sc SCS[] = {
    {"crypto",   "crypto works as the standard says",                        sc_crypto},
    {"basic",    "same home Wi-Fi: pairing, lists, logs",             sc_basic},
    {"pin",      "wrong PIN, pairing closed",                                sc_pin},
    {"hotspot",  "NAS on its own hotspot, another channel",                  sc_hotspot},
    {"denied",   "Send permission off, then on",                             sc_denied},
    {"lossy",    "30% of frames lost, 5% damaged",                           sc_lossy},
    {"restart",  "the NAS restarts while a list is being copied",            sc_nasRestart},
    {"burst",    "100 lines at once (bigger than the RAM buffer)",           sc_burst},
    {"flood",    "NAS away for long: more lines than the flash queue holds", sc_flood},
    {"reset",    "factory reset: the NAS hears it before the erase",         sc_resetNotice},
    {"urgent",   "NAS away for a long time, then a danger alert",            sc_urgent},
    {"restore",  "factory reset: pair again, restore the lists",             sc_restore},
    {"settings", "settings copied, changed, restored",                      sc_settings},
    {"newparts", "new partition table: files erased, settings kept",         sc_newPartitions},
    {"radar",    "a Bluetooth round every 5 min: the NAS link waits for it",   sc_radarOn},
    {"keep",     "pair again and keep this DogC's lists",                sc_keep},
    {"edit",     "edited, emptied and radar lists",                          sc_edit},
    {"nostore",  "NAS without storage",                                      sc_noStorage},
    {"removed",  "board removed on the NAS",                                 sc_removed},
    {"stranger", "another QuasiPC says UNPAIRED: ignored",                    sc_stranger},
    {"presence", "the NAS sees DogC on/off: ESP-NOW ping, HTTP backup",     sc_presence},
    {"presencehttp", "ESP-NOW blocked, HTTP still answers",                  sc_presenceHttp},
    {"commands", "commands and questions from QuasiPC's Q Automate",       sc_commands},
};

int main(int argc, char** argv) {
    const char* only = nullptr;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) simVerbose = true;
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) { unsigned sd = atoi(argv[++i]); rngAir.seed(sd); rngKeys.seed(sd * 7919u); }
        else only = argv[i];
    }
    setvbuf(stdout, nullptr, _IONBF, 0);
    int bad = 0, n = 0;
    for (auto& s : SCS) {
        if (only && strcmp(only, s.name)) continue;
        n++;
        printf("\n== %s: %s\n", s.name, s.what);
        pid_t p = fork();
        if (p == 0) { s.fn(); _exit(fails ? 1 : 0); }
        int st = 0;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) { bad++; if (!WIFEXITED(st)) printf("    CRASH (signal %d)\n", WTERMSIG(st)); }
    }
    printf("\n%d of %d scenarios passed\n", n - bad, n);
    return bad ? 1 : 0;
}
