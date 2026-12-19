#include "monitor/ble_radar.h"
#include <esp_bt.h>
#include <nimble/nimble_port.h>
#include <host/ble_hs.h>
#include <host/ble_gap.h>
#include <WiFi.h>
#include <math.h>
#include "core/activity_log.h"
#include "core/telegram_queue.h"
#include "core/scheduler.h"
#include "core/mem_guard.h"

#define PATH_BLE_RECORDS "/ble_rec.bin"
#define PATH_BLE_LEARN   "/ble_learn.bin"
#define BLE_FILE_MAGIC   0xB1
#define BLE_REC_VERSION  2
#define BLE_ANON_VERSION 1

// Radio timing (the antenna is shared with Wi-Fi): listen 30 ms every 100 ms,
// 1 s per burst, then give the radio back to Wi-Fi for 1.5 s
#define BLE_SCAN_ITVL      160    // 100 ms in 0.625 ms units
#define BLE_SCAN_WINDOW    48     // 30 ms
#define BLE_BURST_MS       1000
#define BLE_GAP_MS         1500UL
#define BLE_BURSTS_WATCH   1      // One 1 s listen per round (as the Blue Radar project): Bluetooth on ~1.5 s
#define BLE_FAIL_RETRY_MS  1800000UL  // After a failed start, retry after 30 min

// Slimmer Bluetooth stack than the defaults: we only listen, so the controller
// needs one radio "activity" (default 6) and a small duplicate filter (default 100),
// and the host task a smaller stack (our scan callback is tiny, default 5 KB)
#define BLE_CTRL_MAX_ACT   2
#define BLE_CTRL_DUP_CACHE 30
#define BLE_HOST_STACK     4096

// The core releases Bluetooth memory at boot unless a library says it is in use:
// we drive the stack ourselves, so we say it here
extern "C" bool bleInUse(void) { return true; }

// ----------------------------------------------------------------------------
// Live table: exists only while Bluetooth is on. Written by the Bluetooth task
// (scan callback) and read by the main loop, always under the spinlock.
// ----------------------------------------------------------------------------
static portMUX_TYPE   s_mux = portMUX_INITIALIZER_UNLOCKED;
static BleLive*       s_live = nullptr;
static uint8_t        s_liveCount = 0;
static volatile bool  s_burstDone = false;
static volatile uint32_t s_roundStartSec = 0;
static volatile bool  s_synced = false;
static volatile bool  s_hostRunning = false;
static uint8_t        s_lastNearby = 0;       // Devices heard in the last round (shown while Bluetooth is off)
static bool           s_roundLog = false;     // Scheduled watch round: it also remembers devices (flash)

SystemConfig* BleRadarModule::_cfg = nullptr;
bool     BleRadarModule::_ready = false;
bool     BleRadarModule::_initFail = false;
uint32_t BleRadarModule::_ramCost = 0;
unsigned long BleRadarModule::_lastWatchMs = 0;
unsigned long BleRadarModule::_failAt = 0;
uint32_t BleRadarModule::_lastRoundSec = 0;
uint8_t  BleRadarModule::_everyMin = BLE_DEF_EVERY_MIN;
uint8_t  BleRadarModule::_nearM = BLE_DEF_NEAR_M;
uint8_t  BleRadarModule::_farM = BLE_DEF_FAR_M;
int8_t   BleRadarModule::_nearRssi = -74;
int8_t   BleRadarModule::_farRssi = -88;
uint8_t  BleRadarModule::_alertsSinceBoot = 0;
BleRadarModule::Phase BleRadarModule::_phase = BleRadarModule::PH_IDLE;
uint8_t  BleRadarModule::_burst = 0;
uint8_t  BleRadarModule::_bursts = BLE_BURSTS_WATCH;
unsigned long BleRadarModule::_phaseStart = 0;

// ============================================================================
// BLUE LED: on while Bluetooth is listening
// ============================================================================
static void bleLed(bool on) {
#if LED_IS_RGB
    rgbLedWrite(LED_BUILTIN_PIN, 0, 0, on ? 32 : 0);
#else
    digitalWrite(LED_BUILTIN_PIN, (on != (bool)LED_ACTIVE_LOW) ? HIGH : LOW);
#endif
}

// ============================================================================
// ADVERTISEMENT PARSING (runs in the Bluetooth task: no allocations)
// ============================================================================
static bool isTrackerHint(uint8_t h) { return h == HINT_FINDMY || h == HINT_TILE || h == HINT_SMARTTAG; }

// Copies a device name keeping it safe for our files and JSON:
// control characters dropped, '|' replaced, cut on a UTF-8 boundary
static void copyName(char* out, const uint8_t* v, uint8_t len) {
    uint8_t j = 0;
    for (uint8_t i = 0; i < len && j < BLE_NAME_LEN - 1; i++) {
        uint8_t c = v[i];
        if (c == 0) break;
        if (c < 0x20 || c == 0x7F) continue;
        out[j++] = (c == '|') ? '/' : (char)c;
    }
    // Don't leave half of a multi-byte character at the end
    if (j > 0 && ((uint8_t)out[j - 1] & 0x80)) {
        uint8_t k = j;
        while (k > 0 && ((uint8_t)out[k - 1] & 0xC0) == 0x80) k--;   // Continuation bytes
        if (k > 0) {
            uint8_t lead = (uint8_t)out[k - 1];
            uint8_t need = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
            if ((uint8_t)(j - (k - 1)) < need) j = k - 1;
        }
    }
    while (j > 0 && out[j - 1] == ' ') j--;
    out[j] = 0;
}

static uint8_t hintFromCompany(uint16_t cid) {
    switch (cid) {
        case 0x004C: return HINT_APPLE;
        case 0x0006: return HINT_MICROSOFT;
        case 0x0075: return HINT_SAMSUNG;
        case 0x00E0: return HINT_GOOGLE;
        case 0x038F:
        case 0x0157: return HINT_XIAOMI;     // Xiaomi, Huami (Amazfit / Mi Band)
        case 0x0087: return HINT_GARMIN;
        case 0x0171: return HINT_AMAZON;
        case 0x02E5: return HINT_ESPRESSIF;
        default:     return HINT_NONE;
    }
}

static uint8_t hintFromService(uint16_t uuid) {
    switch (uuid) {
        case 0xFEED:
        case 0xFEEC: return HINT_TILE;
        case 0xFD5A: return HINT_SMARTTAG;
        default:     return HINT_NONE;
    }
}

static void setHint(uint8_t& hint, uint8_t h) {
    if (h == HINT_NONE) return;
    if (hint == HINT_NONE || (isTrackerHint(h) && !isTrackerHint(hint))) hint = h;
}

static void parseAdv(const uint8_t* d, uint8_t len, char* name, uint8_t& hint) {
    name[0] = 0;
    hint = HINT_NONE;
    uint8_t i = 0;
    while (i + 1 < len) {
        uint8_t l = d[i];
        if (l == 0 || i + 1 + l > len) break;
        uint8_t t = d[i + 1];
        const uint8_t* v = d + i + 2;
        uint8_t vl = l - 1;
        if (t == 0x09 || (t == 0x08 && !name[0])) {
            copyName(name, v, vl);                            // Complete / shortened local name
        } else if (t == 0xFF && vl >= 2) {                    // Manufacturer data
            uint16_t cid = v[0] | (v[1] << 8);
            if (cid == 0x004C && vl >= 3 && v[2] == 0x12) setHint(hint, HINT_FINDMY);   // Apple Find My
            else setHint(hint, hintFromCompany(cid));
        } else if ((t == 0x02 || t == 0x03) && vl >= 2) {     // 16-bit service list
            for (uint8_t k = 0; k + 1 < vl; k += 2) setHint(hint, hintFromService(v[k] | (v[k + 1] << 8)));
        } else if (t == 0x16 && vl >= 2) {                    // 16-bit service data
            setHint(hint, hintFromService(v[0] | (v[1] << 8)));
        }
        i += l + 1;
    }
}

// Called by the Bluetooth task for every advertisement heard
static int onGapEvent(struct ble_gap_event* ev, void*) {
    if (ev->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        s_burstDone = true;
        return 0;
    }
    if (ev->type != BLE_GAP_EVENT_DISC || s_live == nullptr) return 0;

    const auto& dc = ev->disc;
    uint8_t mac[6];
    for (uint8_t i = 0; i < 6; i++) mac[i] = dc.addr.val[5 - i];
    uint8_t kind = dc.addr.type == BLE_ADDR_PUBLIC ? BLE_KIND_PUBLIC
                 : (dc.addr.val[5] & 0xC0) == 0xC0 ? BLE_KIND_STATIC : BLE_KIND_ROTATING;
    char name[BLE_NAME_LEN];
    uint8_t hint;
    parseAdv(dc.data, dc.length_data, name, hint);
    uint32_t now = millis() / 1000;

    portENTER_CRITICAL(&s_mux);
    int slot = -1, oldest = -1, weakest = -1;
    for (uint8_t i = 0; i < s_liveCount; i++) {
        if (memcmp(s_live[i].mac, mac, 6) == 0) { slot = i; break; }
        if (oldest < 0 || s_live[i].lastSec < s_live[oldest].lastSec) oldest = i;
        if (weakest < 0 || s_live[i].rssi < s_live[weakest].rssi) weakest = i;
    }
    bool fresh = false;
    if (slot < 0) {
        if (s_liveCount < BLE_LIVE_MAX) slot = s_liveCount++;
        else if (s_live[oldest].lastSec < s_roundStartSec) slot = oldest;   // Not heard this round
        else if (dc.rssi > s_live[weakest].rssi) slot = weakest;           // Crowded: keep the closest
        fresh = slot >= 0;
    }
    if (slot >= 0) {
        BleLive& e = s_live[slot];
        if (fresh) {
            memcpy(e.mac, mac, 6);
            e.name[0] = 0;
            e.hint = HINT_NONE;
            e.tag = TAG_NEW;
        }
        e.kind = kind;
        e.rssi = dc.rssi;
        e.lastSec = now;
        if (name[0]) memcpy(e.name, name, BLE_NAME_LEN);
        setHint(e.hint, hint);
    }
    portEXIT_CRITICAL(&s_mux);
    return 0;
}

// ============================================================================
// BLUETOOTH STACK, started by hand (slimmer than the library defaults)
// ============================================================================
static void onSync(void) { s_synced = true; }
static void onReset(int) { s_synced = false; }

static void hostTask(void*) {
    s_hostRunning = true;
    nimble_port_run();          // Returns after nimble_port_stop()
    s_hostRunning = false;
    vTaskDelete(NULL);
}

static void stackDown() {
    if (ble_gap_disc_active()) ble_gap_disc_cancel();
    if (s_hostRunning) {
        nimble_port_stop();
        for (int i = 0; i < 100 && s_hostRunning; i++) vTaskDelay(pdMS_TO_TICKS(10));
    }
    esp_nimble_deinit();
    esp_bt_controller_disable();
    esp_bt_controller_deinit();
}

static bool stackUp() {
    esp_bt_controller_config_t cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    cfg.ble_max_act     = BLE_CTRL_MAX_ACT;
    cfg.normal_adv_size = BLE_CTRL_DUP_CACHE;
    cfg.mesh_adv_size   = 10;
    esp_err_t e = esp_bt_controller_init(&cfg);
    if (e != ESP_OK) {   // Fall back to the standard setup
        esp_bt_controller_config_t def = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
        e = esp_bt_controller_init(&def);
    }
    if (e != ESP_OK) return false;
    if (esp_bt_controller_enable(ESP_BT_MODE_BLE) != ESP_OK) {
        esp_bt_controller_deinit();
        return false;
    }
    if (esp_nimble_init() != ESP_OK) {
        esp_bt_controller_disable();
        esp_bt_controller_deinit();
        return false;
    }
    s_synced = false;
    ble_hs_cfg.sync_cb  = onSync;
    ble_hs_cfg.reset_cb = onReset;
    if (xTaskCreatePinnedToCore(hostTask, "ble_host", BLE_HOST_STACK, nullptr,
                                configMAX_PRIORITIES - 4, nullptr, 0) != pdPASS) {
        esp_nimble_deinit();
        esp_bt_controller_disable();
        esp_bt_controller_deinit();
        return false;
    }
    for (int i = 0; i < 300 && !s_synced; i++) vTaskDelay(pdMS_TO_TICKS(10));   // Usually < 100 ms
    if (!s_synced) {
        stackDown();
        return false;
    }
    return true;
}

// ============================================================================
// SETUP & SETTINGS
// ============================================================================
void BleRadarModule::begin(SystemConfig* cfg) {
    _cfg = cfg;
#if !LED_IS_RGB
    pinMode(LED_BUILTIN_PIN, OUTPUT);
#endif
    bleLed(false);
    _everyMin = Storage.loadUInt("ble_every", BLE_DEF_EVERY_MIN);
    _nearM    = Storage.loadUInt("ble_near", BLE_DEF_NEAR_M);
    _farM     = Storage.loadUInt("ble_far", BLE_DEF_FAR_M);
    if (_everyMin < 1 || _everyMin > 15) _everyMin = BLE_DEF_EVERY_MIN;
    if (_nearM < 1 || _nearM > 10) _nearM = BLE_DEF_NEAR_M;
    if (_farM <= _nearM || _farM > 50) _farM = BLE_DEF_FAR_M;
    computeThresholds();
    // First watch round about a minute after boot
    _lastWatchMs = millis() - (unsigned long)_everyMin * 60000UL + 60000UL;
}

void BleRadarModule::setEnabled(bool on) {
    if (!_cfg) return;
    _cfg->bleRadarEnabled = on;
    if (!on) {
        abort();
        stopBluetooth();
        ActivityLog.add("BT", true, "Bluetooth radar off");
    } else {
        _initFail = false;
        _lastWatchMs = millis() - (unsigned long)_everyMin * 60000UL + 5000UL;
        ActivityLog.add("BT", true, "Bluetooth radar on");
    }
}

bool BleRadarModule::setSettings(uint8_t everyMin, uint8_t nearM, uint8_t farM) {
    if (everyMin < 1 || everyMin > 15 || nearM < 1 || nearM > 10 || farM <= nearM || farM > 50) return false;
    _everyMin = everyMin;
    _nearM = nearM;
    _farM = farM;
    Storage.saveUInt("ble_every", everyMin);
    Storage.saveUInt("ble_near", nearM);
    Storage.saveUInt("ble_far", farM);
    computeThresholds();
    return true;
}

// Distance from signal strength (1 m reference -59 dBm, indoor factor 2.2).
// A rough estimate: walls, pockets and bodies make devices look farther.
float BleRadarModule::distanceM(int8_t rssi) {
    return powf(10.0f, (-59.0f - (float)rssi) / 22.0f);
}

void BleRadarModule::computeThresholds() {
    _nearRssi = (int8_t)lroundf(-59.0f - 22.0f * log10f((float)_nearM));
    _farRssi  = (int8_t)lroundf(-59.0f - 22.0f * log10f((float)_farM));
}

bool BleRadarModule::watchActive() {
    return isEnabled() && _cfg->bleEnabled && TelegramQueue.isConfigured();
}

uint32_t BleRadarModule::liveTtlSec() {
    return (uint32_t)_everyMin * 60UL + 60UL;
}

const char* BleRadarModule::hintText(uint8_t hint) {
    switch (hint) {
        case HINT_APPLE:     return "Apple device";
        case HINT_FINDMY:    return "Apple Find My tag (AirTag or lost Apple device)";
        case HINT_TILE:      return "Tile tracker tag";
        case HINT_SMARTTAG:  return "Samsung SmartTag";
        case HINT_MICROSOFT: return "Microsoft / Windows device";
        case HINT_SAMSUNG:   return "Samsung device";
        case HINT_GOOGLE:    return "Google / Android device";
        case HINT_XIAOMI:    return "Xiaomi / Amazfit device";
        case HINT_GARMIN:    return "Garmin device";
        case HINT_AMAZON:    return "Amazon device";
        case HINT_ESPRESSIF: return "ESP32 / smart-home gadget";
        default:             return "";
    }
}

// ============================================================================
// BLUETOOTH ON / OFF (on while the radar is on, except short pauses)
// ============================================================================
bool BleRadarModule::startBluetooth() {
    if (_ready) return true;
    if (_initFail && millis() - _failAt < BLE_FAIL_RETRY_MS) return false;
    if (ESP.getFreeHeap() < BLE_MIN_HEAP_INIT) {
        ActivityLog.add("BT", false, "Not enough free RAM to switch Bluetooth on, retrying later");
        return false;
    }
    uint32_t before = ESP.getFreeHeap();
    bool fresh = !s_live;                     // The list of the previous round is kept between rounds
    if (fresh) {
        s_live = new (std::nothrow) BleLive[BLE_LIVE_MAX];
        if (!s_live) return false;
        s_liveCount = 0;
    }
    // Wi-Fi and Bluetooth share the antenna: Wi-Fi must allow the radio to be borrowed
    WiFi.setSleep(true);
    if (!stackUp()) {
        WiFi.setSleep(false);
        if (fresh) { delete[] s_live; s_live = nullptr; }
        _initFail = true;
        _failAt = millis();
        ActivityLog.add("BT", false, "Bluetooth could not start, will retry later");
        return false;
    }
    uint32_t after = ESP.getFreeHeap();
    _ramCost = before > after ? before - after : 0;
    _ready = true;
    _initFail = false;
    return true;
}

void BleRadarModule::stopBluetooth(bool keepList) {
    if (!_ready && !(s_live && !keepList)) return;
    if (_ready) {
        bleLed(false);
        stackDown();             // After this the Bluetooth task can't touch the live table
        WiFi.setSleep(false);
        _ready = false;
    }
    _phase = PH_IDLE;
    if (keepList) return;        // After a round: its devices stay on the page until the next one
    portENTER_CRITICAL(&s_mux);
    BleLive* old = s_live;
    s_live = nullptr;
    s_liveCount = 0;
    portEXIT_CRITICAL(&s_mux);
    delete[] old;
}

// Bluetooth is on ONLY during a round (a few seconds, blue light on). This check
// never switches it on: it only makes sure it is off outside a round (e.g. after a
// round stopped by the scheduler's time budget), and frees everything when the
// radar is switched off.
void BleRadarModule::loop() {
    static unsigned long lastCheck = 0;
    if (millis() - lastCheck < 1000UL) return;
    lastCheck = millis();
    if (_phase != PH_IDLE) return;                        // A round is running
    if (!isEnabled()) { if (_ready || s_live) stopBluetooth(); return; }     // Off: all RAM back
    if (_ready && Scheduler.getState() != SystemState::TASK_BLE_SCAN) stopBluetooth(true);
}

// ============================================================================
// SCHEDULER TASK
// ============================================================================
// One round every few minutes (5 by default) while the radar is on, whether the page
// is open or not. The watch only decides if the round also remembers and alerts.
bool BleRadarModule::isDue() {
    if (!isEnabled()) return false;
    return millis() - _lastWatchMs >= (unsigned long)_everyMin * 60000UL;
}

bool BleRadarModule::startBurst() {
    struct ble_gap_disc_params p = {};
    p.itvl = BLE_SCAN_ITVL;
    p.window = BLE_SCAN_WINDOW;
    p.filter_policy = 0;
    p.limited = 0;
    p.passive = 1;              // Listen only: DogC never transmits to the devices
    p.filter_duplicates = 1;    // One report per device per burst
    s_burstDone = false;
    int rc = ble_gap_disc(BLE_OWN_ADDR_PUBLIC, BLE_BURST_MS, &p, onGapEvent, nullptr);
    if (rc == BLE_HS_EALREADY) {
        ble_gap_disc_cancel();
        rc = ble_gap_disc(BLE_OWN_ADDR_PUBLIC, BLE_BURST_MS, &p, onGapEvent, nullptr);
    }
    _phaseStart = millis();
    if (rc != 0) {
        Serial.printf("[BLE] Scan start failed (rc=%d)\n", rc);
        return false;
    }
    bleLed(true);
    return true;
}

bool BleRadarModule::runStep() {
    unsigned long now = millis();
    switch (_phase) {
        case PH_IDLE: {
            bool watchRound = watchActive();
            s_roundLog = watchRound;
            _lastWatchMs = now;
            if (!startBluetooth()) {
                // Retry in a minute (not on every loop)
                _lastWatchMs = now - (unsigned long)_everyMin * 60000UL + 60000UL;
                return true;
            }
            _bursts = BLE_BURSTS_WATCH;
            _burst = 0;
            s_roundStartSec = now / 1000;
            if (!startBurst()) {
                ActivityLog.add("BT", false, "Bluetooth radar could not listen, will retry");
                stopBluetooth(true);
                return true;
            }
            _phase = PH_BURST;
            return false;
        }

        case PH_BURST:
            if (s_burstDone || now - _phaseStart > BLE_BURST_MS + 2000UL) {
                if (!s_burstDone && ble_gap_disc_active()) ble_gap_disc_cancel();
                bleLed(false);
                _burst++;
                _phaseStart = now;
                _phase = _burst >= _bursts ? PH_PROCESS : PH_GAP;
            }
            return false;

        case PH_GAP:
            // The radio belongs to Wi-Fi now
            if (now - _phaseStart >= BLE_GAP_MS) _phase = startBurst() ? PH_BURST : PH_PROCESS;
            return false;

        case PH_PROCESS:
        default:
            processRound();
            _lastRoundSec = millis() / 1000;
            stopBluetooth(true);                  // Off right away: RAM back, Wi-Fi fully awake again
            return true;
    }
}

void BleRadarModule::abort() {
    if (_ready && ble_gap_disc_active()) ble_gap_disc_cancel();
    bleLed(false);
    _phase = PH_IDLE;
}

uint8_t BleRadarModule::getProgressPercent() {
    if (_phase == PH_IDLE) return 0;
    if (_phase == PH_PROCESS) return 99;
    return (uint8_t)((_burst * 100) / (_bursts ? _bursts : 1));
}

// ============================================================================
// WATCH LOGIC (main loop). Lists are read from flash, updated, written back
// only when something meaningful changed, and released.
// ============================================================================
static String mdSafe(const char* s) {
    String o(s);
    o.replace("*", " "); o.replace("_", " "); o.replace("`", " "); o.replace("[", "(");
    return o;
}

static String macText(const uint8_t* m) {
    char b[18];
    snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    return String(b);
}

static int findRec(const BleRecord* rec, uint8_t n, const uint8_t* mac, const char* name, bool named) {
    // Same address first (a device may show its name only in some advertisements)
    for (uint8_t i = 0; i < n; i++) {
        if (memcmp(rec[i].mac, mac, 6) == 0 && (!named || !rec[i].named || strcmp(rec[i].name, name) == 0)) return i;
    }
    if (named) {
        for (uint8_t i = 0; i < n; i++) if (rec[i].named && strcmp(rec[i].name, name) == 0) return i;
    }
    return -1;
}

static int addRec(BleRecord* rec, uint8_t& n, const BleLive& d, uint32_t epoch) {
    int slot;
    if (n < BLE_REC_MAX) {
        slot = n++;
    } else {   // Full: replace the one not seen for the longest time
        slot = 0;
        for (uint8_t i = 1; i < n; i++) {
            if (rec[i].lastEpoch < rec[slot].lastEpoch ||
                (rec[i].lastEpoch == rec[slot].lastEpoch && rec[i].count < rec[slot].count)) slot = i;
        }
    }
    BleRecord& r = rec[slot];
    memset(&r, 0, sizeof(r));
    memcpy(r.mac, d.mac, 6);
    r.named = d.name[0] ? 1 : 0;
    memcpy(r.name, d.name, BLE_NAME_LEN);
    r.hint = d.hint;
    r.kind = d.kind;
    r.bestRssi = d.rssi;
    r.firstEpoch = epoch;
    return slot;
}

void BleRadarModule::processRound() {
    uint32_t nowSec = millis() / 1000;
    uint32_t epoch  = TelegramQueueManager::clockSynced() ? (uint32_t)time(nullptr) : 0;
    // The watch needs the real time (visits, 2 h learning, 6 h alert pause)
    bool watch = watchActive() && epoch != 0;

    BleTrusted* wl  = new (std::nothrow) BleTrusted[BLE_WL_MAX];
    BleRecord*  rec = watch ? new (std::nothrow) BleRecord[BLE_REC_MAX] : nullptr;
    BleAnon*    an  = watch ? new (std::nothrow) BleAnon[BLE_ANON_MAX] : nullptr;
    if (watch && (!rec || !an)) watch = false;
    uint8_t nWl  = wl ? readTrusted(wl) : 0;
    uint8_t nRec = watch ? readRecords(rec) : 0;
    uint8_t nAn  = watch ? readAnon(an) : 0;
    bool recDirty = false, anDirty = false;

    String alerts;
    uint8_t alertLines = 0, nearby = 0, known = 0;
    AlertLevel level = LVL_WARN;

    if (watch) {
        for (uint8_t i = 0; i < nRec; ) {   // Forget devices not seen for 30 days
            if (rec[i].lastEpoch && epoch > rec[i].lastEpoch && epoch - rec[i].lastEpoch > BLE_REC_FORGET_SEC) {
                rec[i] = rec[--nRec];
                recDirty = true;
            } else i++;
        }
        for (uint8_t i = 0; i < nAn; ) {    // Learning list: 2 h at most
            if (epoch - an[i].lastEpoch > BLE_ANON_TTL_SEC) { an[i] = an[--nAn]; anDirty = true; }
            else i++;
        }
    }

    portENTER_CRITICAL(&s_mux);
    uint8_t count = s_live ? s_liveCount : 0;
    portEXIT_CRITICAL(&s_mux);

    for (uint8_t i = 0; i < count; i++) {
        BleLive d;
        bool ok = false;
        portENTER_CRITICAL(&s_mux);
        if (s_live && i < s_liveCount) { d = s_live[i]; ok = true; }
        portEXIT_CRITICAL(&s_mux);
        if (!ok || d.lastSec < s_roundStartSec) continue;   // Not heard in this round
        nearby++;

        bool named = d.name[0] != 0;
        int idx = -1;
        uint8_t tag = TAG_SEEN;
        if (findTrusted(wl, nWl, d.mac, d.name)) tag = TAG_TRUSTED;
        else if (d.rssi < _farRssi)              tag = TAG_FAR;
        else if (watch) {
            idx = findRec(rec, nRec, d.mac, d.name, named);
            if (idx < 0) {
                if (named) {
                    idx = addRec(rec, nRec, d, epoch);
                    recDirty = true;
                } else if (d.kind == BLE_KIND_ROTATING) {
                    tag = TAG_PRIVATE;      // Can't be followed: never stored
                } else {
                    int a = -1, oldest = -1;
                    for (uint8_t k = 0; k < nAn; k++) {
                        if (memcmp(an[k].mac, d.mac, 6) == 0) { a = k; break; }
                        if (oldest < 0 || an[k].lastEpoch < an[oldest].lastEpoch) oldest = k;
                    }
                    if (a < 0) {
                        a = nAn < BLE_ANON_MAX ? nAn++ : oldest;
                        memset(&an[a], 0, sizeof(BleAnon));
                        memcpy(an[a].mac, d.mac, 6);
                        an[a].firstEpoch = epoch;
                        anDirty = true;
                    }
                    an[a].lastEpoch = epoch;
                    if (an[a].rounds < 255) an[a].rounds++;
                    if (s_roundLog) anDirty = true;   // Live rounds don't wear the flash
                    if (an[a].rounds >= 2 && epoch - an[a].firstEpoch >= BLE_FIXED_PROOF_SEC) {
                        an[a] = an[--nAn];            // Proven fixed: moves to the records
                        anDirty = true;
                        idx = addRec(rec, nRec, d, epoch);
                        recDirty = true;
                    } else {
                        tag = TAG_LEARNING;
                    }
                }
            }
            if (idx >= 0) {
                BleRecord& r = rec[idx];
                bool newVisit = r.lastEpoch == 0 || epoch - r.lastEpoch >= BLE_VISIT_GAP_SEC;
                if (newVisit && r.count < 0xFFFF) { r.count++; recDirty = true; }
                if (r.lastEpoch == 0 || epoch - r.lastEpoch >= BLE_REC_TOUCH_SEC) { r.lastEpoch = epoch; recDirty = true; }
                if (d.rssi > r.bestRssi + 5) { r.bestRssi = d.rssi; recDirty = true; }
                if (memcmp(r.mac, d.mac, 6) != 0) { memcpy(r.mac, d.mac, 6); r.kind = d.kind; recDirty = true; }
                if (named && !r.named) { r.named = 1; memcpy(r.name, d.name, BLE_NAME_LEN); recDirty = true; }
                if (d.hint && (r.hint == HINT_NONE || (isTrackerHint(d.hint) && !isTrackerHint(r.hint)))) { r.hint = d.hint; recDirty = true; }
                known++;
                tag = TAG_SAVED;

                // Very close and unknown: alert (once every few hours per device)
                if (d.rssi >= _nearRssi && (r.alertEpoch == 0 || epoch - r.alertEpoch >= BLE_ALERT_COOLDOWN_SEC)) {
                    r.alertEpoch = epoch;
                    recDirty = true;
                    tag = TAG_ALERT;
                    if (_alertsSinceBoot < 255) _alertsSinceBoot++;
                    bool tracker = isTrackerHint(r.hint);
                    if (tracker) level = LVL_DANGER;
                    String label = r.named ? String(r.name) : String(hintText(r.hint)[0] ? hintText(r.hint) : "Unnamed device");
                    ActivityLog.alert("BT", (tracker ? "Tracker tag very close: " : "Unknown device very close: ") + label, tracker ? LVL_DANGER : LVL_WARN);
                    if (alertLines < 4) {
                        char dist[12];
                        snprintf(dist, sizeof(dist), "%.1f", distanceM(d.rssi));
                        alerts += (tracker ? "🏷️ *" : "📶 *") + mdSafe(label.c_str()) + "* - about " + dist + " m\n";
                        alerts += "   " + macText(r.mac);
                        if (r.named && hintText(r.hint)[0]) alerts += String(" · ") + hintText(r.hint);
                        if (r.count > 1 && r.firstEpoch && r.firstEpoch != epoch)
                            alerts += "\n   Seen " + String(r.count) + " times since " + TelegramQueue.formatLocalTime(r.firstEpoch, true);
                        else if (!named)
                            alerts += "\n   Its address stayed the same for a while: it's not just passing by";
                        alerts += "\n\n";
                    }
                    alertLines++;
                }
            }
        }

        portENTER_CRITICAL(&s_mux);
        if (s_live && i < s_liveCount && memcmp(s_live[i].mac, d.mac, 6) == 0) s_live[i].tag = tag;
        portEXIT_CRITICAL(&s_mux);
    }

    // Drop devices not heard for a while from the live radar
    portENTER_CRITICAL(&s_mux);
    if (s_live) {
        uint8_t w = 0;
        for (uint8_t i = 0; i < s_liveCount; i++) {
            if (nowSec - s_live[i].lastSec <= liveTtlSec()) {
                if (w != i) s_live[w] = s_live[i];
                w++;
            }
        }
        s_liveCount = w;
    }
    portEXIT_CRITICAL(&s_mux);

    if (recDirty) writeRecords(rec, nRec);
    if (anDirty) writeAnon(an, nAn);
    delete[] wl;
    delete[] rec;
    delete[] an;

    s_lastNearby = nearby;

    if (alertLines) {
        String head = level == LVL_DANGER ? "🔴 *A tracker tag that isn't yours is very close*\n\n"
                    : alertLines > 1      ? "⚠️ *Unknown Bluetooth devices very close*\n\n"
                                          : "⚠️ *Unknown Bluetooth device very close*\n\n";
        if (alertLines > 4) alerts += "…and " + String(alertLines - 4) + " more.\n\n";
        String tail = level == LVL_DANGER
            ? "Tracker tags can be hidden in a bag or a car to follow someone. If it isn't yours, look for it. If it is, open the Bluetooth Radar and mark it as trusted."
            : "If it's yours or a neighbor's, open the Bluetooth Radar in the dashboard and mark it as trusted.";
        TelegramQueue.enqueue(head + alerts + tail, level);
    }

    // Every round leaves its result in the activity feed (with or without the Telegram watch)
    ActivityLog.add("BT", true, "Radar: " + String(nearby) + " Bluetooth devices nearby" +
                    (known ? ", " + String(known) + " known" : ""));
}

// ============================================================================
// TRUSTED DEVICES & KEYS
// ============================================================================
String BleRadarModule::keyOf(const uint8_t* mac, const char* name, bool named) {
    if (named) return String("name:") + name;
    return macText(mac);
}

bool BleRadarModule::parseKey(const String& key, bool& named, uint8_t* mac, String& name) {
    if (key.startsWith("name:")) {
        named = true;
        name = key.substring(5);
        name.trim();
        if (name.length() == 0 || name.length() >= BLE_NAME_LEN) return false;
        if (name.indexOf('|') >= 0 || name.indexOf('\n') >= 0) return false;
        return true;
    }
    String canon;
    if (!StorageManager::canonicalMac(key, canon)) return false;
    named = false;
    for (uint8_t i = 0; i < 6; i++) mac[i] = (uint8_t)strtoul(canon.substring(i * 3, i * 3 + 2).c_str(), nullptr, 16);
    return true;
}

const char* BleRadarModule::findTrusted(const BleTrusted* wl, uint8_t n, const uint8_t* mac, const char* name) {
    for (uint8_t i = 0; wl && i < n; i++) {
        if (wl[i].named ? (name && name[0] && strcmp(wl[i].name, name) == 0) : memcmp(wl[i].mac, mac, 6) == 0)
            return wl[i].label;
    }
    return nullptr;
}

static bool sameTrusted(const BleTrusted& t, bool named, const uint8_t* mac, const String& name) {
    return (bool)t.named == named && (named ? name == t.name : memcmp(t.mac, mac, 6) == 0);
}

bool BleRadarModule::trust(const String& key, const String& label) {
    bool named;
    uint8_t mac[6] = {0};
    String name;
    if (!parseKey(key, named, mac, name)) return false;
    BleTrusted* wl = new (std::nothrow) BleTrusted[BLE_WL_MAX];
    if (!wl) return false;
    uint8_t n = readTrusted(wl);

    int slot = -1;   // Already trusted: just rename
    for (uint8_t i = 0; i < n; i++) if (sameTrusted(wl[i], named, mac, name)) { slot = i; break; }
    if (slot < 0) {
        if (n >= BLE_WL_MAX) { delete[] wl; return false; }
        slot = n++;
    }
    BleTrusted& t = wl[slot];
    memset(&t, 0, sizeof(t));
    t.named = named;
    memcpy(t.mac, mac, 6);
    if (named) copyName(t.name, (const uint8_t*)name.c_str(), name.length());
    String l = label;
    l.trim();
    if (l.length() == 0) l = named ? name : key;
    copyName(t.label, (const uint8_t*)l.c_str(), l.length());
    writeTrusted(wl, n);
    delete[] wl;

    forget(key);   // Trusted devices are not stored
    return true;
}

bool BleRadarModule::untrust(const String& key) {
    bool named;
    uint8_t mac[6] = {0};
    String name;
    if (!parseKey(key, named, mac, name)) return false;
    BleTrusted* wl = new (std::nothrow) BleTrusted[BLE_WL_MAX];
    if (!wl) return false;
    uint8_t n = readTrusted(wl);
    bool found = false;
    for (uint8_t i = 0; i < n; i++) {
        if (sameTrusted(wl[i], named, mac, name)) { wl[i] = wl[--n]; found = true; break; }
    }
    if (found) writeTrusted(wl, n);
    delete[] wl;
    return found;
}

bool BleRadarModule::forget(const String& key) {
    bool named;
    uint8_t mac[6] = {0};
    String name;
    if (!parseKey(key, named, mac, name)) return false;
    bool removed = false;
    BleRecord* rec = new (std::nothrow) BleRecord[BLE_REC_MAX];
    if (rec) {
        uint8_t n = readRecords(rec);
        for (uint8_t i = 0; i < n; ) {
            bool match = named ? (rec[i].named && name == rec[i].name) : memcmp(rec[i].mac, mac, 6) == 0;
            if (match) { rec[i] = rec[--n]; removed = true; }
            else i++;
        }
        if (removed) writeRecords(rec, n);
        delete[] rec;
    }
    if (!named) {
        BleAnon* an = new (std::nothrow) BleAnon[BLE_ANON_MAX];
        if (an) {
            uint8_t n = readAnon(an);
            bool chg = false;
            for (uint8_t i = 0; i < n; ) {
                if (memcmp(an[i].mac, mac, 6) == 0) { an[i] = an[--n]; chg = true; }
                else i++;
            }
            if (chg) writeAnon(an, n);
            delete[] an;
        }
    }
    return removed;
}

void BleRadarModule::forgetAll() {
    writeRecords(nullptr, 0);
    writeAnon(nullptr, 0);
}

// ============================================================================
// FLASH FILES (small binary files with a 3-byte header, trusted list as text)
// ============================================================================
static uint8_t readBin(const char* path, uint8_t version, void* out, size_t itemSize, uint8_t maxItems) {
    File f = LittleFS.open(path, "r");
    if (!f) return 0;
    uint8_t hdr[3];
    uint8_t n = 0;
    if (f.read(hdr, 3) == 3 && hdr[0] == BLE_FILE_MAGIC && hdr[1] == version && hdr[2] <= maxItems &&
        f.size() == 3 + hdr[2] * itemSize) {
        if (f.read((uint8_t*)out, hdr[2] * itemSize) == hdr[2] * itemSize) n = hdr[2];
    }
    f.close();
    return n;
}

static void writeBin(const char* path, uint8_t version, const void* data, size_t itemSize, uint8_t n) {
    File f = LittleFS.open(path, "w");
    if (!f) return;
    uint8_t hdr[3] = {BLE_FILE_MAGIC, version, n};
    f.write(hdr, 3);
    if (n && data) f.write((const uint8_t*)data, n * itemSize);
    f.close();
}

static uint8_t countBin(const char* path, size_t itemSize) {
    File f = LittleFS.open(path, "r");
    if (!f) return 0;
    size_t sz = f.size();
    f.close();
    return sz > 3 ? (uint8_t)((sz - 3) / itemSize) : 0;
}

uint8_t BleRadarModule::readRecords(BleRecord* out) {
    uint8_t n = readBin(PATH_BLE_RECORDS, BLE_REC_VERSION, out, sizeof(BleRecord), BLE_REC_MAX);
    for (uint8_t i = 0; i < n; i++) out[i].name[BLE_NAME_LEN - 1] = 0;
    return n;
}
void BleRadarModule::writeRecords(const BleRecord* r, uint8_t n) { writeBin(PATH_BLE_RECORDS, BLE_REC_VERSION, r, sizeof(BleRecord), n); }
uint8_t BleRadarModule::readAnon(BleAnon* out) { return readBin(PATH_BLE_LEARN, BLE_ANON_VERSION, out, sizeof(BleAnon), BLE_ANON_MAX); }
void BleRadarModule::writeAnon(const BleAnon* a, uint8_t n) { writeBin(PATH_BLE_LEARN, BLE_ANON_VERSION, a, sizeof(BleAnon), n); }
uint8_t BleRadarModule::recordCount() { return countBin(PATH_BLE_RECORDS, sizeof(BleRecord)); }
uint8_t BleRadarModule::learningCount() { return countBin(PATH_BLE_LEARN, sizeof(BleAnon)); }

// Format: one device per line, "AA:BB:CC:DD:EE:FF|Label" or "name:Device name|Label"
uint8_t BleRadarModule::readTrusted(BleTrusted* out) {
    uint8_t n = 0;
    File f = LittleFS.open(PATH_BLE_TAGS, "r");
    if (!f) return 0;
    while (f.available() && n < BLE_WL_MAX) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0 || line[0] == '#') continue;
        int sep = line.indexOf('|');
        String key = sep > 0 ? line.substring(0, sep) : line;
        String label = sep > 0 ? line.substring(sep + 1) : String();
        bool named;
        uint8_t mac[6] = {0};
        String name;
        if (!parseKey(key, named, mac, name)) continue;
        BleTrusted& t = out[n++];
        memset(&t, 0, sizeof(t));
        t.named = named;
        memcpy(t.mac, mac, 6);
        if (named) copyName(t.name, (const uint8_t*)name.c_str(), name.length());
        if (label.length() == 0) label = key;
        copyName(t.label, (const uint8_t*)label.c_str(), label.length());
    }
    f.close();
    return n;
}

uint8_t BleRadarModule::trustedCount() {
    BleTrusted* wl = new (std::nothrow) BleTrusted[BLE_WL_MAX];
    if (!wl) return 0;
    uint8_t n = readTrusted(wl);
    delete[] wl;
    return n;
}

void BleRadarModule::writeTrusted(const BleTrusted* t, uint8_t n) {
    String out;
    out.reserve(n * 48);
    for (uint8_t i = 0; i < n; i++) {
        out += keyOf(t[i].mac, t[i].name, t[i].named);
        out += '|';
        out += t[i].label;
        out += '\n';
    }
    Storage.overwriteFile(PATH_BLE_TAGS, out);
}

// ============================================================================
// DASHBOARD HELPERS
// ============================================================================
uint8_t BleRadarModule::getLiveSnapshot(BleLive* out, uint8_t max) {
    uint32_t nowSec = millis() / 1000;
    uint8_t n = 0;
    portENTER_CRITICAL(&s_mux);
    for (uint8_t i = 0; s_live && i < s_liveCount && n < max; i++) {
        if (nowSec - s_live[i].lastSec <= liveTtlSec()) out[n++] = s_live[i];
    }
    portEXIT_CRITICAL(&s_mux);
    return n;
}

uint8_t BleRadarModule::getNearbyCount() {
    if (!isEnabled()) return 0;
    if (!s_live) return s_lastNearby;
    uint32_t nowSec = millis() / 1000;
    uint8_t n = 0;
    portENTER_CRITICAL(&s_mux);
    for (uint8_t i = 0; s_live && i < s_liveCount; i++) {
        if (nowSec - s_live[i].lastSec <= liveTtlSec()) n++;
    }
    portEXIT_CRITICAL(&s_mux);
    return n;
}
