#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// ============================================================================
// BLUETOOTH RADAR (BLE)
//  - On/off switch: when off, Bluetooth is never started and the radar uses no RAM.
//  - Live radar in the dashboard: shows every Bluetooth device nearby.
//  - Watch (Telegram-only): keeps a small record of the devices that matter and
//    warns when an unknown one is very close.
//
// RAM: the Bluetooth stack is the expensive part, so it is switched ON ONLY while
// listening (a few seconds per round) and kept on only while the radar page is
// open. It is started by hand with a slimmer controller setup than the default.
// The device lists live in flash: they are read into RAM only for the moment a
// round is processed, then released.
//
// The antenna is shared with Wi-Fi, so the radio is only borrowed briefly: one
// passive listen per round (30 ms out of every 100 ms, for 1 s). Bluetooth is
// switched on just before it and off right after: ~1.5 s every 5 minutes.
//
// Which devices are kept:
//  - Trusted (whitelist)            -> shown, never stored, never alerted
//  - Farther than "ignore" distance -> shown, never stored
//  - Named                          -> stored by name (a named device may change MAC)
//  - Unnamed, address that changes  -> shown only (privacy address: can't be followed)
//  - Unnamed, fixed address         -> "learning" list for up to 2 h; if it is still
//    around 20+ minutes after the first sighting, its address is really fixed and
//    it is stored. Passers-by are never stored.
//  - Alert: not trusted, closer than the "alert" distance, and named or stored.
// Records not seen for 30 days are forgotten.
// ============================================================================

#define BLE_LIVE_MAX        40      // Devices shown in the live radar
#define BLE_ANON_MAX        48      // Unnamed fixed-address devices being "learned"
#define BLE_REC_MAX         32      // Stored devices
#define BLE_WL_MAX          16      // Trusted Bluetooth devices
#define BLE_NAME_LEN        21      // 20 chars + terminator

// The list shows the devices of the last round: kept one round + 1 min (see liveTtlSec)
#define BLE_ANON_TTL_SEC        7200UL    // Learning list keeps a device up to 2 h
#define BLE_FIXED_PROOF_SEC     1200UL    // Same address 20+ min later = fixed (privacy addresses rotate ~15 min)
#define BLE_REC_FORGET_SEC      2592000UL // Records not seen for 30 days are dropped
#define BLE_REC_TOUCH_SEC       600UL     // "Last seen" is refreshed in flash at most every 10 min
#define BLE_VISIT_GAP_SEC       1800UL    // Seen again after 30+ min away = a new visit
#define BLE_ALERT_COOLDOWN_SEC  21600UL   // Same device alerts again at most every 6 h
#define BLE_MIN_HEAP_INIT       90000     // Free RAM needed to switch Bluetooth on

#define BLE_DEF_EVERY_MIN   5
#define BLE_DEF_NEAR_M      5
#define BLE_DEF_FAR_M       20

enum BleAddrKind : uint8_t {
    BLE_KIND_PUBLIC   = 0,   // Factory address: never changes
    BLE_KIND_STATIC   = 1,   // Random but fixed (changes only on power cycle)
    BLE_KIND_ROTATING = 2    // Privacy address: changes regularly
};

enum BleHint : uint8_t {
    HINT_NONE = 0, HINT_APPLE, HINT_FINDMY, HINT_TILE, HINT_SMARTTAG,
    HINT_MICROSOFT, HINT_SAMSUNG, HINT_GOOGLE, HINT_XIAOMI, HINT_GARMIN,
    HINT_AMAZON, HINT_ESPRESSIF, HINT_COUNT
};

// What the watch decided about a live device (shown as a tag in the radar)
enum BleTag : uint8_t {
    TAG_NEW = 0,       // Not processed yet
    TAG_TRUSTED,       // In the whitelist
    TAG_FAR,           // Beyond the "ignore" distance
    TAG_PRIVATE,       // Unnamed, changing address: shown only
    TAG_LEARNING,      // Unnamed, fixed address, not proven yet
    TAG_SAVED,         // Stored
    TAG_ALERT,         // Very close and unknown
    TAG_SEEN           // Watch off: only shown
};

struct BleLive {
    uint8_t  mac[6];          // Most significant byte first
    uint8_t  kind;            // BleAddrKind
    uint8_t  hint;            // BleHint
    int8_t   rssi;
    uint8_t  tag;             // BleTag (written by the main loop only)
    uint32_t lastSec;         // Uptime when last heard
    char     name[BLE_NAME_LEN];
};

// Stored in flash ("/ble_rec.bin")
struct BleRecord {
    uint8_t  mac[6];          // Fixed address, or the last one used by a named device
    uint8_t  named;           // 1 = identified by name
    uint8_t  hint;
    int8_t   bestRssi;
    uint8_t  kind;
    uint16_t count;           // Visits
    uint32_t firstEpoch;
    uint32_t lastEpoch;
    uint32_t alertEpoch;      // Last alert (0 = never): survives restarts
    char     name[BLE_NAME_LEN];
};

// Stored in flash ("/ble_learn.bin")
struct BleAnon {
    uint8_t  mac[6];
    uint8_t  rounds;
    uint8_t  pad;
    uint32_t firstEpoch;
    uint32_t lastEpoch;
};

struct BleTrusted {
    uint8_t named;
    uint8_t mac[6];
    char    name[BLE_NAME_LEN];   // Device name (named) or empty
    char    label[BLE_NAME_LEN];  // Name chosen by the user
};

class BleRadarModule {
public:
    static void begin(SystemConfig* cfg);
    static void loop();                 // Switches Bluetooth off when nobody is looking
    static bool isDue();                // Scheduler: a radar round is wanted
    static bool runStep();              // Scheduler step, true when the round is complete
    static void abort();
    static uint8_t getProgressPercent();

    // On/off switch (off = Bluetooth never started, no RAM used)
    static void setEnabled(bool on);
    static bool isEnabled() { return _cfg && _cfg->bleRadarEnabled; }

    // Dashboard
    static bool watchActive();          // Radar on, watch on and Telegram set up
    static bool isListening() { return _ready; }
    static bool isScanning() { return _phase != PH_IDLE; }   // A round is running: the radio is busy

    static bool initFailed() { return _initFail; }
    static uint32_t getRamCost() { return _ramCost; }
    static uint32_t getLastRoundSec() { return _lastRoundSec; }
    static uint8_t  getNearbyCount();
    static uint8_t  getAlertCount() { return _alertsSinceBoot; }
    static uint8_t  getEveryMin() { return _everyMin; }
    static uint8_t  getNearM() { return _nearM; }
    static uint8_t  getFarM() { return _farM; }
    static bool     setSettings(uint8_t everyMin, uint8_t nearM, uint8_t farM);

    // Lists (read from flash into a buffer supplied by the caller)
    static uint8_t getLiveSnapshot(BleLive* out, uint8_t max);
    static uint8_t readRecords(BleRecord* out);         // out: BLE_REC_MAX entries
    static uint8_t readTrusted(BleTrusted* out);        // out: BLE_WL_MAX entries
    static uint8_t recordCount();
    static uint8_t learningCount();
    static uint8_t trustedCount();
    static const char* findTrusted(const BleTrusted* wl, uint8_t n, const uint8_t* mac, const char* name);

    // Keys are "AA:BB:CC:DD:EE:FF" or "name:<device name>"
    static bool trust(const String& key, const String& label);
    static bool untrust(const String& key);
    static bool forget(const String& key);
    static void forgetAll();

    static String keyOf(const uint8_t* mac, const char* name, bool named);
    static const char* hintText(uint8_t hint);
    static float distanceM(int8_t rssi);

private:
    static SystemConfig* _cfg;
    static bool _ready, _initFail;
    static uint32_t _ramCost;
    static unsigned long _lastWatchMs, _failAt;
    static uint32_t _lastRoundSec;
    static uint8_t  _everyMin, _nearM, _farM;
    static int8_t   _nearRssi, _farRssi;
    static uint8_t  _alertsSinceBoot;

    enum Phase : uint8_t { PH_IDLE, PH_BURST, PH_GAP, PH_PROCESS };
    static Phase _phase;
    static uint8_t _burst, _bursts;
    static unsigned long _phaseStart;

    static uint32_t liveTtlSec();        // How long a device stays in the list: one round + 1 min
    static bool startBluetooth();
    static void stopBluetooth(bool keepList = false);   // keepList: after a round (its devices stay on the page)
    static bool startBurst();
    static void processRound();
    static void computeThresholds();
    static bool parseKey(const String& key, bool& named, uint8_t* mac, String& name);
    static void writeRecords(const BleRecord* r, uint8_t n);
    static uint8_t readAnon(BleAnon* out);
    static void writeAnon(const BleAnon* a, uint8_t n);
    static void writeTrusted(const BleTrusted* t, uint8_t n);
};
