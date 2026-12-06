#include "core/nas_link.h"
#include "core/network_manager.h"

#if FEATURE_NAS_LINK
#include <WiFi.h>
#include <LittleFS.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <esp_rom_crc.h>
#include <esp_idf_version.h>
#include "core/nas_link_proto.h"
#include "core/scheduler.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/json_util.h"
#include "monitor/ble_radar.h"
#include "core/cpu_load.h"
#include <esp_task_wdt.h>

namespace NasLink {

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
enum : uint8_t { S_OFF = 0, S_UNPAIRED = 1, S_PAIRING = 2, S_OK = 3, S_UNREACH = 4, S_FULL = 5, S_OTHERNET = 6, S_DENIED = 7 };

static SystemConfig* _cfg = nullptr;
static bool    _on = false, _paired = false;
static uint8_t _key[16], _kid[4], _nasMac[6];
static uint8_t _okCh = 0;             // DogC's Wi-Fi channel the last time the NAS answered
static String  _nasName;
static String  _devName;              // The name the NAS knows DogC by (its folder there)
static bool    _canSend = true;       // The NAS lets DogC save (its "Send" permission, from HELLO_OK)
static const uint32_t DENIED_RETRY_MS = 1800000UL;   // Ask again every 30 min: the owner may turn Send on
static uint8_t _st = S_OFF;
static String  _msg;                  // Last pairing / problem message for the dashboard
static uint32_t _lastOkSec = 0, _lastBackupSec = 0;

// Log lines collected in RAM (allocated only while on + paired)
static const uint16_t CAP_SIZE = 1024;
static char*    _cap = nullptr;
static volatile uint16_t _capLen = 0;
static volatile bool _urgent = false;
static uint16_t _capDropped = 0;
static portMUX_TYPE _mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t _lastFlushMs = 0;

// Flash queue of lines waiting for the NAS: [0] older part, [1] current
static const char* const SPOOL[2] = {"/nas_q.old", "/nas_q.txt"};
static const uint32_t SPOOL_MAX = 12288;
static uint32_t _spSize[2] = {0, 0};
static bool     _logDue = false;
static uint32_t _logAtMs = 0;
// Send position, kept in RTC memory: a software restart doesn't resend lines
struct SendPos { uint32_t magic; uint32_t file; uint32_t off; };
static const uint32_t POS_MAGIC = 0x4E4C5031;
static RTC_NOINIT_ATTR SendPos _pos;

// Daily copy of the lists. The event log is not copied: its lines already go
// into the daily log on the NAS (capture 'E'), copying it again would only cost radio time.
// The settings travel as a file too (PATH_SETTINGS, made from NVS by Storage::exportSettings:
// no passwords, tokens, Wi-Fi name, Telegram chat or node address).
// The first NUSER files (lists and settings) are also copied a few minutes after
// a change; the others (radar records, what was already reported) once a day.
static const char* const FILES[] = {PATH_WHITELIST, PATH_LINKS, PATH_CRYPTO, PATH_BLE_TAGS, PATH_SETTINGS,
                                    "/ble_rec.bin", PATH_ARP_SEEN, PATH_PORT_SEEN, PATH_LINK_SEEN, PATH_UPNP_SEEN, PATH_LANP_SEEN};
static const uint8_t NFILES = sizeof(FILES) / sizeof(FILES[0]);
static const uint8_t NUSER = 5;
static const uint32_t BACKUP_EVERY_MS = 86400000UL;
static const uint32_t LIST_CHECK_MS = 180000UL;   // How often DogC looks for edited lists (a CRC of a few KB)
static bool     _bkForced = false;
static bool     _listsDirty = false;      // A user list changed since its last copy
static bool     _bkUserOnly = false;      // The round running was started by a change: only the user lists
static uint32_t _lcNextMs = 0;
static uint32_t _bkNextMs = 0;
static int8_t   _bkIdx = -1;          // File being copied (-1 = no round running)
static uint8_t  _bkStep = 0;          // 0 begin, 1 data, 2 end
static uint32_t _bkOff = 0, _bkSize = 0, _bkCrc = 0;
static uint8_t  _bkSent = 0;

// Right after pairing: does the NAS already keep lists for this name (an older
// DogC, or this one before a factory reset)? Then nothing is overwritten
// until the user chooses: restore them here, or replace them.
static bool     _chkFiles = false;    // LIST "files" still to ask
static bool     _ask = false;         // Waiting for the user's choice (backups paused)
static uint16_t _nasFiles = 0;        // Lists found on the NAS

// Restore: the lists are read back from the NAS (GET), one file at a time,
// into a temporary file that replaces the list only once it is complete.
// DogC restarts afterwards so every module loads the restored lists.
static const char* const RS_TMP = "/nas_rs.tmp";
static const uint32_t RS_MAX = 65536;  // A list bigger than this can't be DogC's
static int8_t   _rsIdx = -1;          // File being restored (-1 = no restore running)
static uint32_t _rsOff = 0;
static uint8_t  _rsGot = 0;
static uint8_t  _rsSettings = 0;          // Settings applied by the restore
static uint32_t _restartAt = 0;

// Radio + session
static bool     _nowUp = false;
static uint8_t* _tx = nullptr;        // Frame being sent  (both buffers exist only while ESP-NOW is up)
static uint8_t* _rx = nullptr;        // Last frame received
static volatile int _rxLen = 0;
static uint8_t  _rxMac[6];
static size_t   _txLen = 0;
static uint8_t  _txType = 0;
static bool     _txBroadcast = false;
static uint16_t _txPayload = 0;       // Log/file bytes carried by the frame in flight
static uint32_t _txFile = 0, _txOff = 0;
static bool     _waiting = false;
static uint8_t  _tries = 0;
static uint32_t _sentAt = 0;
static bool     _session = false;
static uint8_t  _sess[7], _nonceD[7];
static uint32_t _seq = 0;
static uint32_t _nextTryMs = 0, _idleSince = 0;
// A danger alert skips the wait after failures: up to 3 tries, 5 s apart, then the old wait goes on
static uint8_t  _urgentTry = 0;                 // Urgent tries left (0 = none running)
// A frame the NAS never answered is kept and sent again, same bytes, in the same
// session: if the NAS had already applied it (only its answer was lost), it
// answers again from its cache instead of writing the lines twice. A new
// session (HELLO) would make the same lines look new to it. Every other try goes
// out as broadcast, so it also reaches a NAS that changed address (hotspot <->
// home Wi-Fi). A new session only when the NAS asks for it (NOSESS: it
// restarted) or DogC's channel changed (the NAS must be searched for).
static bool     _resend = false;
static uint8_t  _keptRounds = 0;
static uint32_t _resumeMs = 0, _lastUrgentMs = 0;
// One line that must reach the NAS before anything else (sendNow: a factory reset)
static char     _prio[nlp::BODY_MAX - 4];
static uint8_t  _prioLen = 0;
static bool     _prioSent = false;
static const uint32_t PRIO_FILE = 0xFE;    // _txFile of that frame (not a part of the queue)
static uint8_t  _fails = 0;
static bool     _wantSweep = false;
static uint32_t _lastSweepMs = 0;
static bool     _sweptOnce = false;
static uint32_t _quietUntil = 0;

// Commands and questions from QuasiPC (Q Automate). Off by default ("nas_cmd").
static const uint32_t CMD_POLL_MS = 300000UL;   // Ask anyway every 5 min if nothing else went to the NAS
static bool     _cmdOn = false;
static uint8_t  _cmdPerm = 0;          // 0 not known yet, 1 allowed (F_CMD), 2 not allowed
static bool     _mailDue = false;      // The NAS said something waits (ST_MAIL bit, or MAIL)
static uint32_t _lastPollMs = 0, _lastContactMs = 0;
static bool     _ansDue = false;       // An answer to send back
static uint16_t _ansId = 0;
static uint8_t  _ansRes = 0;
static String   _ansText;
static String   _lastCmd;              // The last one, for the dashboard
static uint32_t _lastCmdSec = 0;

// DogC's CPU / RAM / flash on QuasiPC's screen (QuasiPC > Remote Stats). Off by default
// ("nas_sts"): the user turns it on in the dashboard. It never gets in the way:
//  - one frame every 15 s, only while DogC is idle (no check, scan or Telegram
//    running), never while Bluetooth listens (radioFree), with RAM to spare;
//  - last in line: logs, backups and commands go first;
//  - ESP-NOW is switched off right after each one (when nothing else waits), so
//    Bluetooth and TLS find their RAM and the radio free between two sends.
// A send skipped because DogC is busy just makes QuasiPC show its own figures
// for a while: nothing is queued or repeated.
static const uint32_t STATS_MS = 15000UL;
static bool     _statsOn = false;
static bool     _statsDrop = false;    // A STATS was answered: ESP-NOW off right away if nothing else waits
static uint32_t _statsAtMs = 0;
static uint8_t  _statsSt = 0;          // 0 not sent yet, 1 delivered, 2 not allowed (Send)

static bool _pairReq = false;
static char _pin[nlp::PIN_LEN + 1];

static const uint32_t REPLY_TIMEOUT_MS = 300;
static const uint8_t  MAX_TRIES = 4;
static const uint8_t  BCAST[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
static String toHex(const uint8_t* b, size_t n) {
    static const char* H = "0123456789abcdef";
    String s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s += H[b[i] >> 4]; s += H[b[i] & 15]; }
    return s;
}
static bool fromHex(const String& s, uint8_t* out, size_t n) {
    if (s.length() != n * 2) return false;
    for (size_t i = 0; i < n; i++) {
        char t[3] = {s[2 * i], s[2 * i + 1], 0};
        char* e;
        out[i] = (uint8_t)strtoul(t, &e, 16);
        if (*e) return false;
    }
    return true;
}
static uint32_t nowSec() { return millis() / 1000; }
static bool schedulerQuiet() {
    SystemState s = Scheduler.getState();
    return s == SystemState::IDLE || s == SystemState::COOLDOWN;
}
// Not while the antenna hops channels (Wi-Fi scan) or Bluetooth is on (the
// radio then sleeps between beacons and would miss the NAS answers)
static bool radioFree() {
    SystemState s = Scheduler.getState();
    if (s == SystemState::TASK_ADVANCED_SCAN || s == SystemState::TASK_BLE_SCAN) return false;
#if FEATURE_BLE_RADAR
    if (BleRadarModule::isListening()) return false;
#endif
    return true;
}
static uint32_t queuedBytes() { return _spSize[0] + _spSize[1] + _capLen; }

// The NAS accepts letters, digits, . _ - (max 24) as device name
static String deviceName() {
    String n;
    for (char c : _cfg->dogName) {
        if (isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-') n += c;
        else if (c == ' ' && n.length() && n[n.length() - 1] != '-') n += '-';
        if (n.length() >= nlp::DEVNAME_MAX) break;
    }
    while (n.length() && (n[0] == '.' || n[0] == '-')) n.remove(0, 1);
    return n.length() ? n : String("DogC");
}

static void allocCapture() {
    if (!_cap) { _cap = (char*)malloc(CAP_SIZE); _capLen = 0; }
}
static void freeCapture() {
    portENTER_CRITICAL(&_mux);
    char* c = _cap;
    _cap = nullptr;
    _capLen = 0;
    portEXIT_CRITICAL(&_mux);
    free(c);
}

// ---------------------------------------------------------------------------
// ESP-NOW on / off
// ---------------------------------------------------------------------------
static void onRecv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
    if (_rxLen || !_rx || !nlp::isFrame(data, len)) return;   // One frame at a time: the sender repeats
    memcpy(_rx, data, len);
    memcpy(_rxMac, info->src_addr, 6);
    _rxLen = len;
}

static void addPeer(const uint8_t* mac) {
    esp_now_peer_info_t p = {};
    memcpy(p.peer_addr, mac, 6);
    p.channel = 0;            // Whatever channel the Wi-Fi is on
    p.ifidx   = WIFI_IF_STA;
    p.encrypt = false;        // Frames are encrypted by nas_link_proto.h
    if (esp_now_is_peer_exist(mac)) esp_now_mod_peer(&p);
    else esp_now_add_peer(&p);
}

static bool nowUp() {
    if (_nowUp) return true;
    if (!_tx) {
        _tx = (uint8_t*)malloc(2 * nlp::FRAME_MAX);
        if (!_tx) return false;
        _rx = _tx + nlp::FRAME_MAX;
    }
    _rxLen = 0;
    if (esp_now_init() != ESP_OK) return false;
    esp_now_register_recv_cb(onRecv);
    addPeer(BCAST);
    if (_paired) addPeer(_nasMac);
    _nowUp = true;
    return true;
}

static void nowDown(bool keepFrame = false) {
    if (_nowUp) {
        esp_now_unregister_recv_cb();
        esp_now_deinit();
        _nowUp = false;
    }
    _waiting = false;
    _rxLen = 0;
    if (keepFrame && _resend) return;         // The unanswered frame (500 bytes) waits for the next try
    _resend = false;
    uint8_t* t = _tx;
    _rx = nullptr;
    _tx = nullptr;
    _rxLen = 0;
    free(t);
}

static void sendTx() {
    esp_now_send(_txBroadcast ? BCAST : _nasMac, _tx, _txLen);
    _sentAt  = millis();
    _waiting = true;
}

// Waits (blocking) for a reply of type t1/t2 to the request `seq`. Used while pairing / searching.
static bool waitRx(uint32_t ms, uint8_t t1, uint8_t t2, uint32_t seq, bool anySeq = false) {
    uint32_t t0 = millis();
    while (millis() - t0 < ms) {
        if (_rxLen) {
            uint8_t t = nlp::typeOf(_rx);
            if ((t == t1 || t == t2) && (anySeq || nlp::seqOf(_rx) == seq)) return true;
            _rxLen = 0;
        }
        delay(5);
    }
    return false;
}

// DogC leaves its Wi-Fi for a few seconds and sends the frame in _tx on every
// channel, until the NAS answers. Needed when the NAS runs its own hotspot on
// another channel. Returns true with the reply in _rx.
static bool sweep(uint8_t t1, uint8_t t2, uint32_t seq, bool anySeq) {
    Serial.println(F("[NAS] Looking for the NAS on every Wi-Fi channel..."));
    _quietUntil = millis() + 20000UL;
    WiFi.setAutoReconnect(false);
    WiFi.disconnect(false, false);
    delay(200);
    bool got = false;
    for (uint8_t ch = 1; ch <= 13 && !got; ch++) {
        if (esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE) != ESP_OK) continue;
        for (uint8_t i = 0; i < 2 && !got; i++) {
            _rxLen = 0;
            esp_now_send(BCAST, _tx, _txLen);
            got = waitRx(130, t1, t2, seq, anySeq);
        }
    }
    WiFi.begin(_cfg->wifiSsid.c_str(), _cfg->wifiPass.c_str());   // (the tries after this one: NetManager)
    _lastSweepMs = millis();
    _sweptOnce   = true;
    return got;
}

// ---------------------------------------------------------------------------
// Log lines: RAM buffer -> flash queue
// ---------------------------------------------------------------------------
static bool writeCapture();
static TaskHandle_t _loopTask = nullptr;     // The main loop: the only task allowed to write the flash queue here

void capture(char kind, uint8_t level, const char* src, const char* msg) {
    if (!_cap || !msg) return;
    char stamp[24];
    time_t t = TelegramQueue.localNow();
    if (t) {
        struct tm tm;
        gmtime_r(&t, &tm);
        strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm);
    } else {
        snprintf(stamp, sizeof(stamp), "+%lus", (unsigned long)(millis() / 1000));
    }
    const char* icon = kind == 'T' ? "📲" : kind == 'E' ? "📝" :
                       level == LVL_DANGER ? "🔴" : level == LVL_WARN ? "⚠️" : "✅";
    size_t maxMsg = kind == 'T' ? 600 : 200;
    size_t ml = 0, nl = 0;
    while (msg[ml] && ml < maxMsg) { if (msg[ml] == '\n') nl++; ml++; }
    size_t need = strlen(stamp) + 1 + strlen(icon) + 2 + strlen(src) + 2 + ml + nl * 2 + 1;

    // A burst (an ARP scan finding several devices, several Telegram messages at
    // once) can fill the RAM buffer before the loop empties it: then the buffer
    // goes to the flash queue right now instead of losing the line. Only from the
    // main loop (other tasks must not write the flash) and never mid-rotation.
    if (_capLen + need > CAP_SIZE && _loopTask && xTaskGetCurrentTaskHandle() == _loopTask) writeCapture();

    portENTER_CRITICAL(&_mux);
    if (_cap && _capLen + need <= CAP_SIZE) {
        char* p = _cap + _capLen;
        auto put = [&p](const char* s) { size_t n = strlen(s); memcpy(p, s, n); p += n; };
        put(stamp); put(" "); put(icon); put(" ["); put(src); put("] ");
        for (size_t i = 0; i < ml; i++) {
            char c = msg[i];
            if (c == '\n') { *p++ = ' '; *p++ = '|'; *p++ = ' '; }
            else if (c == '*' || c == '`' || c == '\r') continue;   // Telegram formatting marks
            else *p++ = c;
        }
        *p++ = '\n';
        _capLen = p - _cap;
        if (level == LVL_DANGER) _urgent = true;
    } else if (_cap) {
        _capDropped++;
    }
    portEXIT_CRITICAL(&_mux);
}

static void rotateSpool() {
    if (_spSize[0]) _capDropped++;           // The oldest lines are dropped (NAS away for a long time)
    LittleFS.remove(SPOOL[0]);
    LittleFS.rename(SPOOL[1], SPOOL[0]);
    _spSize[0] = _spSize[1];
    _spSize[1] = 0;
    if (_pos.file == 1) _pos.file = 0;        // Same lines, now in the older part
    else _pos.off = 0;
    // The piece in flight: its lines moved to the older part too, or were just dropped
    if (_txFile <= 1) _txFile = _txFile == 1 ? 0 : 0xFF;
}

// RAM buffer -> flash queue. False if it can't be done right now.
static bool writeCapture() {
    if (!_cap || !_capLen) return true;
    uint16_t n = _capLen;                     // Only this part is written; new lines go after it
    if (_spSize[1] + n > SPOOL_MAX) rotateSpool();   // Safe with a piece in flight (rotateSpool follows it)
    File f = LittleFS.open(SPOOL[1], FILE_APPEND);
    if (f) {
        _spSize[1] += f.write((const uint8_t*)_cap, n);
        f.close();
    }
    portENTER_CRITICAL(&_mux);
    if (_cap) {
        memmove(_cap, _cap + n, _capLen - n);
        _capLen -= n;
    }
    portEXIT_CRITICAL(&_mux);
    uint32_t now = millis();
    _lastFlushMs = now;
    // Lines are sent in batches; a danger alert goes out within seconds
    if (!_logDue) { _logDue = true; _logAtMs = now + 120000UL; }
    return true;
}

static void flushCapture(uint32_t now) {
    if (!_cap || !_capLen) return;
    // Few flash writes: every 2 minutes, sooner for a danger alert or a fuller buffer
    if (!_urgent && _capLen < CAP_SIZE / 2 && now - _lastFlushMs < 120000UL) return;
    if (!writeCapture()) return;
    if (_urgent) {
        _urgent = false;
        if ((int32_t)(_logAtMs - now) > 2000) _logAtMs = now + 2000;
        // The NAS didn't answer lately: try once now instead of waiting (at most once a minute)
        if (_st == S_UNREACH && !_urgentTry && (int32_t)(_nextTryMs - now) > 2000 && now - _lastUrgentMs > 60000UL) {
            _resumeMs     = _nextTryMs;
            _nextTryMs    = now;
            _urgentTry    = 3;
            _lastUrgentMs = now;
        }
    }
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------
static void buildHello() {
    _resend = false;                           // A new session: what was in flight is built again
    _keptRounds = 0;
    esp_fill_random(_nonceD, sizeof(_nonceD));
    nlp::putHdr(_tx, nlp::T_HELLO, _kid, 0);
    memcpy(_tx + nlp::HDR, _nonceD, 7);
    uint8_t* b = _tx + nlp::HDR + 7;
    nlp::putU32(b, TelegramQueueManager::clockSynced() ? (uint32_t)time(nullptr) : 0);
    b[4] = WiFi.channel();
    b[5] = _cmdOn ? nlp::C_MAIL : 0;           // caps: tells QuasiPC that DogC takes commands
    _txLen = nlp::seal(_key, _nonceD, 0, _tx, nlp::HDR + 7, _cmdOn ? 6 : 5);
    _txType = nlp::T_HELLO;
    _txBroadcast = true;     // The NAS may have changed MAC (hotspot <-> home Wi-Fi)
    _tries = 0;
}
static void sendHello() { buildHello(); sendTx(); }

// Encrypts the body already written at _tx + HDR and sends it
static void sendData(uint8_t type, size_t bodyLen) {
    nlp::putHdr(_tx, type, _kid, ++_seq);
    _txLen = nlp::seal(_key, _sess, 0, _tx, nlp::HDR, bodyLen);
    _txType = type;
    _txBroadcast = false;
    _tries = 0;
    sendTx();
}

// Ask the NAS for commands: it said something waits, or nothing went there for 5 min
// (not allowed: ask again every 30 min, the owner may turn Commands on)
static bool mailDue(uint32_t now) {
    if (!_cmdOn) return false;
    if (_ansDue) return true;
    if (_cmdPerm == 2) return now - _lastPollMs >= DENIED_RETRY_MS;
    if (_cmdPerm == 0) return now - _lastPollMs >= CMD_POLL_MS;
    return _mailDue || (now - _lastPollMs >= CMD_POLL_MS && now - _lastContactMs >= CMD_POLL_MS);
}

static bool schedulerQuiet();
static bool statsDue(uint32_t now) {
    return _statsOn && _canSend && now - _statsAtMs >= STATS_MS && schedulerQuiet() &&
           ESP.getFreeHeap() >= MIN_HEAP_FOR_TLS;
}
static void buildStats() {
    _statsAtMs = millis();
    uint32_t heap = ESP.getHeapSize(), fsT = LittleFS.totalBytes();
    char t[96];
    int n = 0, cpu = CpuLoad::percent();
    if (cpu >= 0) n += snprintf(t + n, sizeof(t) - n, "cpu=%d ", cpu);
    n += snprintf(t + n, sizeof(t) - n, "ram=%u ", heap ? (unsigned)((heap - ESP.getFreeHeap()) * 100ULL / heap) : 0);
    if (fsT) n += snprintf(t + n, sizeof(t) - n, "disk.FS=%u ", (unsigned)((uint64_t)LittleFS.usedBytes() * 100 / fsT));
    n += snprintf(t + n, sizeof(t) - n, "every=%u", (unsigned)(STATS_MS / 1000));
    memcpy(_tx + nlp::HDR, t, n);
    _txPayload = 0;
    sendData(nlp::T_STATS, n);
}

static bool logsDue(uint32_t now) {
    return (_spSize[0] || _spSize[1]) && _logDue && (int32_t)(now - _logAtMs) >= 0;
}
static bool backupDue(uint32_t now) {
    if (_ask || _chkFiles) return false;      // Nothing is overwritten on the NAS before the user chooses
    return _bkIdx >= 0 || _bkForced || _listsDirty || (int32_t)(now - _bkNextMs) >= 0;
}

// ---------- After pairing: what does the NAS already keep? ----------
static void buildList() {
    uint8_t* b = _tx + nlp::HDR;
    b[0] = 5;
    memcpy(b + 1, "files", 5);
    b[6] = 0; b[7] = 0;                        // From the first entry
    _txPayload = 0;
    sendData(nlp::T_LIST, 8);
}

// ---------- Restore ----------
static void fileCrc(const char* path, uint32_t& size, uint32_t& crc);

// What is saved in NVS for a copied file: its CRC, or a mark for an empty list
// (so that emptying a list is copied too, and an old copy can't come back on restore)
static uint32_t copyMark(uint32_t size, uint32_t crc) { return size ? crc : 0xE3E3E3E3UL; }

static void rsNextFile() {
    _rsIdx++;
    _rsOff = 0;
    LittleFS.remove(RS_TMP);
}

static void endRestore(const char* failed) {
    _rsIdx = -1;
    LittleFS.remove(RS_TMP);
    if (_rsGot) {
        uint8_t lists = _rsGot - (_rsSettings ? 1 : 0);
        ActivityLog.add("NAS", true, String("Restored ") + lists + " list(s)" + (_rsSettings ? " and the settings" : "") +
                                     " from the NAS: restarting to load them");
        _msg = "Lists restored from the NAS: DogC is restarting to load them…";
        _restartAt = (millis() + 3000UL) | 1;
    } else if (failed) {
        ActivityLog.add("NAS", false, String("Restore failed: ") + failed);
        _msg = failed;
    } else {
        ActivityLog.add("NAS", false, "Nothing to restore: the NAS has no lists of this DogC");
        _msg = "The NAS has no lists of this DogC to restore.";
    }
}

static bool buildRestore() {
    if (_rsIdx >= NFILES) { endRestore(nullptr); return false; }
    char path[40];
    int pl = snprintf(path, sizeof(path), "files/%s", FILES[_rsIdx] + 1);
    uint8_t* b = _tx + nlp::HDR;
    b[0] = pl;
    memcpy(b + 1, path, pl);
    nlp::putU32(b + 1 + pl, _rsOff);
    _txPayload = 0;
    sendData(nlp::T_GET, 5 + pl);
    return true;
}

// One piece of a list arrived
static void onRestoreReply(uint8_t status, uint32_t size, const uint8_t* data, size_t len) {
    if (status == nlp::ST_NOTFOUND || status == nlp::ST_BADNAME) { rsNextFile(); return; }   // Never copied: keep ours
    if (status == nlp::ST_OFFSET) { _rsOff = 0; LittleFS.remove(RS_TMP); return; }           // Changed meanwhile: again
    if (status != nlp::ST_OK) { endRestore("The NAS couldn't read the lists. Try again later."); return; }
    if (size == 0 || size > RS_MAX) { rsNextFile(); return; }
    if (len) {
        File f = LittleFS.open(RS_TMP, _rsOff ? FILE_APPEND : FILE_WRITE);
        size_t w = f ? f.write(data, len) : 0;
        if (f) f.close();
        if (w != len) { endRestore("Not enough free space on DogC to restore the lists."); return; }
        _rsOff += len;
    } else if (_rsOff < size) {
        rsNextFile();                          // The NAS sent nothing: skip this list
        return;
    }
    if (_rsOff < size) return;                 // More pieces to come
    const char* path = FILES[_rsIdx];
    bool ok = LittleFS.rename(RS_TMP, path);  // LittleFS replaces the old list in one step
    if (!ok) { LittleFS.remove(path); ok = LittleFS.rename(RS_TMP, path); }
    if (ok) {
        uint32_t sz, crc;
        fileCrc(path, sz, crc);
        char k[12];
        snprintf(k, sizeof(k), "nas_f%d", _rsIdx);
        Storage.saveUInt(k, copyMark(sz, crc)); // The NAS has this exact copy: no need to send it back
        _rsGot++;
        if (!strcmp(path, PATH_SETTINGS)) {     // Settings: into NVS, the restart loads them
            _rsSettings = Storage.importSettings(Storage.readFileChunk(PATH_SETTINGS));
            if (!_rsSettings) _rsSettings = 1;  // An empty copy still counts as "settings restored"
        }
    }
    rsNextFile();
}

// A part of the queue is all on the NAS: delete it
static void spoolDone(uint32_t f) {
    LittleFS.remove(SPOOL[f]);
    _spSize[f] = 0;
    _pos.off = 0;
    if (!_spSize[0] && !_spSize[1]) _logDue = false;
}

// Next piece of the log queue
static void buildPrio() {
    uint8_t* b = _tx + nlp::HDR;
    b[0] = 3;
    memcpy(b + 1, "log", 3);
    memcpy(b + 4, _prio, _prioLen);
    _txPayload = 0;
    _txFile = PRIO_FILE;
    sendData(nlp::T_LOG, 4 + _prioLen);
}

static bool buildLog() {
    uint32_t f = _spSize[0] ? 0 : 1;
    if (_pos.file != f) { _pos.file = f; _pos.off = 0; }
    if (_pos.off >= _spSize[f]) { spoolDone(f); return false; }
    File file = LittleFS.open(SPOOL[f], FILE_READ);
    if (!file) { spoolDone(f); return false; }
    uint8_t* b = _tx + nlp::HDR;
    b[0] = 3;
    memcpy(b + 1, "log", 3);
    size_t room = nlp::BODY_MAX - 4;
    file.seek(_pos.off);
    size_t n = file.read(b + 4, room);
    file.close();
    if (!n) { spoolDone(f); return false; }   // Shorter than expected (power cut while writing?)
    if (n == room) {                          // Cut after the last complete line, if any
        size_t cut = n;
        while (cut > 0 && b[4 + cut - 1] != '\n') cut--;
        if (cut > 0) n = cut;
    }
    _txPayload = n;
    _txFile = f;
    _txOff  = _pos.off;
    sendData(nlp::T_LOG, 4 + n);
    return true;
}

static void endBackupRound() {
    uint32_t now = millis();
    if (_bkSent || _bkForced) {
        ActivityLog.add("NAS", true, _bkSent ? String("Lists copied to the NAS (") + _bkSent + " changed)"
                                             : String("Lists checked: the NAS already has the latest copy"));
    }
    _bkIdx = -1;
    _bkForced = false;
    if (!_bkUserOnly) _bkNextMs = now + BACKUP_EVERY_MS;   // A round started by an edit keeps the daily one
    _bkUserOnly = false;
    _lastBackupSec = nowSec() | 1;
}

// The portable settings as a file, so they travel like the lists (rewritten only when they changed)
static void refreshSettingsFile() {
    String now = Storage.exportSettings();
    if (now == Storage.readFileChunk(PATH_SETTINGS)) return;
    File f = LittleFS.open(PATH_SETTINGS, FILE_WRITE);
    if (f) { f.print(now); f.close(); }
}

// Does file i need a copy? Gives the size and CRC to send.
// A file that never existed isn't sent (no empty placeholders on the NAS); one
// that existed and was deleted is sent once more, empty.
static bool fileChanged(uint8_t i, uint32_t& size, uint32_t& crc) {
    char k[12];
    snprintf(k, sizeof(k), "nas_f%d", i);
    uint32_t saved = Storage.loadUInt(k, 0);
    fileCrc(FILES[i], size, crc);
    if (!saved && !size && !LittleFS.exists(FILES[i])) return false;
    return size <= 1048576UL && saved != copyMark(size, crc);
}

// Did the user edit a list or a setting since its last copy? (Cheap: a few KB.)
static bool listsChanged() {
    refreshSettingsFile();
    for (uint8_t j = 0; j < NUSER; j++) {
        uint32_t sz, crc;
        if (fileChanged(j, sz, crc)) return true;
    }
    return false;
}

static void fileCrc(const char* path, uint32_t& size, uint32_t& crc) {
    size = 0;
    crc  = 0;
    File f = LittleFS.open(path, FILE_READ);
    if (!f) return;
    uint8_t buf[128];
    size_t n;
    while ((n = f.read(buf, sizeof(buf))) > 0) { crc = esp_rom_crc32_le(crc, buf, n); size += n; }
    f.close();
}

static bool buildBackup() {
    if (_bkIdx < 0) {
        _bkIdx = 0; _bkStep = 0; _bkSent = 0;
        refreshSettingsFile();
        _bkUserOnly = !_bkForced && (int32_t)(millis() - _bkNextMs) < 0;   // Only an edit started it
        _listsDirty = false;
    }
    uint8_t last = _bkUserOnly ? NUSER : NFILES;
    // Find the next file that changed since its last copy
    while (_bkStep == 0 && _bkIdx < last && !fileChanged(_bkIdx, _bkSize, _bkCrc)) _bkIdx++;
    if (_bkIdx >= last) { endBackupRound(); return false; }

    uint8_t* b = _tx + nlp::HDR;
    const char* path = FILES[_bkIdx];
    const char* name = path + 1;              // Without the leading '/'
    if (_bkStep == 0) {
        size_t nl = strlen(name);
        b[0] = nl;
        memcpy(b + 1, name, nl);
        nlp::putU32(b + 1 + nl, _bkSize);
        _bkOff = 0;
        _txPayload = 0;
        sendData(nlp::T_FBEGIN, 5 + nl);
    } else if (_bkStep == 1) {
        File f = LittleFS.open(path, FILE_READ);
        size_t n = 0;
        if (f) { f.seek(_bkOff); n = f.read(b + 4, nlp::DATA_MAX); f.close(); }
        if (!n) { _bkIdx++; _bkStep = 0; return false; }   // Shrank while copying: next round
        nlp::putU32(b, _bkOff);
        _txPayload = n;
        sendData(nlp::T_FDATA, 4 + n);
    } else {
        nlp::putU32(b, _bkCrc);
        _txPayload = 0;
        sendData(nlp::T_FEND, 4);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Replies
// ---------------------------------------------------------------------------
static void linkOk() {
    if (_st == S_UNREACH && _fails >= 2) ActivityLog.add("NAS", true, "The NAS is reachable again");
    _waiting   = false;
    _tries     = 0;
    _fails     = 0;
    _wantSweep = false;
    _urgentTry = 0;
    _keptRounds = 0;
    _lastOkSec = nowSec() | 1;
    _lastContactMs = millis();
    if (_st == S_UNREACH) _msg = "";          // The NAS answers again: its old warning goes away
    if (_st != S_FULL) _st = _canSend ? S_OK : S_DENIED;
}

static const char* const DENIED_MSG =
    "The NAS doesn't let DogC save. On the NAS page open Settings › Devices and turn on Send for this DogC. Logs wait here meanwhile.";

static void linkFailed(const char* why) {
    _waiting = false;
    bool moved = _okCh && WiFi.channel() != _okCh;   // DogC's channel changed: the NAS must follow
    if (_session && _txType != nlp::T_HELLO && !moved) {
        _resend = true;                        // Same frame, same session, at the next try
        _keptRounds++;
    } else {
        _session    = false;
        _resend     = false;
        _keptRounds = 0;
    }
    if (_urgentTry) {                          // An extra try for an alert failed: again in 5 s, or back to the wait there was
        _urgentTry--;
        _nextTryMs = _urgentTry ? millis() + 5000UL : _resumeMs;
        return;
    }
    _fails++;
    if (_fails == 2) ActivityLog.add("NAS", false, "The NAS doesn't answer: logs are kept here and sent later");
    _st  = S_UNREACH;
    _msg = why;
    // First retries after 5 s and 15 s: a list being copied is still open on the NAS
    // (it drops a half file after 30 s of silence). Then 30 s, 1, 2, 4, 8, 15 min.
    uint32_t back = _fails == 1 ? 5000UL : _fails == 2 ? 15000UL : 30000UL << min<uint8_t>(_fails - 3, 5);
    _nextTryMs = millis() + min<uint32_t>(back, 900000UL);
    // DogC's channel changed (new router channel)? Then the NAS hotspot must follow
    if (_okCh && WiFi.channel() != _okCh) _wantSweep = true;
}

// The NAS answered UNPAIRED: it doesn't know DogC's key any more (removed there,
// or a board with the same name paired again over HTTP). That answer is not
// encrypted, so the key is kept: the user pairs again (or unpairs) from the
// dashboard. Meanwhile DogC asks again every 30 min, like without Send.
static const char* const REMOVED_MSG =
    "The NAS doesn't know this DogC any more (it was removed there). Pair it again: on the NAS press Pair a device, then type the new PIN here. Logs wait here meanwhile.";
static void removedByNas() {
    if (_msg != REMOVED_MSG) ActivityLog.add("NAS", false, "The NAS doesn't know this DogC any more: pair it again");
    _waiting    = false;
    _session    = false;
    _resend     = false;
    _tries      = 0;
    _fails      = 0;
    _wantSweep  = false;
    _urgentTry  = 0;
    _keptRounds = 0;
    _st  = S_UNREACH;
    _msg = REMOVED_MSG;
    _nextTryMs = millis() + DENIED_RETRY_MS;
}

// ---------- Commands and questions from QuasiPC ----------
static void buildPoll() {
    _txPayload = 0;
    _lastPollMs = millis();
    _mailDue = false;
    sendData(nlp::T_POLL, 0);
}
static void buildAnswer() {
    uint8_t* b = _tx + nlp::HDR;
    b[0] = _ansId & 0xFF;
    b[1] = _ansId >> 8;
    b[2] = _ansRes;
    size_t n = min<size_t>(_ansText.length(), nlp::BODY_MAX - 3);
    memcpy(b + 3, _ansText.c_str(), n);
    _txPayload = 0;
    sendData(nlp::T_ANSWER, 3 + n);
}
// REPLY to POLL: kind u8 | id u16 | nameLen u8 | name | text; value = how many more wait
static void onPollReply(uint8_t status, uint32_t value, const uint8_t* d, size_t n) {
    if (status == nlp::ST_DENIED) { _cmdPerm = 2; _mailDue = false; return; }   // No Commands permission
    _cmdPerm = 1;
    if (status != nlp::ST_OK || n < 4 || d[3] > nlp::MAILNAME_MAX || n < (size_t)(4 + d[3])) { _mailDue = false; return; }
    uint8_t kind = d[0];
    uint16_t id = d[1] | (d[2] << 8);
    String name((const char*)d + 4, d[3]);
    String text((const char*)d + 4 + d[3], n - 4 - d[3]);
    String reply;
    _ansRes = runCommand(kind, name, text, reply);
    _ansId = id;
    _ansText = reply;
    _ansDue = true;
    _mailDue = value > 0;                      // More waiting: fetch them right after the answer
    _lastCmd = String(kind == nlp::K_ASK ? "❓ " : "▶️ ") + name + ((kind == nlp::K_ASK || _ansRes) ? String(" → ") + reply : String());
    _lastCmdSec = nowSec() | 1;
    if (kind == nlp::K_CMD)
        ActivityLog.add("NAS", _ansRes == nlp::RES_OK, "QuasiPC sent the command \"" + name + "\": " + reply);
}

static void onAck(uint8_t status, uint32_t value, const uint8_t* data, size_t dataLen) {
    uint32_t now = millis();
    // Commands first: their "not allowed" is the Commands permission, not Send
    if (_txType == nlp::T_POLL) { onPollReply(status, value, data, dataLen); return; }
    if (_txType == nlp::T_ANSWER) {            // Delivered (or the NAS forgot it: nothing to do)
        if (status == nlp::ST_DENIED) _cmdPerm = 2;
        _ansDue = false;
        _ansText = String();
        return;
    }
    if (status == nlp::ST_BUSY) { _nextTryMs = now + 3000; return; }   // Another device is sending a file
    if (status == nlp::ST_NOSPACE) {
        _st  = S_FULL;
        _msg = "The NAS storage is full or missing (no microSD?)";
        _nextTryMs = now + 1800000UL;
        if (_bkIdx >= 0) { _bkIdx = -1; _bkNextMs = now + 6UL * 3600000UL; }
        if (_rsIdx >= 0) endRestore("The NAS storage is missing (no microSD?): nothing to restore from.");
        return;
    }
    if (status == nlp::ST_DENIED && _txType == nlp::T_GET) return;   // Own folder: always readable, never refused
    if (status == nlp::ST_DENIED && _txType == nlp::T_STATS) _statsSt = 2;
    if (status == nlp::ST_DENIED) {            // The owner took away the Send permission
        if (_canSend) ActivityLog.add("NAS", false, "The NAS doesn't let DogC save any more (Send permission off)");
        _canSend = false;
        _st  = S_DENIED;
        _msg = DENIED_MSG;
        _session = false;
        _nextTryMs = now + DENIED_RETRY_MS;
        if (_bkIdx >= 0) _bkStep = 0;          // That file starts again later
        return;
    }
    if (_st == S_FULL) { _st = S_OK; _msg = ""; }

    switch (_txType) {
        case nlp::T_LOG:                       // Only lines the NAS really wrote leave the queue
            if (_txFile == PRIO_FILE) { if (status == nlp::ST_OK || status == nlp::ST_BADNAME) _prioSent = true; return; }
            if (status == nlp::ST_OK || status == nlp::ST_BADNAME) {
                if (_pos.file == _txFile && _pos.off == _txOff) _pos.off += _txPayload;
                if (_pos.off >= _spSize[_pos.file]) spoolDone(_pos.file);
            }
            return;
        case nlp::T_LIST:
            _chkFiles = false;
            Storage.saveUInt("nas_chk", 0);
            _nasFiles = status == nlp::ST_OK ? (uint16_t)min<uint32_t>(value, 999) : 0;
            if (_rsIdx >= 0) {                 // The user already chose to restore them
                _nasFiles = 0;
            } else if (_nasFiles) {            // Lists from an earlier DogC: ask before replacing them
                _ask = true;
                Storage.saveUInt("nas_ask", _nasFiles);
                ActivityLog.add("NAS", true, String("The NAS already keeps ") + _nasFiles + " list(s) for this name: restore or replace them");
            } else {
                _bkForced = true;              // First copy of the lists right away
            }
            return;
        case nlp::T_GET:
            if (_rsIdx >= 0) onRestoreReply(status, value, data, dataLen);
            return;
        case nlp::T_STATS:
            _statsSt = status == nlp::ST_OK ? 1 : _statsSt;
            _statsDrop = true;
            return;
    }
    // File copy
    switch (_txType) {
        case nlp::T_FBEGIN:
            if (status == nlp::ST_OK) { _bkStep = _bkSize ? 1 : 2; _bkOff = 0; }   // An empty list: straight to the end
            else { _bkIdx++; _bkStep = 0; }                    // Bad name / too big: skip it
            break;
        case nlp::T_FDATA:
            if (status == nlp::ST_OK) _bkOff += _txPayload;
            else if (status == nlp::ST_OFFSET) _bkOff = value;
            else _bkStep = 0;                                  // NAS lost the file: start it again
            if (_bkStep == 1 && _bkOff >= _bkSize) _bkStep = 2;
            break;
        case nlp::T_FEND:
            if (status == nlp::ST_OK) {
                char k[12];
                snprintf(k, sizeof(k), "nas_f%d", _bkIdx);
                Storage.saveUInt(k, copyMark(_bkSize, _bkCrc));
                _bkSent++;
            }
            if (status != nlp::ST_NOFILE) _bkIdx++;            // CRC mismatch (file changed): next round
            _bkStep = 0;                                       // NAS lost the file: send it again
            break;
    }
}

// Handles the frame in _rx. Returns true if it was the reply we were waiting for.
static bool handleRx(int len, uint8_t homeCh) {
    uint8_t t = nlp::typeOf(_rx);
    if (!nlp::sameBytes(nlp::kidOf(_rx), _kid, 4)) return false;

    if (t == nlp::T_HELLO_OK && _txType == nlp::T_HELLO) {
        if (len < (int)(nlp::HDR + 7) || memcmp(_rx + nlp::HDR, _nonceD, 7) != 0) return false;
        int n = nlp::unseal(_key, _nonceD, 1, _rx, len, nlp::HDR + 7);
        if (n < 13) return false;
        const uint8_t* b = _rx + nlp::HDR + 7;
        memcpy(_sess, b, 7);
        uint8_t nasCh = b[11];
        _session = true;
        _seq = 0;
        if (memcmp(_rxMac, _nasMac, 6) != 0) {               // NAS switched hotspot <-> home Wi-Fi
            memcpy(_nasMac, _rxMac, 6);
            addPeer(_nasMac);
            Storage.saveString("nas_mac", toHex(_nasMac, 6));
        }
        if (homeCh && nasCh != homeCh) {
            // Reached only while searching: the NAS is on another Wi-Fi and can't follow DogC
            _session = false;
            _waiting = false;
            _st  = S_OTHERNET;
            _msg = "The NAS is connected to a different Wi-Fi. Connect it to the same Wi-Fi as DogC, or let it use its own hotspot.";
            _nextTryMs = millis() + 3600000UL;
            return true;
        }
        uint8_t ch = homeCh ? homeCh : WiFi.channel();
        if (ch != _okCh) { _okCh = ch; Storage.saveUInt("nas_ch", _okCh); }
        bool could = _canSend;
        _canSend = (b[12] & nlp::F_SEND) != 0;   // The owner chooses it on the NAS (Settings › Devices)
        _cmdPerm = (b[12] & nlp::F_CMD) ? 1 : 2;  // Commands: the owner's choice too, plus Q Automate's switch
        if (_cmdPerm == 1 && _cmdOn) _mailDue = true;   // Something may wait since the last time
        if (!(b[12] & nlp::F_STORAGE)) { _st = S_FULL; _msg = "The NAS has no storage (no microSD and no internal memory)"; }
        linkOk();
        if (!_canSend) {
            _msg = DENIED_MSG;
            if (could) ActivityLog.add("NAS", false, "The NAS doesn't let DogC save (Send permission off)");
        } else if (!could) {
            if (_st != S_FULL) _msg = "";
            ActivityLog.add("NAS", true, "The NAS lets DogC save again");
        }
        return true;
    }
    // Only from DogC's own NAS: HELLO goes out as a broadcast, so another QuasiPC
    // nearby answers UNPAIRED too (it doesn't know DogC), and that means nothing.
    if (t == nlp::T_UNPAIRED && _waiting && nlp::seqOf(_rx) == (_txType == nlp::T_HELLO ? 0 : _seq) &&
        memcmp(_rxMac, _nasMac, 6) == 0) {
        removedByNas();                                       // Removed on the NAS: not "the NAS is off"
        return true;
    }
    if (t == nlp::T_MAIL) {                                   // "Something waits for you": only from DogC's own NAS
        if (_cmdOn && memcmp(_rxMac, _nasMac, 6) == 0) _mailDue = true;
        return false;
    }
    if (!_waiting || _txType == nlp::T_HELLO || nlp::seqOf(_rx) != _seq) return false;
    if (t == nlp::T_NOSESS) {                                 // The NAS restarted: new session
        _session = false;
        _waiting = false;
        _resend  = false;
        return true;
    }
    if (t == nlp::T_ACK || t == nlp::T_REPLY) {
        int n = nlp::unseal(_key, _sess, 1, _rx, len, nlp::HDR);
        if (n < 5) return false;
        linkOk();
        uint8_t st = _rx[nlp::HDR];
        if (st & nlp::ST_MAIL) { if (_cmdOn) _mailDue = true; st &= ~nlp::ST_MAIL; }   // Something waits on the NAS
        onAck(st, nlp::getU32(_rx + nlp::HDR + 1), _rx + nlp::HDR + 5,
              t == nlp::T_REPLY ? min<size_t>(n - 5, nlp::REPLY_DATA) : 0);
        return true;
    }
    return false;
}

static void pollReply(uint32_t now) {
    if (_rxLen) {
        int n = _rxLen;
        handleRx(n, 0);
        _rxLen = 0;
        if (!_waiting) return;
    }
    if (now - _sentAt < REPLY_TIMEOUT_MS) return;
    if (++_tries < MAX_TRIES) { sendTx(); return; }           // Same bytes again (same nonce, same content)
    linkFailed(_session ? "The NAS doesn't answer (off, out of range, ESP Server turned off, or running an app)"
                        : "NAS not found (off, out of range, ESP Server turned off, or running an app)");
}

// ---------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------
static void doPairing() {
    _st = S_PAIRING;
    if (!WiFi.isConnected()) { _st = S_UNPAIRED; _msg = "DogC must be connected to your Wi-Fi first."; return; }
    if (!nowUp()) { _st = S_UNPAIRED; _msg = "Not enough free memory right now, try again in a minute."; return; }
    nlp::KeyPair* kp = new (std::nothrow) nlp::KeyPair;
    if (!kp || !nlp::kpGen(*kp)) {
        if (kp) { nlp::kpFree(*kp); delete kp; }
        _st = S_UNPAIRED;
        _msg = "Not enough free memory right now, try again in a minute.";
        return;
    }
    uint8_t homeCh = WiFi.channel();
    String name = deviceName();
    uint32_t attempt = esp_random();

    // PAIR_REQ: pubD homeCh nameLen name proof
    nlp::putHdr(_tx, nlp::T_PAIR_REQ, nullptr, attempt);
    uint8_t* b = _tx + nlp::HDR;
    memcpy(b, kp->pub, 32);
    b[32] = homeCh;
    b[33] = name.length();
    memcpy(b + 34, name.c_str(), name.length());
    uint8_t msg[128];
    size_t ml = nlp::proofMsg(msg, "NLpair1", kp->pub, 32, &homeCh, 1, (const uint8_t*)name.c_str(), name.length());
    nlp::proof(_pin, msg, ml, b + 34 + name.length());
    _txLen = nlp::HDR + 34 + name.length() + 16;

    // Same Wi-Fi channel first (NAS on the same home Wi-Fi), then every channel
    bool got = false;
    for (uint8_t i = 0; i < 3 && !got; i++) {
        _rxLen = 0;
        esp_now_send(BCAST, _tx, _txLen);
        got = waitRx(300, nlp::T_PAIR_OK, nlp::T_PAIR_NO, attempt);
    }
    if (!got) got = sweep(nlp::T_PAIR_OK, nlp::T_PAIR_NO, attempt, false);

    _st = S_UNPAIRED;
    if (!got) {
        _msg = "NAS not found. Check that the NAS is on and nearby, that its ESP Server is turned on and that it shows the PIN, then try again.";
    } else if (nlp::typeOf(_rx) == nlp::T_PAIR_NO) {
        static const char* const why[] = {"The NAS refused.",
            "Pairing is closed on the NAS: press \"Pair a device\" there (Apps › ESP Server) to get a new PIN.",
            "Wrong PIN. Check the 6 digits on the NAS page.",
            "The NAS already has too many paired devices.",
            "The NAS didn't accept DogC's name.",
            "The NAS is connected to a different Wi-Fi. Connect it to the same Wi-Fi as DogC, or let it use its own hotspot."};
        uint8_t c = _rx[nlp::HDR];
        _msg = why[c <= 5 ? c : 0];
    } else {
        // PAIR_OK: pubN nasCh nameLen name proof
        const uint8_t* r = _rx + nlp::HDR;
        int len = _rxLen;
        uint8_t nl = r[33];
        if (nl <= nlp::DEVNAME_MAX && len >= (int)(nlp::HDR + 34 + nl + 16)) {
            uint8_t pf[16];
            size_t pl = nlp::proofMsg(msg, "NLok1", r, 32, kp->pub, 32, r + 34, nl);
            nlp::proof(_pin, msg, pl, pf);
            if (nlp::sameBytes(pf, r + 34 + nl, 16) && nlp::kpDerive(*kp, r, kp->pub, r, _key, _kid)) {
                memcpy(_nasMac, _rxMac, 6);
                _nasName = String((const char*)(r + 34), nl);
                _okCh = homeCh;
                Storage.saveString("nas_key", toHex(_key, 16));
                Storage.saveString("nas_mac", toHex(_nasMac, 6));
                Storage.saveString("nas_name", _nasName);
                Storage.saveString("nas_dev", name);
                Storage.saveUInt("nas_ch", _okCh);
                Storage.saveUInt("nas_chk", 1);
                Storage.saveUInt("nas_ask", 0);
                for (uint8_t i = 0; i < NFILES; i++) { char k[12]; snprintf(k, sizeof(k), "nas_f%d", i); Storage.saveUInt(k, 0); }
                _paired  = true;
                _devName = name;
                _canSend = true;               // HELLO_OK tells the real permissions
                _session = false;
                _fails   = 0;
                _st      = S_OK;
                _msg     = "";
                addPeer(_nasMac);
                allocCapture();
                _chkFiles  = true;                  // First: does the NAS already keep lists for this name?
                _ask       = false;
                _nasFiles  = 0;
                _nextTryMs = millis() + 5000;
                ActivityLog.add("NAS", true, "Paired with the NAS " + _nasName + " as " + name);
            } else {
                _msg = "The NAS answered, but the PIN check failed. Get a new PIN and try again.";
            }
        } else {
            _msg = "The NAS sent an unexpected answer. Update the NAS firmware and try again.";
        }
    }
    _rxLen = 0;
    memset(_pin, 0, sizeof(_pin));
    nlp::kpFree(*kp);
    delete kp;
}

// ---------------------------------------------------------------------------
// Public
// ---------------------------------------------------------------------------
void begin(SystemConfig* cfg) {
    _cfg = cfg;
    _loopTask = xTaskGetCurrentTaskHandle();  // begin() runs in setup(), on the loop task
    _on = cfg->isConfigured && Storage.loadUInt("nas_on", 0) == 1;
    _paired = fromHex(Storage.loadString("nas_key", ""), _key, 16) &&
              fromHex(Storage.loadString("nas_mac", ""), _nasMac, 6);
    if (_paired) nlp::kidFor(_key, _kid);
    _nasName = Storage.loadString("nas_name", "");
    _devName = Storage.loadString("nas_dev", "");
    if (_paired && !_devName.length()) _devName = deviceName();   // Paired before the name was kept
    _okCh = Storage.loadUInt("nas_ch", 0);
    _cmdOn = Storage.loadUInt("nas_cmd", 0) == 1;
    _statsOn = Storage.loadUInt("nas_sts", 0) == 1;
    commandsBegin(cfg);
    _chkFiles = _paired && Storage.loadUInt("nas_chk", 0) == 1;
    if (_paired && Storage.filesWereErased()) {
        // The files are new (new partitions, format) but DogC is still paired: the
        // empty lists must not replace the good copy on the NAS. Ask the NAS what it
        // keeps first, as after a pairing: the user chooses Restore or Keep.
        _chkFiles = true;
        Storage.saveUInt("nas_chk", 1);
        for (uint8_t i = 0; i < NFILES; i++) { char k[12]; snprintf(k, sizeof(k), "nas_f%d", i); Storage.saveUInt(k, 0); }
    }
    _nasFiles = _paired ? Storage.loadUInt("nas_ask", 0) : 0;
    _ask      = _nasFiles > 0;
    LittleFS.remove(RS_TMP);                  // A restore cut by a power loss: the lists were not touched
    // Sharing through /Shared was removed: leftovers of a test build go away
    LittleFS.remove("/sh_wl.txt");
    LittleFS.remove("/sh_ble.txt");
    LittleFS.remove("/sh_tmp.txt");

    for (int i = 0; i < 2; i++) {
        File f = LittleFS.open(SPOOL[i], FILE_READ);
        _spSize[i] = f ? f.size() : 0;
        if (f) f.close();
    }
    if (_pos.magic != POS_MAGIC || _pos.file > 1 || _pos.off > _spSize[_pos.file]) {
        _pos.magic = POS_MAGIC;
        _pos.file  = _spSize[0] ? 0 : 1;
        _pos.off   = 0;
    }
    if (_spSize[0] || _spSize[1]) { _logDue = true; _logAtMs = millis() + 30000UL; }
    _bkNextMs = millis() + 600000UL;         // First copy of the lists 10 min after start
    _lcNextMs = millis() + LIST_CHECK_MS;
    _st = !_on ? S_OFF : !_paired ? S_UNPAIRED : S_OK;
    if (_on && _paired) allocCapture();
}

void loop() {
    if (!_on) return;
    uint32_t now = millis();

    if (_restartAt && (int32_t)(now - _restartAt) >= 0) {   // Lists restored: load them
        _urgent  = true;
        _waiting = false;                     // Nothing more will be answered: the queue may rotate
        flushCapture(now);                    // The lines in RAM go to the flash queue first
        nowDown();
        LittleFS.end();
        Serial.println(F("[NAS] Lists restored, restarting"));
        Serial.flush();
        DogNetworkManager::leaveForRestart();
        ESP.restart();
    }

    if (_pairReq) {
        if (!schedulerQuiet()) return;           // Wait for the running check to end
        _pairReq = false;
        doPairing();
        return;
    }
    if (!_paired) return;

    if (_waiting) { pollReply(now); return; }
    if (_rxLen) {                              // A frame nobody waited for (MAIL, a late answer)
        int n = _rxLen;
        handleRx(n, 0);
        _rxLen = 0;
    }
    flushCapture(now);

    // An edited list goes to the NAS within a few minutes (not only with the daily copy)
    if (_canSend && !_ask && !_chkFiles && _bkIdx < 0 && _rsIdx < 0 && !_listsDirty &&
        (int32_t)(now - _lcNextMs) >= 0) {
        _lcNextMs = now + LIST_CHECK_MS;
        _listsDirty = listsChanged();
    }

    bool work = _resend || (_prioLen && !_prioSent) || _chkFiles || _rsIdx >= 0 || logsDue(now) || backupDue(now) || mailDue(now) || statsDue(now);
    if (!work || (int32_t)(now - _nextTryMs) < 0 || !WiFi.isConnected() || radioBusy() || !radioFree()) {
        if (_nowUp && (_statsDrop || now - _idleSince > 20000UL)) nowDown(true);   // Nothing to send: ESP-NOW off, RAM back
        _statsDrop = false;
        return;
    }
    if (!nowUp()) { _nextTryMs = now + 60000UL; return; }
    _idleSince = now;

    if (_resend && _session) {                 // The frame the NAS didn't answer: the very same bytes
        _resend = false;
        _tries  = 0;
        _txBroadcast = (_keptRounds % 2) == 0; // Every other try as broadcast (the NAS may have a new address)
        sendTx();
        return;
    }

    if (!_session) {
        if (_wantSweep && schedulerQuiet() && (!_sweptOnce || now - _lastSweepMs > 1800000UL)) {
            // The NAS hotspot is on another channel: search once, it then follows DogC
            uint8_t homeCh = WiFi.channel();
            buildHello();
            _rxLen = 0;
            if (sweep(nlp::T_HELLO_OK, nlp::T_HELLO_OK, 0, true)) {
                int n = _rxLen;
                if (!handleRx(n, homeCh)) linkFailed("NAS not found");
            } else {
                linkFailed("NAS not found on any channel (off, out of range, ESP Server turned off, or running an app)");
            }
            _rxLen = 0;
            _wantSweep = false;
            return;
        }
        sendHello();
        return;
    }
    if (_prioLen && !_prioSent && _canSend) { buildPrio(); return; }   // Before everything else
    if (_chkFiles) { buildList(); return; }
    if (_rsIdx >= 0 && buildRestore()) return;   // Reading needs no Send permission
    if (_cmdOn && _ansDue) { buildAnswer(); return; }   // Commands need no Send permission either
    if (mailDue(now)) { buildPoll(); return; }
    if (!_canSend) {                             // Not allowed to save: ask again later
        _session   = false;
        _nextTryMs = now + DENIED_RETRY_MS;
        return;
    }
    if (logsDue(now) && buildLog()) return;
    if (backupDue(now)) { buildBackup(); return; }
    if (statsDue(now)) buildStats();           // Last: only when nothing else waits
}

void setEnabled(bool on) {
    _on = on;
    Storage.saveUInt("nas_on", on ? 1 : 0);
    if (on) {
        _st = _paired ? S_OK : S_UNPAIRED;
        _msg = "";
        _nextTryMs = 0;
        _fails = 0;
        if (_paired) allocCapture();
    } else {
        _pairReq = false;
        if (_rsIdx >= 0) { _rsIdx = -1; LittleFS.remove(RS_TMP); }
        nowDown();
        freeCapture();
        _st = S_OFF;
    }
}

bool startPairing(const String& pin, String& err) {
    if (pin.length() != nlp::PIN_LEN) { err = "The PIN has 6 digits."; return false; }
    for (char c : pin) if (!isdigit((unsigned char)c)) { err = "The PIN has 6 digits."; return false; }
    if (!_on) { err = "Turn on NAS Backup first."; return false; }
    if (!WiFi.isConnected()) { err = "DogC must be connected to your Wi-Fi first."; return false; }
    if (_pairReq || _st == S_PAIRING) { err = "Already pairing, please wait."; return false; }
    strlcpy(_pin, pin.c_str(), sizeof(_pin));
    _pairReq = true;
    _st  = S_PAIRING;
    _msg = "Looking for the NAS… (DogC may leave the Wi-Fi for a few seconds)";
    return true;
}

void setCommands(bool on) {
    _cmdOn = on;
    Storage.saveUInt("nas_cmd", on ? 1 : 0);
    _cmdPerm = 0;                              // The next HELLO tells it (it carries the new caps)
    _session = false;
    _mailDue = false;
    _ansDue  = false;
    _ansText = String();
    _lastPollMs = millis() - CMD_POLL_MS + 3000UL;   // Say hello in a few seconds
    _nextTryMs = 0;
}

void setStats(bool on) {
    _statsOn = on;
    Storage.saveUInt("nas_sts", on ? 1 : 0);
    _statsSt = 0;
    _statsAtMs = millis() - STATS_MS;          // The first one right away
    _nextTryMs = 0;
}

void unpair() {
    _cmdPerm = 0; _mailDue = false; _ansDue = false; _lastCmd = String(); _lastCmdSec = 0;
    Storage.saveString("nas_key", "");
    Storage.saveString("nas_mac", "");
    Storage.saveString("nas_name", "");
    Storage.saveString("nas_dev", "");
    Storage.saveUInt("nas_chk", 0);
    Storage.saveUInt("nas_ask", 0);
    _chkFiles = false;
    _ask      = false;
    _nasFiles = 0;
    _canSend  = true;
    _devName  = "";
    if (_rsIdx >= 0) { _rsIdx = -1; LittleFS.remove(RS_TMP); }
    _paired  = false;
    _session = false;
    nowDown();
    freeCapture();
    for (int i = 0; i < 2; i++) { LittleFS.remove(SPOOL[i]); _spSize[i] = 0; }
    _pos.off = 0;
    _logDue  = false;
    _bkIdx   = -1;
    _nasName = "";
    _st  = _on ? S_UNPAIRED : S_OFF;
    _msg = "";
}

void backupNow() {
    _bkForced = true;
    if (_cap && _capLen) { _urgent = true; }       // Also send the waiting lines now
    if (_logDue) _logAtMs = millis();
    _nextTryMs = 0;
}

bool restoreNow(String& err) {
    if (!_on || !_paired) { err = "Pair DogC with the NAS first."; return false; }
    if (_rsIdx >= 0 || _restartAt) { err = "Already restoring, please wait."; return false; }
    _ask = false;
    Storage.saveUInt("nas_ask", 0);
    _bkIdx  = -1;                             // A copy in progress stops: the NAS copy is the one we want
    _bkStep = 0;
    _rsIdx  = 0;
    _rsOff  = 0;
    _rsGot  = 0;
    _rsSettings = 0;
    LittleFS.remove(RS_TMP);
    _msg = "Restoring the lists and settings from the NAS…";
    _nextTryMs = 0;
    ActivityLog.add("NAS", true, "Restoring the lists from the NAS");
    return true;
}

void keepLocal() {
    if (!_ask) return;
    _ask = false;
    _nasFiles = 0;
    Storage.saveUInt("nas_ask", 0);
    _bkForced  = true;                        // This DogC's lists replace the NAS copy now
    _nextTryMs = 0;
    ActivityLog.add("NAS", true, "Keeping this DogC's lists: they replace the copy on the NAS");
}

bool sendNow(const String& msg, uint32_t ms) {
    if (!_on || !_paired) return false;
    // The line, like the ones of capture(): time, icon, source, text
    char stamp[24];
    time_t t = TelegramQueue.localNow();
    if (t) { struct tm tm; gmtime_r(&t, &tm); strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm); }
    else snprintf(stamp, sizeof(stamp), "+%lus", (unsigned long)(millis() / 1000));
    int n = snprintf(_prio, sizeof(_prio), "%s 🔴 [SYS] %s\n", stamp, msg.c_str());
    if (n <= 0) return false;
    _prioLen  = n < (int)sizeof(_prio) ? n : sizeof(_prio) - 1;
    _prio[_prioLen - 1] = '\n';
    _prioSent  = false;
    _urgentTry = 0;
    _resend    = false;                       // An old unanswered frame is given up: everything is erased next
    uint32_t t0 = millis();
    while (!_prioSent && millis() - t0 < ms) {
        if (!_waiting) _nextTryMs = 0;        // No waiting between tries now
        loop();
        esp_task_wdt_reset();
        delay(5);
    }
    bool ok = _prioSent;
    _prioLen = 0;
    return ok;
}

bool radioBusy() {
    return (int32_t)(millis() - _quietUntil) < 0 && !WiFi.isConnected();
}

void appendJson(String& out) {
    out += F(",\"nasOn\":");     out += _on ? "true" : "false";
    out += F(",\"nasPaired\":"); out += _paired ? "true" : "false";
    out += F(",\"nasSt\":");     out += _pairReq ? (uint8_t)S_PAIRING : _st;
    out += F(",\"nasAt\":");     out += _lastOkSec;
    out += F(",\"nasBk\":");     out += _lastBackupSec;
    out += F(",\"nasQ\":");      out += queuedBytes();
    out += F(",\"nasDrop\":");   out += _capDropped;
    out += F(",\"nasAsk\":");    out += _ask ? _nasFiles : 0;
    out += F(",\"nasCmd\":");    out += _cmdOn ? "true" : "false";
    out += F(",\"nasCmdP\":");   out += _cmdPerm;
    out += F(",\"nasSts\":");    out += _statsOn ? "true" : "false";
    out += F(",\"nasStsP\":");   out += _statsSt;
    out += F(",\"nasCmdAt\":");  out += _lastCmdSec;
    out += F(",\"nasCmdL\":\""); jsonAppendEscaped(out, _lastCmd.c_str()); out += '"';
    out += F(",\"nasRs\":");     out += (_rsIdx >= 0 || _restartAt) ? "true" : "false";
    out += F(",\"nasDev\":\""); jsonAppendEscaped(out, _devName.c_str());
    out += F("\",\"nasName\":\""); jsonAppendEscaped(out, _nasName.c_str());
    out += F("\",\"nasMsg\":\""); jsonAppendEscaped(out, _msg.c_str());
    out += '"';
}

}  // namespace NasLink

#else   // FEATURE_NAS_LINK off: empty stubs
namespace NasLink {
void begin(SystemConfig*) {}
void loop() {}
void capture(char, uint8_t, const char*, const char*) {}
void setEnabled(bool) {}
bool startPairing(const String&, String& err) { err = "Not available"; return false; }
void unpair() {}
void setStats(bool) {}
void backupNow() {}
bool restoreNow(String& err) { err = "Not available"; return false; }
void keepLocal() {}
void appendJson(String&) {}
void setCommands(bool) {}
bool radioBusy() { return false; }
bool sendNow(const String&, uint32_t) { return false; }
}
#endif
