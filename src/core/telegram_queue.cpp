#include <vector>
#include "core/telegram_queue.h"
#include "core/nas_link.h"
#include "core/json_util.h"
#include "core/telegram_ca.h"
#include "core/mem_guard.h"

TelegramQueueManager TelegramQueue;

static const char TG_API_BASE[] = "https://api.telegram.org/bot";
static int tgGet(const String& url, String& body);
static const char QUEUE_PATH[]  = "/tgq.bin";
static const char QUEUE_TMP[]   = "/tgq.tmp";

// One record in the flash queue: header + UTF-8 text
struct __attribute__((packed)) QueueHeader {
    uint8_t  magic;     // QUEUE_MAGIC
    uint8_t  level;     // AlertLevel
    uint8_t  boot;      // Boot counter when queued
    uint8_t  reserved;
    uint32_t epoch;     // UTC time when queued (0 = clock not synced yet)
    uint32_t uptime;    // Uptime seconds when queued
    uint16_t len;       // Text length in bytes
};
static const uint8_t QUEUE_MAGIC = 0xA7;

#define MBEDTLS_X509_VERIFY_FAILED (-0x2700)   // MBEDTLS_ERR_X509_CERT_VERIFY_FAILED

// ============================================================================
// SETUP
// ============================================================================
void TelegramQueueManager::begin(const SystemConfig& cfg) {
    _botToken = cfg.tgBotToken;
    _chatId   = cfg.tgChatId;
    _tzMin    = (int)(int32_t)Storage.loadUInt("tz_min", 0);

    // Boot counter: tells "this alert happened before a restart"
    _boot = (uint8_t)(Storage.loadUInt("boot_cnt", 0) + 1);
    Storage.saveUInt("boot_cnt", _boot);

    scanQueue();
    if (_count) Serial.printf("[TG] %u message(s) waiting from before the restart\n", _count);
}

void TelegramQueueManager::setCredentials(const String& token, const String& chatId) {
    _botToken  = token;
    _chatId    = chatId;
    _failCount = 0;
    _waiting   = false;
    _certFail  = false;
}

// ============================================================================
// CLOCK
// ============================================================================
bool TelegramQueueManager::clockSynced() {
    return time(nullptr) > 1700000000;   // After Nov 2023: NTP has answered
}

void TelegramQueueManager::setTimezoneOffset(int minutesEast) {
    if (minutesEast < -720 || minutesEast > 840 || minutesEast == _tzMin) return;
    _tzMin = minutesEast;
    Storage.saveUInt("tz_min", (uint32_t)(int32_t)minutesEast);
}

time_t TelegramQueueManager::localNow() const {
    return clockSynced() ? time(nullptr) + _tzMin * 60 : 0;
}

String TelegramQueueManager::formatLocalTime(time_t utc, bool withDate) const {
    time_t local = utc + _tzMin * 60;
    struct tm tm;
    gmtime_r(&local, &tm);
    char buf[20];
    strftime(buf, sizeof(buf), withDate ? "%d/%m %H:%M" : "%H:%M", &tm);
    return String(buf);
}

static String agoText(uint32_t s) {
    if (s < 3600)  return String(s / 60) + " min";
    if (s < 86400) return String(s / 3600) + " h";
    return String(s / 86400) + (s < 172800 ? " day" : " days");
}

// "🕒 14:32" (+ "sent late" when delivered after an outage)
String TelegramQueueManager::stampFor(uint32_t epoch, uint32_t uptime, uint8_t boot) const {
    time_t now = time(nullptr);
    bool synced = clockSynced();
    time_t event = epoch;
    uint32_t upNow = millis() / 1000;
    if (!event && synced && boot == _boot && upNow >= uptime) {
        event = now - (upNow - uptime);   // Queued before NTP answered: rebuild the time
    }
    if (!event || !synced) {
        return boot != _boot ? String("🕒 before a restart") : String();
    }
    uint32_t late = now > event ? (uint32_t)(now - event) : 0;
    String s = "🕒 " + formatLocalTime(event, late > 72000);
    if (late > 300) s += " (sent late: it happened " + agoText(late) + " ago)";
    return s;
}

// ============================================================================
// FLASH QUEUE
// ============================================================================
static bool readHeader(File& f, QueueHeader& h) {
    if (f.read((uint8_t*)&h, sizeof(h)) != sizeof(h)) return false;
    return h.magic == QUEUE_MAGIC && h.len > 0 && h.len <= TG_MSG_MAX + 64;
}

void TelegramQueueManager::scanQueue() {
    _count = 0;
    _bytes = 0;
    File f = LittleFS.open(QUEUE_PATH, FILE_READ);
    if (!f) return;
    QueueHeader h;
    bool corrupt = false;
    while (f.available()) {
        if (!readHeader(f, h) || !f.seek(f.position() + h.len)) { corrupt = true; break; }
        _count++;
    }
    _bytes = f.size();
    f.close();
    if (corrupt) {   // Should never happen; start clean rather than send garbage
        Serial.println(F("[TG] Queue file damaged, cleared"));
        LittleFS.remove(QUEUE_PATH);
        _count = 0;
        _bytes = 0;
    }
}

// Rewrites the queue without the first `firstN` records and/or the record at `singleIndex`
void TelegramQueueManager::removeRecords(uint8_t firstN, int16_t singleIndex) {
    File src = LittleFS.open(QUEUE_PATH, FILE_READ);
    if (!src) { _count = 0; _bytes = 0; return; }
    File dst = LittleFS.open(QUEUE_TMP, FILE_WRITE);
    if (!dst) { src.close(); return; }

    QueueHeader h;
    uint8_t buf[64];
    int16_t i = 0;
    while (src.available() && readHeader(src, h)) {
        bool keep = i >= firstN && i != singleIndex;
        if (keep) dst.write((uint8_t*)&h, sizeof(h));
        uint16_t left = h.len;
        while (left) {
            size_t n = src.read(buf, min<size_t>(left, sizeof(buf)));
            if (n == 0) break;
            if (keep) dst.write(buf, n);
            left -= n;
        }
        i++;
    }
    src.close();
    dst.close();
    LittleFS.remove(QUEUE_PATH);
    LittleFS.rename(QUEUE_TMP, QUEUE_PATH);
    scanQueue();
}

// Frees space for a new message. The victim is the least important, oldest one;
// returns false if the new message is less important than everything queued.
bool TelegramQueueManager::makeRoom(AlertLevel newLevel, uint16_t needed) {
    while (_count >= TG_QUEUE_MAX || _bytes + needed > TG_QUEUE_MAX_BYTES) {
        File f = LittleFS.open(QUEUE_PATH, FILE_READ);
        if (!f) return true;
        QueueHeader h;
        int16_t victim = -1, i = 0;
        uint8_t victimLevel = 255;
        while (f.available() && readHeader(f, h)) {
            if (h.level < victimLevel) { victimLevel = h.level; victim = i; }   // '<' keeps the oldest
            f.seek(f.position() + h.len);
            i++;
        }
        f.close();
        if (victim < 0) return true;
        if (victimLevel > newLevel) return false;   // Everything queued matters more
        // Only 🔴 left: keep the oldest ones (usually the cause), skip the new one
        if (victimLevel == LVL_DANGER && newLevel == LVL_DANGER) return false;
        uint8_t before = _count;
        uint32_t beforeBytes = _bytes;
        removeRecords(0, victim);
        if (_count == before && _bytes == beforeBytes) return false;   // Couldn't rewrite the queue (flash full): skip the new one
        _dropped++;
    }
    return true;
}

bool TelegramQueueManager::enqueue(const String& text, AlertLevel level) {
    NasLink::capture('T', level, "TG", text.c_str());   // Copy for the NAS log (if NAS Backup is on)
    if (!isConfigured() || text.length() == 0) return false;

    // Keep messages under Telegram's limit (cut on a UTF-8 character boundary)
    String msg = text;
    if (msg.length() > TG_MSG_MAX) {
        unsigned int cut = TG_MSG_MAX - 24;
        while (cut > 0 && (msg[cut] & 0xC0) == 0x80) cut--;
        msg = msg.substring(0, cut) + "\n…(message shortened)";
    }

    uint16_t needed = sizeof(QueueHeader) + msg.length();
    if (!makeRoom(level, needed)) {
        _dropped++;
        Serial.println(F("[TG] Queue full of more important alerts: message skipped"));
        return false;
    }

    File f = LittleFS.open(QUEUE_PATH, FILE_APPEND);
    if (!f) return false;
    QueueHeader h = {QUEUE_MAGIC, (uint8_t)level, _boot, 0,
                     clockSynced() ? (uint32_t)time(nullptr) : 0u,
                     (uint32_t)(millis() / 1000), (uint16_t)msg.length()};
    bool ok = f.write((uint8_t*)&h, sizeof(h)) == sizeof(h) &&
              f.write((const uint8_t*)msg.c_str(), msg.length()) == msg.length();
    f.close();
    if (!ok) {   // Flash full or write error: don't leave half a record behind
        scanQueue();
        return false;
    }
    _count++;
    _bytes += needed;
    return true;
}

// Joins queued messages (oldest first) into one text, up to TG_BATCH_MAX bytes
bool TelegramQueueManager::buildBatch(String& out, uint8_t& n, AlertLevel& maxLevel) {
    n = 0;
    maxLevel = LVL_OK;
    File f = LittleFS.open(QUEUE_PATH, FILE_READ);
    if (!f) return false;

    out = "";
    out.reserve(TG_BATCH_MAX + 200);
    QueueHeader h;
    while (f.available()) {
        uint32_t start = f.position();
        if (!readHeader(f, h)) break;
        String stamp = stampFor(h.epoch, h.uptime, h.boot);
        size_t blockLen = h.len + stamp.length() + 24;
        if (n > 0 && out.length() + blockLen > TG_BATCH_MAX) {
            f.seek(start);
            break;
        }
        if (n > 0) out += "\n\n━━━━━━━━━━\n\n";
        if (stamp.length()) {
            out += stamp;
            out += '\n';
        }
        char buf[65];
        uint16_t left = h.len;
        while (left) {
            size_t r = f.read((uint8_t*)buf, min<size_t>(left, 64));
            if (r == 0) break;
            buf[r] = 0;
            out += buf;
            left -= r;
        }
        if (h.level > maxLevel) maxLevel = (AlertLevel)h.level;
        n++;
    }
    f.close();

    if (n > 1) out = "📬 *" + String(n) + " messages*\n\n" + out;
    if (_dropped) {
        out += "\n\nℹ️ " + String(_dropped) + " less important message(s) were skipped because too many piled up.";
    }
    return n > 0;
}

// ============================================================================
// SENDING
// ============================================================================
bool TelegramQueueManager::readyToSend() const {
    if (_count == 0 || !isConfigured()) return false;
    return !_waiting || (long)(millis() - _nextAttemptMs) >= 0;
}

void TelegramQueueManager::postpone(unsigned long ms) {
    retryLater(ms);
}

void TelegramQueueManager::retryLater(unsigned long ms) {
    _waiting       = true;
    _nextAttemptMs = millis() + ms;
}

// POST sendMessage as JSON (no URL-encoding: emoji stay compact) over verified TLS
int TelegramQueueManager::sendText(const String& text, bool silent, bool markdown, String* errBody) {
    WiFiClientSecure client;
    client.setCACert(TELEGRAM_CA_PEM);   // Verify we are really talking to Telegram
    client.setTimeout(8000);

    HTTPClient http;
    http.setConnectTimeout(6000);
    http.setTimeout(8000);
    if (!http.begin(client, String(TG_API_BASE) + _botToken + "/sendMessage")) return -1;
    http.addHeader("Content-Type", "application/json");

    String body;
    body.reserve(text.length() + 120);
    body += F("{\"chat_id\":\"");
    jsonAppendEscaped(body, _chatId);
    body += F("\",\"disable_notification\":");
    body += silent ? "true" : "false";
    if (markdown) body += F(",\"parse_mode\":\"Markdown\"");
    body += F(",\"disable_web_page_preview\":true,\"text\":\"");
    jsonAppendEscaped(body, text);
    body += F("\"}");

    int code = http.POST(body);
    body = String();   // Free before reading the answer
    if (code > 0 && code != 200 && errBody) *errBody = http.getString();
    http.end();

    if (code < 0) {
        char err[64];
        if (client.lastError(err, sizeof(err)) == MBEDTLS_X509_VERIFY_FAILED) {
            code = -1000;   // Certificate rejected: someone may be intercepting
        }
    }
    return code;
}

void TelegramQueueManager::processNext() {
    if (_count == 0) return;
    if (!NetManager.isUplinkConnected()) {
        retryLater(TG_RETRY_MIN_MS);
        return;
    }
    if (!tlsMemoryOk()) {   // Enough free RAM *and* a big enough contiguous block
        retryLater(RETRY_LOW_HEAP_MS);
        return;
    }

    String text;
    uint8_t n;
    AlertLevel level;
    if (!buildBatch(text, n, level)) {
        scanQueue();
        return;
    }
    bool silent = (level == LVL_OK);

    String err;
    int code = sendText(text, silent, true, &err);
    if (code == 400) {
        // Usually "can't parse entities": a name or URL broke the Markdown. Resend as plain text.
        Serial.printf("[TG] Markdown rejected (%s), sending as plain text\n", err.c_str());
        err = "";
        code = sendText(text, silent, false, &err);
    }
    text = String();

    if (code == 200) {
        removeRecords(n, -1);
        _dropped   = 0;
        _failCount = 0;
        _waiting   = false;
        _certFail  = false;
        ActivityLog.add("TG", true, n == 1 ? String("Notification delivered") : "Delivered " + String(n) + " notifications");
        return;
    }

    if (code == 429) {   // Rate limited: wait as long as Telegram asks
        int p = err.indexOf("\"retry_after\":");
        unsigned long wait = p >= 0 ? (unsigned long)err.substring(p + 14).toInt() * 1000UL : TG_RETRY_MIN_MS;
        retryLater(constrain(wait, 1000UL, TG_RETRY_MAX_MS));
        ActivityLog.add("TG", false, "Telegram asked to slow down, waiting");
        return;
    }

    if (code == 401 || code == 403 || code == 404) {
        // Token revoked, bot blocked by the user or chat deleted: these messages can't be delivered
        removeRecords(n, -1);
        ActivityLog.alert("TG", "Telegram refuses the messages: the bot was blocked or its token changed. Pair it again.", LVL_DANGER);
        retryLater(TG_RETRY_MAX_MS);
        return;
    }

    if (code == 400) {   // Still rejected as plain text: drop it instead of retrying forever
        removeRecords(n, -1);
        ActivityLog.add("TG", false, "A message was rejected by Telegram and dropped");
        return;
    }

    if (code == -1000) {
        if (!_certFail) {
            _certFail = true;
            ActivityLog.alert("TG", "Can't verify Telegram's identity: someone may be intercepting your connection", LVL_DANGER);
        }
    } else {
        ActivityLog.add("TG", false, "Can't reach Telegram right now, will retry");
    }

    // Network/server error: wait 30 s, 1, 2, 4, then 5 min max
    if (_failCount < 8) _failCount++;
    unsigned long wait = TG_RETRY_MIN_MS << min<uint8_t>(_failCount - 1, 4);
    retryLater(min(wait, TG_RETRY_MAX_MS));
    Serial.printf("[TG] Send failed (%d), retry in %lus\n", code, min(wait, TG_RETRY_MAX_MS) / 1000);
}

// ============================================================================
// COMMANDS FROM THE CHAT
// ============================================================================
static const unsigned long TG_POLL_MS = 30000UL;
static const uint32_t HOTSPOT_MS = 15UL * 60000UL;

bool TelegramQueueManager::pollDue() const {
    return isConfigured() && (long)(millis() - _nextPollMs) >= 0;
}

String TelegramQueueManager::commandReply(const String& cmdIn) {
    String cmd = cmdIn;
    cmd.toLowerCase();
    int at = cmd.indexOf('@');                         // "/ip@MyDogBot" in a group
    if (at > 0) { int sp = cmd.indexOf(' '); cmd = cmd.substring(0, at) + (sp > at ? cmd.substring(sp) : String()); }
    cmd.trim();
    String name = NetManager.localName();
    if (cmd == "/ip") {
        if (!NetManager.isUplinkConnected()) return "📶 DogC is not on its Wi-Fi right now.";
        String r = "📍 *DogC's address*\n\n`http://" + WiFi.localIP().toString() + "`\n";
        if (name.length()) r += "or http://" + escapeMarkdown(name) + ".local";
        if (name != MDNS_HOSTNAME) r += String(name.length() ? " or " : "or ") + "http://" MDNS_HOSTNAME ".local";
        r += "\n\nWi-Fi: " + escapeMarkdown(WiFi.SSID()) + " (" + String(WiFi.RSSI()) + " dBm), router " + WiFi.gatewayIP().toString();
        if (NetManager.routerCutOff()) r += "\n\n⚠️ Your router doesn't answer DogC: it may have cut it off the home network. Send /hotspot to reach the dashboard.";
        else r += "\n\nIf the .local name doesn't open, use the number. Still nothing? Send /hotspot.";
        return r;
    }
    if (cmd == "/hotspot" || cmd == "/hotspot on") {
        NetManager.hotspotFor(HOTSPOT_MS);
        String ssid = NetManager.rescueSsid();
        return "📡 *DogC's hotspot is on* for 15 minutes\n\nJoin the Wi-Fi *" + escapeMarkdown(ssid) + "*" +
               (NetManager.rescueHomePass() ? " (its password is the one of your home Wi-Fi)" : " (password *" FACTORY_AP_PASS "*)") +
               ", then open http://192.168.4.1/\n\nDogC stays on your home Wi-Fi meanwhile. /hotspot off turns it off.";
    }
    if (cmd == "/hotspot off") {
        NetManager.hotspotOff();
        return NetManager.rescueActive() ? String("📡 Hotspot kept on: DogC can't reach your home network or the internet right now, so it's the only way in.")
                                         : String("📡 Hotspot off.");
    }
    if (cmd == "/help" || cmd == "/start") {
        return "🐶 *DogC commands*\n\n/ip - DogC's address on your network\n/hotspot - DogC's own Wi-Fi for 15 minutes, to open the dashboard "
               "even when the router hides DogC\n/hotspot off - turn it off";
    }
    return "";
}

void TelegramQueueManager::pollCommands() {
    _nextPollMs = millis() + TG_POLL_MS;
    if (!NetManager.isUplinkConnected() || !tlsMemoryOk()) return;
    if (!_offsetLoaded) { _offset = Storage.loadUInt("tg_off", 0); _offsetLoaded = true; }
    String body;
    int code = tgGet(String(TG_API_BASE) + _botToken + "/getUpdates?limit=5&timeout=0&allowed_updates=%5B%22message%22%5D" +
                     (_offset ? "&offset=" + String(_offset) : String()), body);
    if (code == 409) { _nextPollMs = millis() + 3600000UL; return; }   // A webhook: the bot belongs to another service
    if (code != 200) return;
    uint32_t next = _offset;
    time_t now = clockSynced() ? time(nullptr) : 0;
    std::vector<String> replies;
    for (int p = 0; (p = body.indexOf("\"update_id\":", p)) >= 0;) {
        p += 12;
        uint32_t id = strtoul(body.c_str() + p, nullptr, 10);
        if (id + 1 > next) next = id + 1;
        int end = body.indexOf("\"update_id\":", p);
        String u = body.substring(p, end < 0 ? body.length() : end);
        int c = u.indexOf("\"chat\":{\"id\":");
        int t = u.indexOf("\"text\":\"");
        if (c < 0 || t < 0) continue;
        String chat = u.substring(c + 13, u.indexOf(',', c + 13));
        chat.trim();
        if (chat != _chatId) continue;                  // Only the paired chat
        int d = u.indexOf("\"date\":");
        uint32_t when = d >= 0 ? strtoul(u.c_str() + d + 7, nullptr, 10) : 0;
        if (now && when && (uint32_t)now - when > 900) continue;   // Older than 15 min (DogC was off): not now
        String text = u.substring(t + 8, u.indexOf('"', t + 8));
        if (!text.startsWith("/")) continue;
        String r = commandReply(text);
        if (r.length()) { replies.push_back(r); ActivityLog.add("TG", true, "Command " + text.substring(0, 20)); }
    }
    body = String();
    if (next != _offset) {
        _offset = next;
        Storage.saveUInt("tg_off", _offset);         // Kept: after a restart the next call confirms them to Telegram
    }
    for (auto& r : replies) {
        int sc = sendText(r, true, true, nullptr);
        if (sc == 400) sendText(r, true, false, nullptr);
    }
}

// ============================================================================
// TEXT HELPERS
// ============================================================================
String TelegramQueueManager::escapeMarkdown(const String& in) {
    String out;
    out.reserve(in.length() + 8);
    for (unsigned int i = 0; i < in.length(); i++) {
        char c = in.charAt(i);
        if (c == '_' || c == '*' || c == '`' || c == '[') out += '\\';
        out += c;
    }
    return out;
}

void TelegramQueueManager::enqueueWelcomeRecovery(const SystemConfig& cfg) {
    String msg = "🐶 " + escapeMarkdown(cfg.dogName) + " is online!\n\n";
    msg += "✅ Telegram alerts are now active.\n";
    msg += "🌐 Dashboard: http://" + String(MDNS_HOSTNAME) + ".local\n";
    msg += "🔐 Dashboard password backup: " + escapeMarkdown(cfg.apPass) + "\n\n";
    msg += "Delete this message if you prefer not to keep the password in this chat.";
    enqueue(msg, LVL_WARN);
}

// ============================================================================
// PAIRING (verified TLS too)
// ============================================================================
static int tgGet(const String& url, String& body) {
    WiFiClientSecure client;
    client.setCACert(TELEGRAM_CA_PEM);
    client.setTimeout(6000);
    HTTPClient http;
    http.setConnectTimeout(6000);
    http.setTimeout(6000);
    if (!http.begin(client, url)) return -1;
    int code = http.GET();
    if (code > 0) body = http.getString();
    http.end();
    return code;
}

int TelegramQueueManager::checkBot(const String& token, String& botName) {
    if (!NetManager.isUplinkConnected() || ESP.getFreeHeap() < MIN_HEAP_FOR_TLS) return -1;
    String body;
    int code = tgGet(String(TG_API_BASE) + token + "/getMe", body);
    if (code == 200) {
        int p = body.indexOf("\"username\":\"");
        if (p >= 0) {
            int e = body.indexOf('"', p + 12);
            botName = "@" + body.substring(p + 12, e);
        }
    }
    return code;
}

int TelegramQueueManager::checkPairingMessage(const String& token, const String& expectedCode, String& outChatId) {
    if (!NetManager.isUplinkConnected() || ESP.getFreeHeap() < MIN_HEAP_FOR_TLS) return 0;

    // Only the last few updates, to keep RAM low
    String payload;
    int code = tgGet(String(TG_API_BASE) + token + "/getUpdates?limit=5", payload);
    if (code == 409) return -409;            // A webhook is set: getUpdates is disabled
    if (code == 401 || code == 404) return -401;
    if (code != 200) return code < 0 ? -1 : 0;

    // Match only a message whose text is exactly the code (or "/start <code>"),
    // so the digits can't be matched inside an update_id or another number
    int codePos = payload.indexOf("\"text\":\"" + expectedCode + "\"");
    if (codePos == -1) codePos = payload.indexOf("\"text\":\"/start " + expectedCode + "\"");
    if (codePos == -1) return 0;

    // Chat id from the "chat":{"id":123456789 block right before the text
    int chatKeyPos = payload.lastIndexOf("\"chat\":{\"id\":", codePos);
    if (chatKeyPos == -1) return 0;
    int idStart = chatKeyPos + 13;
    int idEnd = idStart;
    while (idEnd < (int)payload.length() && (isDigit(payload.charAt(idEnd)) || payload.charAt(idEnd) == '-')) {
        idEnd++;
    }
    outChatId = payload.substring(idStart, idEnd);
    return outChatId.length() > 3 ? 1 : 0;
}
