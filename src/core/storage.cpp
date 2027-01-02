#include "core/storage.h"
#include "core/nas_link.h"
#include <WiFi.h>
#include <esp_partition.h>

StorageManager Storage;

bool StorageManager::begin() {
    if (!LittleFS.begin(true)) {
        Serial.println(F("[STORAGE] Critical error mounting LittleFS!"));
        return false;
    }

    checkFilesId();                           // Before the empty lists below are created
    ensureFileExists(PATH_WHITELIST);
    ensureFileExists(PATH_CRYPTO);
    ensureFileExists(PATH_LINKS);
    ensureFileExists(PATH_BLE_TAGS);
    ensureFileExists(PATH_EVENT_LOG);

    Serial.printf("[STORAGE] LittleFS mounted (%u / %u KB used)\n",
                  LittleFS.usedBytes() / 1024, LittleFS.totalBytes() / 1024);
    return true;
}

static const char* const FILES_ID = "/files_id";

void StorageManager::checkFilesId() {
    uint32_t inNvs = loadUInt("files_id", 0);
    uint32_t inFile = 0;
    File f = LittleFS.open(FILES_ID, FILE_READ);
    if (f) { if (f.read((uint8_t*)&inFile, 4) != 4) inFile = 0; f.close(); }
    if (inFile && inFile == inNvs) return;    // Same files as last time
    // A different id, or none yet on a board already set up (first start of this
    // firmware): the files may be new. A brand-new board has nothing to protect.
    _prefs.begin("watchdog", true);
    bool setUp = _prefs.getBool("configured", false);
    _prefs.end();
    _filesErased = setUp || inNvs != 0;
    uint32_t id = esp_random() | 1;
    f = LittleFS.open(FILES_ID, FILE_WRITE);
    if (f) { f.write((const uint8_t*)&id, 4); f.close(); }
    saveUInt("files_id", id);
    if (_filesErased) Serial.println(F("[STORAGE] The files were erased (new partitions or format): settings kept"));
}

void StorageManager::ensureFileExists(const char* path) {
    if (!LittleFS.exists(path)) {
        File f = LittleFS.open(path, FILE_WRITE);
        if (f) f.close();
    }
}

String StorageManager::normalizeMac(String mac) {
    mac.trim();
    mac.toUpperCase();
    return mac;
}

// ============================================================================
// SETTINGS FOR THE NAS BACKUP
// ============================================================================
// The only settings that may leave DogC. Left out on purpose: Wi-Fi name and
// password, dashboard password, Telegram token and chat, Bitcoin node address,
// and the dog's name (the NAS finds DogC's folder by that name: it must
// already be the same before a restore). Learned state (router MAC, own Wi-Fi
// points, deep scan progress) is learned again.
struct PortableSetting { const char* key; char type; };   // 'b' bool, 'u' number
static const PortableSetting PORTABLE[] = {
    {"mod_listen", 'b'}, {"mod_crypto", 'b'}, {"mod_links", 'b'}, {"mod_ble", 'b'},
    {"mod_radar", 'b'}, {"repeater", 'b'}, {"mod_deep", 'b'}, {"mod_trap", 'b'}, {"mod_canary", 'b'},
    {"mod_checkin", 'b'}, {"mod_health", 'b'}, {"mod_evil", 'b'}, {"mod_mitm", 'b'}, {"mod_dns", 'b'}, {"mod_upnp", 'b'}, {"mod_lanp", 'b'}, {"mod_night", 'b'}, {"mod_dhcp", 'b'},
    {"btc_public", 'b'}, {"ble_every", 'u'}, {"ble_near", 'u'}, {"ble_far", 'u'}, {"tz_min", 'u'},
    {"t_arp", 'u'}, {"t_ports", 'u'}, {"t_pspd", 'u'}, {"t_dspd", 'u'}, {"t_upnp", 'u'}, {"t_lanp", 'u'},
    {"t_links", 'u'}, {"t_btc", 'u'}, {"t_evil", 'u'}, {"t_mitm", 'u'}, {"t_dns", 'u'}, {"t_net", 'u'},
};

String StorageManager::exportSettings() {
    String out;
    _prefs.begin("watchdog", true);
    for (const auto& p : PORTABLE) {
        if (!_prefs.isKey(p.key)) continue;    // Never changed: the default applies anyway
        out += p.key;
        out += '=';
        if (p.type == 'b') out += _prefs.getBool(p.key, false) ? '1' : '0';
        else out += String(_prefs.getUInt(p.key, 0));
        out += '\n';
    }
    _prefs.end();
    return out;
}

uint8_t StorageManager::importSettings(const String& text) {
    uint8_t n = 0;
    _prefs.begin("watchdog", false);
    int start = 0;
    while (start < (int)text.length()) {
        int end = text.indexOf('\n', start);
        if (end < 0) end = text.length();
        String line = text.substring(start, end);
        start = end + 1;
        line.trim();
        int eq = line.indexOf('=');
        if (eq < 1) continue;
        String key = line.substring(0, eq), val = line.substring(eq + 1);
        for (const auto& p : PORTABLE) {
            if (key != p.key) continue;
            bool digits = val.length() > 0 && val.length() <= 10;
            for (char c : val) if (!isdigit((unsigned char)c)) digits = false;
            if (!digits) break;                // Anything odd is ignored (the modules check the ranges too)
            if (p.type == 'b') {
                if (val != "0" && val != "1") break;
                _prefs.putBool(p.key, val == "1");
            } else {
                _prefs.putUInt(p.key, (uint32_t)strtoul(val.c_str(), nullptr, 10));
            }
            n++;
            break;
        }
    }
    _prefs.end();
    return n;
}

// ============================================================================
// CONFIGURAZIONE NVS (PREFERENCES)
// ============================================================================
SystemConfig StorageManager::loadConfig() {
    SystemConfig cfg;
    _prefs.begin("watchdog", true);
    cfg.isConfigured  = _prefs.getBool("configured", false);
    cfg.tgPaired      = _prefs.getBool("tg_paired", false);
    cfg.dogName       = _prefs.getString("dog_name", FACTORY_DOG_NAME);
    cfg.apPass        = _prefs.getString("ap_pass", FACTORY_AP_PASS);
    cfg.wifiSsid      = _prefs.getString("ssid", "");
    cfg.wifiPass      = _prefs.getString("pass", "");
    cfg.tgBotToken    = _prefs.getString("tg_token", "");
    cfg.tgChatId      = _prefs.getString("tg_chat", "");
    // Network devices: listening to who talks (on by default, the user can pause it). The
    // checks that ask the router run only when the user starts them (dashboard): some
    // routers cut off a device that asks a lot
    cfg.arpEnabled    = _prefs.getBool("mod_listen", true);
    cfg.portsEnabled  = false;
    cfg.cryptoEnabled = _prefs.getBool("mod_crypto", false);
    cfg.linksEnabled  = _prefs.getBool("mod_links", true);
    cfg.bleEnabled    = _prefs.getBool("mod_ble", false);
    cfg.bleRadarEnabled = _prefs.getBool("mod_radar", false);
    cfg.repeaterMode  = _prefs.getBool("repeater", false);
    cfg.deepScanEnabled = _prefs.getBool("mod_deep", false);
    cfg.decoyEnabled     = _prefs.getBool("mod_trap", false);
    cfg.decoyLoginEnabled   = _prefs.getBool("mod_canary", false);
    cfg.checkinEnabled  = _prefs.getBool("mod_checkin", false);   // Switched on when Telegram is paired
    cfg.healthEnabled   = _prefs.getBool("mod_health", false);
    cfg.wifiCopyEnabled = _prefs.getBool("mod_evil", false);
    cfg.routerIdEnabled     = _prefs.getBool("mod_mitm", false);
    cfg.dnsCheckEnabled = _prefs.getBool("mod_dns", false);
    cfg.upnpEnabled     = _prefs.getBool("mod_upnp", true);
    cfg.lanPortsEnabled = _prefs.getBool("mod_lanp", true);
    cfg.nightWatchEnabled = _prefs.getBool("mod_night", false);
    cfg.dhcpWatchEnabled  = _prefs.getBool("mod_dhcp", true);
    cfg.btcPublicApi    = _prefs.getBool("btc_public", false);
    cfg.btcNodeUrl      = _prefs.getString("btc_url", "");

    _prefs.end();

    // Features that only send Telegram messages can't be on without Telegram (an old
    // default may still be saved as "on"): they show as off until Telegram is paired
    if (cfg.tgBotToken.length() == 0 || cfg.tgChatId.length() == 0) {
        cfg.cryptoEnabled = cfg.bleEnabled = cfg.decoyEnabled = cfg.decoyLoginEnabled = false;
        cfg.healthEnabled = cfg.wifiCopyEnabled = cfg.routerIdEnabled = cfg.dnsCheckEnabled = false;
        cfg.nightWatchEnabled = cfg.checkinEnabled = false;
    }
    return cfg;
}

bool StorageManager::saveNetworkStep(const String& dogName, const String& apPass,
                                     const String& wifiSsid, const String& wifiPass) {
    String cleanDog = dogName;
    cleanDog.trim();
    if (cleanDog.length() == 0) cleanDog = FACTORY_DOG_NAME;

    String cleanApPass = apPass;
    cleanApPass.trim();
    if (cleanApPass.length() < 8) cleanApPass = FACTORY_AP_PASS;

    _prefs.begin("watchdog", false);
    _prefs.putBool("configured", true);
    _prefs.putBool("tg_paired", true);
    _prefs.putString("dog_name", cleanDog);
    _prefs.putString("ap_pass", cleanApPass);
    _prefs.putString("ssid", wifiSsid);
    _prefs.putString("pass", wifiPass);
    _prefs.end();
    return true;
}


bool StorageManager::saveTelegramStep(const String& token, const String& chatId) {
    _prefs.begin("watchdog", false);
    _prefs.putBool("tg_paired", true);
    _prefs.putString("tg_token", token);
    _prefs.putString("tg_chat", chatId);
    _prefs.end();
    return true;
}

// void StorageManager::markWelcomeSent() {
//    _prefs.begin("watchdog", false);
//    _prefs.putBool("welcome_sent", true);
//    _prefs.end();
//}

void StorageManager::saveWifi(const String& ssid, const String& pass) {
    _prefs.begin("watchdog", false);
    _prefs.putString("ssid", ssid);
    _prefs.putString("pass", pass);
    _prefs.end();
}

void StorageManager::saveIdentity(const String& dogName, const String& password) {
    _prefs.begin("watchdog", false);
    _prefs.putString("dog_name", dogName);
    _prefs.putString("ap_pass", password);
    _prefs.end();
}

bool StorageManager::saveModuleFlags(const SystemConfig& cfg) {
    _prefs.begin("watchdog", false);
    _prefs.putBool("mod_listen", cfg.arpEnabled);
    _prefs.putBool("mod_crypto", cfg.cryptoEnabled);
    _prefs.putBool("mod_links", cfg.linksEnabled);
    _prefs.putBool("mod_ble", cfg.bleEnabled);
    _prefs.putBool("mod_radar", cfg.bleRadarEnabled);
    _prefs.putBool("repeater", cfg.repeaterMode);
    _prefs.putBool("mod_deep", cfg.deepScanEnabled);
    _prefs.putBool("mod_trap", cfg.decoyEnabled);
    _prefs.putBool("mod_canary", cfg.decoyLoginEnabled);
    _prefs.putBool("mod_checkin", cfg.checkinEnabled);
    _prefs.putBool("mod_health", cfg.healthEnabled);
    _prefs.putBool("mod_evil", cfg.wifiCopyEnabled);
    _prefs.putBool("mod_mitm", cfg.routerIdEnabled);
    _prefs.putBool("mod_dns", cfg.dnsCheckEnabled);
    _prefs.putBool("mod_upnp", cfg.upnpEnabled);
    _prefs.putBool("mod_lanp", cfg.lanPortsEnabled);
    _prefs.putBool("mod_night", cfg.nightWatchEnabled);
    _prefs.putBool("mod_dhcp", cfg.dhcpWatchEnabled);
    _prefs.end();
    return true;
}

void StorageManager::saveBtcSource(bool publicApi, const String& nodeUrl) {
    _prefs.begin("watchdog", false);
    _prefs.putBool("btc_public", publicApi);
    _prefs.putString("btc_url", nodeUrl);
    _prefs.end();
}

uint32_t StorageManager::loadUInt(const char* key, uint32_t def) {
    _prefs.begin("watchdog", true);
    uint32_t v = _prefs.getUInt(key, def);
    _prefs.end();
    return v;
}

void StorageManager::saveUInt(const char* key, uint32_t value) {
    _prefs.begin("watchdog", false);
    _prefs.putUInt(key, value);
    _prefs.end();
}

String StorageManager::loadString(const char* key, const String& def) {
    _prefs.begin("watchdog", true);
    String v = _prefs.getString(key, def);
    _prefs.end();
    return v;
}

void StorageManager::saveString(const char* key, const String& value) {
    _prefs.begin("watchdog", false);
    _prefs.putString(key, value);
    _prefs.end();
}

// ============================================================================
// LINE-BASED LIST FILES (streamed: never loads the whole file in RAM)
// Empty lines are ignored and don't count as an index.
// ============================================================================
uint8_t StorageManager::countLines(const char* path) {
    File f = LittleFS.open(path, FILE_READ);
    if (!f) return 0;
    uint8_t n = 0;
    while (f.available() && n < 255) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() > 0) n++;
    }
    f.close();
    return n;
}

bool StorageManager::readLine(const char* path, uint8_t index, String& out) {
    File f = LittleFS.open(path, FILE_READ);
    if (!f) return false;
    uint8_t n = 0;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) continue;
        if (n++ == index) {
            out = line;
            f.close();
            return true;
        }
    }
    f.close();
    return false;
}

// Rewrites the file through a temp file, replacing (or removing, if line is empty) one entry
static bool rewriteLine(const char* path, uint8_t index, const String* replacement) {
    File src = LittleFS.open(path, FILE_READ);
    if (!src) return false;
    File tmp = LittleFS.open("/list.tmp", FILE_WRITE);
    if (!tmp) {
        src.close();
        return false;
    }
    uint8_t n = 0;
    bool done = false;
    while (src.available()) {
        String line = src.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) continue;
        if (n++ == index) {
            done = true;
            if (replacement) tmp.println(*replacement);
            continue;
        }
        tmp.println(line);
    }
    src.close();
    tmp.close();
    LittleFS.remove(path);
    LittleFS.rename("/list.tmp", path);
    return done;
}

bool StorageManager::replaceLine(const char* path, uint8_t index, const String& line) {
    return rewriteLine(path, index, &line);
}

bool StorageManager::removeLine(const char* path, uint8_t index) {
    return rewriteLine(path, index, nullptr);
}

bool StorageManager::isFirstReportPending() {
    _prefs.begin("watchdog", true);
    bool pending = _prefs.getBool("tg_first_rep", false);
    _prefs.end();
    return pending;
}

void StorageManager::setFirstReportPending(bool pending) {
    _prefs.begin("watchdog", false);
    _prefs.putBool("tg_first_rep", pending);
    _prefs.end();
}

// Everything goes: the whole NVS (DogC's settings, and what the Wi-Fi driver and the other
// parts of the chip keep there, old Wi-Fi networks included) and the whole files partition
// (lists, logs, Telegram queue). Erased on the flash itself, not file by file: nothing can
// stay behind. At the next start LittleFS formats the empty partition and DogC is new.
void StorageManager::factoryReset() {
    Serial.println(F("[STORAGE] Factory reset: erasing everything..."));
    WiFi.disconnect(true, true);          // Also the driver's own copy of the network
    WiFi.mode(WIFI_OFF);                  // Nothing writes to NVS any more
    LittleFS.end();
    eraseAllRaw();
}

void StorageManager::eraseAllRaw() {
    const esp_partition_t* p;
    if ((p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, nullptr)))
        Serial.printf("[STORAGE] NVS erased: %s\n", esp_partition_erase_range(p, 0, p->size) == ESP_OK ? "ok" : "FAILED");
    if ((p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, nullptr)))
        Serial.printf("[STORAGE] Files erased: %s\n", esp_partition_erase_range(p, 0, p->size) == ESP_OK ? "ok" : "FAILED");
    Serial.println(F("[STORAGE] Factory reset done. Restarting as new..."));
    Serial.flush();
    delay(200);
    esp_restart();
}

// ============================================================================
// WHITELIST LAN (LETTURA STREAMING SU LITTLEFS)
// ============================================================================
bool StorageManager::isMacWhitelisted(const String& mac) {
    String target = normalizeMac(mac);
    if (target.length() < 11) return false;
    return fileHasMac(PATH_WHITELIST, target);
}

bool StorageManager::fileHasMac(const char* path, const String& target) {
    File f = LittleFS.open(path, FILE_READ);
    if (!f) return false;

    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0 || line.startsWith("#")) continue;

        int sep = line.indexOf('|');
        String storedMac = (sep > 0) ? line.substring(0, sep) : line;
        if (normalizeMac(storedMac) == target) {
            f.close();
            return true;
        }
    }
    f.close();
    return false;
}

bool StorageManager::canonicalMac(const String& in, String& out) {
    String hex;
    for (unsigned int i = 0; i < in.length(); i++) {
        char c = in.charAt(i);
        if (c == ':' || c == '-' || c == '.' || c == ' ') continue;
        if (!isxdigit((unsigned char)c)) return false;
        hex += (char)toupper((unsigned char)c);
    }
    if (hex.length() != 12) return false;

    out = "";
    for (uint8_t i = 0; i < 12; i += 2) {
        if (i > 0) out += ':';
        out += hex.substring(i, i + 2);
    }
    return true;
}

bool StorageManager::addMacToWhitelist(const String& mac, const String& label) {
    String cleanMac;
    if (!canonicalMac(mac, cleanMac)) return false;
    if (fileHasMac(PATH_WHITELIST, normalizeMac(cleanMac))) return true;

    String cleanLabel = label;
    cleanLabel.replace("|", "-");
    cleanLabel.trim();
    if (cleanLabel.length() == 0) cleanLabel = "Authorized Device";

    return appendLine(PATH_WHITELIST, cleanMac + "|" + cleanLabel);
}

bool StorageManager::removeMacFromWhitelist(const String& mac) {
    String target = normalizeMac(mac);
    File src = LittleFS.open(PATH_WHITELIST, FILE_READ);
    if (!src) return false;

    File tmp = LittleFS.open("/whitelist.tmp", FILE_WRITE);
    if (!tmp) {
        src.close();
        return false;
    }

    while (src.available()) {
        String line = src.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) continue;

        int sep = line.indexOf('|');
        String storedMac = (sep > 0) ? line.substring(0, sep) : line;
        if (normalizeMac(storedMac) != target) {
            tmp.println(line);
        }
    }

    src.close();
    tmp.close();
    LittleFS.remove(PATH_WHITELIST);
    return LittleFS.rename("/whitelist.tmp", PATH_WHITELIST);
}

// ============================================================================
// UTILITY FILE & LOG CIRCOLARE
// ============================================================================
bool StorageManager::appendLine(const char* path, const String& line) {
    File f = LittleFS.open(path, FILE_APPEND);
    if (!f) return false;
    f.println(line);
    f.close();
    return true;
}

bool StorageManager::overwriteFile(const char* path, const String& content) {
    File f = LittleFS.open(path, FILE_WRITE);
    if (!f) return false;
    f.print(content);
    f.close();
    return true;
}

String StorageManager::readFileChunk(const char* path) {
    File f = LittleFS.open(path, FILE_READ);
    if (!f) return "";
    String out;
    out.reserve(f.size() + 1);
    char buf[257];                            // Read in blocks: much faster than one byte at a time
    size_t n;
    while ((n = f.read((uint8_t*)buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        out.concat(buf, n);                   // concat(ptr, len): also keeps bytes after a 0
    }
    f.close();
    return out;
}

// The event log is kept in two halves: when the current file reaches half the
// limit it becomes the ".old" file (the previous ".old" is dropped). So the
// newest half of the history always survives, never everything at once.
void StorageManager::logEvent(const String& source, const String& message) {
    static int32_t logSize = -1;              // Known size of the current file (-1 = not read yet)
    if (logSize < 0) {
        File f = LittleFS.open(PATH_EVENT_LOG, FILE_READ);
        logSize = f ? (int32_t)f.size() : 0;
        if (f) f.close();
    }
    if (logSize >= MAX_LOG_SIZE_BYTES / 2) {
        LittleFS.remove(PATH_EVENT_LOG_OLD);
        LittleFS.rename(PATH_EVENT_LOG, PATH_EVENT_LOG_OLD);
        logSize = 0;
    }

    unsigned long sec = millis() / 1000;
    String entry = "[" + String(sec) + "s] [" + source + "] " + message;
    if (appendLine(PATH_EVENT_LOG, entry)) logSize += entry.length() + 2;   // println adds \r\n
    Serial.println(entry);
    NasLink::capture('E', 0, source.c_str(), message.c_str());
}

void StorageManager::clearLogs() {
    LittleFS.remove(PATH_EVENT_LOG_OLD);
    LittleFS.remove(PATH_EVENT_LOG);
    ensureFileExists(PATH_EVENT_LOG);
}
