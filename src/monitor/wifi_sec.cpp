#include "monitor/wifi_sec.h"
#include <WiFi.h>
#include <esp_wifi.h>
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/json_util.h"

namespace WifiSecModule {

static SystemConfig* _cfg = nullptr;
static bool     _connected = false;      // Connection state seen at the last loop
static uint32_t _connectedAt = 0;
static bool     _checkedThisLink = false;
static uint32_t _lastCheckMs = 0;
static uint32_t _code = 0;               // Last result: VALID | wps<<24 | group<<16 | pairwise<<8 | auth
static uint32_t _dismissed = 0;          // The result whose banner was closed with ✕
static const uint32_t VALID = 0x80000000UL;
static const uint32_t DAILY_MS = 86400000UL;
static const uint32_t SETTLE_MS = 5000UL; // After connecting, let the driver read a few beacons

static uint8_t authOf(uint32_t c) { return c & 0xFF; }
static uint8_t pairOf(uint32_t c) { return (c >> 8) & 0xFF; }
static uint8_t groupOf(uint32_t c) { return (c >> 16) & 0xFF; }
static bool    wpsOf(uint32_t c)  { return (c >> 24) & 1; }

// How strong the encryption is (to notice a downgrade): higher = better
static uint8_t strength(uint8_t auth) {
    switch (auth) {
        case WIFI_AUTH_OPEN:                 return 0;
        case WIFI_AUTH_WEP:                  return 1;
        case WIFI_AUTH_WPA_PSK:              return 2;
        case WIFI_AUTH_OWE:                  return 2;
        case WIFI_AUTH_WPA_WPA2_PSK:         return 3;
        case WIFI_AUTH_WPA2_PSK:             return 4;
        case WIFI_AUTH_WAPI_PSK:             return 4;
        case WIFI_AUTH_WPA2_WPA3_PSK:        return 5;
        case WIFI_AUTH_WPA_ENTERPRISE:       return 3;
        case WIFI_AUTH_WPA2_ENTERPRISE:      return 5;
        default:                             return 6;   // WPA3, WPA3-Enterprise and newer
    }
}

static bool tkip(uint32_t c) {
    uint8_t p = pairOf(c), g = groupOf(c);
    return p == WIFI_CIPHER_TYPE_TKIP || p == WIFI_CIPHER_TYPE_TKIP_CCMP || g == WIFI_CIPHER_TYPE_TKIP;
}

static const char* authName(uint8_t auth) {
    switch (auth) {
        case WIFI_AUTH_OPEN:            return "no password";
        case WIFI_AUTH_WEP:             return "WEP";
        case WIFI_AUTH_WPA_PSK:         return "WPA";
        case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
        case WIFI_AUTH_WPA2_PSK:        return "WPA2";
        case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/WPA3";
        case WIFI_AUTH_WPA3_PSK:        return "WPA3";
        case WIFI_AUTH_OWE:             return "OWE (open, encrypted)";
        case WIFI_AUTH_WAPI_PSK:        return "WAPI";
        default:                        return "Enterprise";
    }
}

// Encryption: level and a plain-language line
static AlertLevel encLevel(uint32_t c, String& line) {
    uint8_t a = authOf(c);
    String name = authName(a);
    if (a == WIFI_AUTH_OPEN) { line = "🔴 Your Wi-Fi has no password: anyone nearby can join it and see unencrypted traffic."; return LVL_DANGER; }
    if (a == WIFI_AUTH_WEP)  { line = "🔴 Your Wi-Fi uses WEP, which can be cracked in minutes: switch the router to WPA2 or WPA3."; return LVL_DANGER; }
    if (a == WIFI_AUTH_WPA_PSK) { line = "⚠️ Your Wi-Fi uses the old WPA: switch the router to WPA2 or WPA3."; return LVL_WARN; }
    if (a == WIFI_AUTH_WPA_WPA2_PSK) { line = "⚠️ Your Wi-Fi still accepts the old WPA next to WPA2: choose \"WPA2\" (or WPA2/WPA3) only in the router."; return LVL_WARN; }
    if (tkip(c)) { line = "⚠️ Your Wi-Fi (" + name + ") uses the old TKIP encryption: choose \"AES\" (CCMP) in the router."; return LVL_WARN; }
    line = "✅ Encryption: " + name + (a == WIFI_AUTH_WPA2_PSK ? " (good)" : " (very good)") + ".";
    return LVL_OK;
}

static AlertLevel wpsLevel(uint32_t c, String& line) {
    if (wpsOf(c)) {
        line = "⚠️ WPS is on: it lets devices join with a button or a short PIN, and the PIN can be guessed. Turn WPS off in the router if you don't use it.";
        return LVL_WARN;
    }
    line = "✅ WPS is off.";
    return LVL_OK;
}

static AlertLevel worstOf(uint32_t c) {
    String a, b;
    AlertLevel e = encLevel(c, a), w = wpsLevel(c, b);
    return e > w ? e : w;
}

static void check() {
    wifi_ap_record_t ap = {};
    if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK) return;   // Not connected after all: next time
    uint32_t code = VALID | ((uint32_t)(ap.wps ? 1 : 0) << 24) | ((uint32_t)(ap.group_cipher & 0xFF) << 16) |
                    ((uint32_t)(ap.pairwise_cipher & 0xFF) << 8) | (uint32_t)(ap.authmode & 0xFF);
    _code = code;
    uint32_t saved = Storage.loadUInt("wsec", 0);
    if (code == saved) return;                              // Nothing new
    Storage.saveUInt("wsec", code);

    String enc, wps;
    AlertLevel le = encLevel(code, enc), lw = wpsLevel(code, wps);
    AlertLevel level = le > lw ? le : lw;
    String ssid = TelegramQueueManager::escapeMarkdown(_cfg->wifiSsid);

    if (!(saved & VALID)) {                                 // First check: always one report
        ActivityLog.note("WIFI", level, String("Wi-Fi security: ") + authName(authOf(code)) +
                                        (wpsOf(code) ? ", WPS on" : ", WPS off"));
        String msg = String(level == LVL_OK ? "✅" : level == LVL_WARN ? "⚠️" : "🔴") + " *Your Wi-Fi security* (" + ssid + ")\n\n" +
                     enc + "\n" + wps;
        if (level == LVL_OK) msg += "\n\nEverything looks fine to me.";
        TelegramQueue.enqueue(msg, level);                  // Silent when all is fine
        return;
    }

    // Something changed since the last check
    bool weaker = strength(authOf(code)) < strength(authOf(saved)) || (tkip(code) && !tkip(saved));
    if (weaker) {
        String was = authName(authOf(saved));
        ActivityLog.alert("WIFI", "Wi-Fi security got weaker: " + was + " -> " + String(authName(authOf(code))), LVL_DANGER);
        TelegramQueue.enqueue("🔴 *Your Wi-Fi looks less protected than before*\n\n"
                              "It was " + was + ", now it is " + String(authName(authOf(code))) + ".\n" + enc + "\n\n"
                              "If you (or a router reset) changed it, set it back to WPA2 or WPA3. If nobody touched "
                              "the router, DogC may have joined a fake copy of your Wi-Fi: check the Evil Twin detector.",
                              LVL_DANGER);
        return;
    }
    if (wpsOf(code) && !wpsOf(saved)) {
        ActivityLog.alert("WIFI", "WPS is on again on your router", LVL_WARN);
        TelegramQueue.enqueue("⚠️ *WPS is on again on your router* (" + ssid + ")\n\n" + wps +
                              "\n\nA router reset or update often turns it back on.", LVL_WARN);
        return;
    }
    // Better than before (or a neutral change)
    String better;
    if (!wpsOf(code) && wpsOf(saved)) better += "✅ WPS is off now.\n";
    if (strength(authOf(code)) > strength(authOf(saved)) || (!tkip(code) && tkip(saved))) better += enc + "\n";
    if (better.length()) {
        ActivityLog.alert("WIFI", "Wi-Fi security improved", LVL_OK);
        TelegramQueue.enqueue("✅ *Your Wi-Fi security improved* (" + ssid + ")\n\n" + better, LVL_OK);
    } else {
        ActivityLog.note("WIFI", level, String("Wi-Fi security: ") + authName(authOf(code)) +
                                        (wpsOf(code) ? ", WPS on" : ", WPS off"));
    }
}

void begin(SystemConfig* cfg) {
    _cfg = cfg;
    _code = Storage.loadUInt("wsec", 0);    // Shown on the dashboard until the first check of this boot
    _dismissed = Storage.loadUInt("wsec_dis", 0);
}

void loop() {
    if (!_cfg || !_cfg->isConfigured) return;
    uint32_t now = millis();
    bool up = NetManager.isUplinkConnected();
    if (up != _connected) {                 // New connection: check it once it settled
        _connected = up;
        _connectedAt = now;
        _checkedThisLink = false;
    }
    if (!up) return;
    if (!_checkedThisLink && now - _connectedAt >= SETTLE_MS) {
        _checkedThisLink = true;
        _lastCheckMs = now;
        check();
    } else if (_checkedThisLink && now - _lastCheckMs >= DAILY_MS) {
        _lastCheckMs = now;
        check();
    }
}

void dismiss() {
    if (!(_code & VALID) || _dismissed == _code) return;
    _dismissed = _code;
    Storage.saveUInt("wsec_dis", _code);
}

void appendJson(String& out) {
    out += F(",\"ws\":{\"ok\":");
    out += (_code & VALID) ? "true" : "false";
    if (_code & VALID) {
        String enc, wps;
        AlertLevel le = encLevel(_code, enc), lw = wpsLevel(_code, wps);
        AlertLevel level = le > lw ? le : lw;
        out += F(",\"lv\":");    out += (int)level;
        out += F(",\"enc\":\""); jsonAppendEscaped(out, authName(authOf(_code)));
        out += F("\",\"wps\":"); out += wpsOf(_code) ? "true" : "false";
        // The banner: problems only, until closed (a different result shows it again)
        bool show = level != LVL_OK && _dismissed != _code;
        out += F(",\"ban\":");   out += show ? "true" : "false";
        if (show) {
            out += F(",\"txt\":\"");
            if (le != LVL_OK) { jsonAppendEscaped(out, enc); if (lw != LVL_OK) out += F("\\n"); }
            if (lw != LVL_OK) jsonAppendEscaped(out, wps);
            out += '"';
        }
    }
    out += '}';
}

}  // namespace WifiSecModule
