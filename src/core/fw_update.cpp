#include "core/fw_update.h"
#include <WiFi.h>
#include <HTTPClient.h>
#include <NetworkClientSecure.h>
#include <Preferences.h>
#include "config.h"
#include "core/activity_log.h"
#include "core/telegram_queue.h"
#include "core/json_util.h"

namespace {
String jsonEscape(const String& s) { String o; jsonAppendEscaped(o, s); return o; }
String   latest;                       // last version on GitHub ("" = not known)
String   err;                          // last problem of a check
bool     checkWanted = false;
uint32_t lastCheckAt = 0;              // 0 = never
const uint32_t FIRST_CHECK_MS = 600000UL, CHECK_EVERY_MS = 86400000UL;

// "1.2.10" > "1.2.9"
int cmpVer(const String& a, const String& b) {
    int i = 0, j = 0;
    while (i < (int)a.length() || j < (int)b.length()) {
        long x = 0, y = 0;
        while (i < (int)a.length() && a[i] != '.') x = x * 10 + (isDigit(a[i]) ? a[i] - '0' : 0), i++;
        while (j < (int)b.length() && b[j] != '.') y = y * 10 + (isDigit(b[j]) ? b[j] - '0' : 0), j++;
        if (x != y) return x < y ? -1 : 1;
        i++; j++;
    }
    return 0;
}
bool newer() { return latest.length() && cmpVer(latest, DOGC_VERSION) > 0; }
String releaseUrl(const char* file) {
    return String("https://github.com/") + UPDATE_REPO + "/releases/latest/download/" + file;
}

void check() {
    lastCheckAt = millis() | 1;
    err = "";
    if (!WiFi.isConnected()) { err = "DogC is not on a Wi-Fi with internet"; return; }
    NetworkClientSecure c;
    c.useBuiltinCACertBundle();              // GitHub's certificate checked
    HTTPClient h;
    h.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    h.setTimeout(10000);
    h.setUserAgent("DogC");
    if (!h.begin(c, releaseUrl("version.txt"))) { err = "GitHub can't be reached"; return; }
    int code = h.GET();
    String v = code == 200 ? h.getString() : String("");
    h.end();
    v.trim();
    if (code == 404) { err = "No version published yet"; return; }
    if (code != 200) { err = code < 0 ? "GitHub can't be reached (" + HTTPClient::errorToString(code) + ")" : "GitHub answered " + String(code); return; }
    if (v.length() < 3 || v.length() > 16 || !isDigit(v[0])) { err = "GitHub's answer is not a version"; return; }
    bool was = newer();
    String before = latest;
    latest = v;
    if (newer() && (!was || before != latest)) {
        Preferences p;                       // told once per version, also across restarts
        p.begin("dogupd", false);
        bool told = p.getString("told", "") == latest;
        if (!told) p.putString("told", latest);
        p.end();
        if (!told) {
            ActivityLog.note("SYS", LVL_OK, "DogC " + latest + " is out (this is " DOGC_VERSION "): System › Update");
            TelegramQueue.enqueue("🆕 *DogC " + latest + " is out*\nThis one is " DOGC_VERSION
                                  ". Install it with the USB cable from https://zapirio.github.io/DogC/ (a minute, settings stay).", LVL_OK);
        }
    }
}

}  // namespace

void FwUpdate::loop() {
    if (checkWanted) { checkWanted = false; check(); return; }
    if (!WiFi.isConnected()) return;
    uint32_t now = millis();
    if (!lastCheckAt ? now > FIRST_CHECK_MS : now - lastCheckAt > CHECK_EVERY_MS) check();
}

String FwUpdate::newVersion() { return newer() ? latest : String(""); }

void FwUpdate::checkSoon() { checkWanted = true; }

String FwUpdate::stateJson() {
    String j = "{\"ver\":\"" DOGC_VERSION "\",\"board\":\"" BOARD_ID "\",\"repo\":\"" UPDATE_REPO "\",\"latest\":\"";
    j += jsonEscape(latest) + "\",\"newer\":" + (newer() ? "1" : "0");
    j += ",\"checking\":" + String(checkWanted ? 1 : 0);
    j += ",\"checkedAgo\":" + String(lastCheckAt ? (long)((millis() - lastCheckAt) / 1000) : -1L);
    j += ",\"err\":\"" + jsonEscape(err) + "\"}";
    return j;
}
