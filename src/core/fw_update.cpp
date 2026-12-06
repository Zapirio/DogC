#include "core/fw_update.h"
#include <WiFi.h>
#include <HTTPClient.h>
#include <NetworkClientSecure.h>
#include <Preferences.h>
#include <LittleFS.h>
#include <esp_ota_ops.h>
#include <Update.h>
#include <esp_task_wdt.h>
#include "config.h"
#include "core/activity_log.h"
#include "core/telegram_queue.h"
#include "core/json_util.h"
#include "core/network_manager.h"

namespace {
String jsonEscape(const String& s) { String o; jsonAppendEscaped(o, s); return o; }
String   latest;                       // last version on GitHub ("" = not known)
String   err;                          // last problem of a check or an install
String   result;                       // how the last install went (from the updater), shown once
bool     checkWanted = false, installWanted = false, installing = false;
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
                                  ". Install it from the dashboard: System › Update (about 2 minutes, settings stay).", LVL_OK);
        }
    }
}

// The updater into the second slot (a few seconds to half a minute), then the restart into it
void install() {
    err = "";
    if (!WiFi.isConnected()) { err = "DogC is not on a Wi-Fi with internet"; return; }
    const esp_partition_t* slot = esp_ota_get_next_update_partition(nullptr);
    const esp_partition_t* run  = esp_ota_get_running_partition();
    if (!slot || !run || run->subtype != ESP_PARTITION_SUBTYPE_APP_OTA_0) {
        err = "This board has the old memory layout: install DogC once with the web installer";
        return;
    }
    if (ESP.getFreeHeap() < 50000) { err = "Not enough free memory right now: try again in a minute"; return; }
    installing = true;
    ActivityLog.note("SYS", LVL_OK, "Update: downloading the updater...");
    String fail;
    {
        NetworkClientSecure c;
        c.useBuiltinCACertBundle();          // GitHub's certificates checked (also the file server's)
        HTTPClient h;
        h.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
        h.setTimeout(20000);
        h.setUserAgent("DogC");
        int code = h.begin(c, releaseUrl("dogc-updater-" BOARD_ID ".bin")) ? h.GET() : -1;
        int n = code == 200 ? h.getSize() : 0;
        if (code != 200) fail = code == 404 ? String("the latest release has no updater for this board")
                              : code < 0 ? "GitHub can't be reached (" + HTTPClient::errorToString(code) + ")" : "GitHub answered " + String(code);
        else if (n < 65536 || n > (int)slot->size) fail = "the updater on GitHub is not right for this board";
        else if (!Update.begin(n, U_FLASH)) fail = String("can't write it (") + Update.errorString() + ")";
        else {
            NetworkClient* st = h.getStreamPtr();
            uint8_t buf[1024];
            int got = 0;
            uint32_t last = millis();
            while (got < n && millis() - last < 30000) {
                esp_task_wdt_reset();
                int a = st->available();
                if (a <= 0) { if (!st->connected()) break; delay(2); continue; }
                int k = st->read(buf, min(a, min((int)sizeof buf, n - got)));
                if (k <= 0) continue;
                if (Update.write(buf, k) != (size_t)k) break;
                got += k;
                last = millis();
            }
            if (got < n) { fail = Update.hasError() ? String(Update.errorString()) : String("the download stopped"); Update.abort(); }
        }
        h.end();
    }
    if (fail.length()) {
        err = "Can't download the updater: " + fail + ". Try again later";
        installing = false;
        ActivityLog.note("SYS", LVL_WARN, "Update: " + err);
        return;
    }
    Preferences p;
    p.begin("dogupd", false);
    p.putBool("job", true);
    p.putString("from", DOGC_VERSION);
    p.end();
    if (!Update.end(true)) {                 // checks it whole; the next start is the updater
        p.begin("dogupd", false); p.remove("job"); p.end();
        esp_ota_set_boot_partition(run);
        err = String("The updater didn't pass the check (") + Update.errorString() + ")";
        installing = false;
        ActivityLog.note("SYS", LVL_WARN, "Update: " + err);
        return;
    }
    ActivityLog.note("SYS", LVL_OK, "Update: installing" + (latest.length() ? " DogC " + latest : String("")) + ", back in about 2 minutes");
    delay(500);                              // the log line goes out first
    LittleFS.end();
    DogNetworkManager::leaveForRestart();
    ESP.restart();
}
}  // namespace

void FwUpdate::begin() {
    Preferences p;
    p.begin("dogupd", false);
    String m = p.getString("msg", "");
    String from = p.getString("from", "");
    if (m.length()) { p.remove("msg"); p.remove("job"); p.remove("from"); }
    p.end();
    if (m == "ok") {
        result = "Updated to DogC " DOGC_VERSION + (from.length() && from != DOGC_VERSION ? " (was " + from + ")" : String(""));
        ActivityLog.note("SYS", LVL_OK, result);
        TelegramQueue.enqueue("✅ *" + result + "*", LVL_OK);
    } else if (m.startsWith("err:")) {
        result = "The update was not installed: " + m.substring(4) + ". DogC " DOGC_VERSION " is still the one running.";
        ActivityLog.note("SYS", LVL_WARN, result);
    }
}

void FwUpdate::loop() {
    if (installWanted) { installWanted = false; install(); return; }
    if (checkWanted) { checkWanted = false; check(); return; }
    if (!WiFi.isConnected()) return;
    uint32_t now = millis();
    if (!lastCheckAt ? now > FIRST_CHECK_MS : now - lastCheckAt > CHECK_EVERY_MS) check();
}

String FwUpdate::newVersion() { return newer() ? latest : String(""); }

void FwUpdate::checkSoon() { checkWanted = true; }

bool FwUpdate::installSoon(String& why) {
    if (installing || installWanted) { why = "Already installing"; return false; }
    if (!WiFi.isConnected()) { why = "DogC is not on a Wi-Fi with internet"; return false; }
    installWanted = true;
    return true;
}

String FwUpdate::stateJson() {
    String j = "{\"ver\":\"" DOGC_VERSION "\",\"board\":\"" BOARD_ID "\",\"repo\":\"" UPDATE_REPO "\",\"latest\":\"";
    j += jsonEscape(latest) + "\",\"newer\":" + (newer() ? "1" : "0");
    j += ",\"checking\":" + String(checkWanted ? 1 : 0);
    j += ",\"installing\":" + String(installing || installWanted ? 1 : 0);
    j += ",\"checkedAgo\":" + String(lastCheckAt ? (long)((millis() - lastCheckAt) / 1000) : -1L);
    j += ",\"err\":\"" + jsonEscape(err) + "\",\"result\":\"" + jsonEscape(result) + "\"}";
    return j;
}
