#include "core/web_ui.h"
#include "core/activity_log.h"
#include "core/json_util.h"
#include "security/port_scanner.h"
#include "security/arp_scanner.h"
#include "monitor/link_checker.h"
#include "monitor/bitcoin_watch.h"
#include "monitor/decoy_services.h"
#include "monitor/decoy_login.h"
#include "monitor/router_health.h"
#include "monitor/net_guard.h"
#include "monitor/checkin.h"
#include "monitor/wifi_sec.h"
#include "monitor/upnp_watch.h"
#include "monitor/lan_watch.h"
#include "monitor/dhcp_watch.h"
#include "core/mem_guard.h"
#include "monitor/ble_radar.h"
#include "core/timing.h"
#include "core/cpu_load.h"
#include "core/nas_link.h"
#include "core/fw_update.h"
#include "core/web_pages.h"     // The pages (web/*.html), gzipped by tools/build_web.py


WebUIManager WebUI;

// ============================================================================
// PAGINA 1: WIZARD PASSO 1 (IDENTITÀ + CONFERMA PASSWORD) & PASSO 2 (WI-FI CASA)
// ============================================================================


// ============================================================================
// PAGE 3: OPERATIONAL DASHBOARD
// Lean on purpose: one status poll every 5s (header + activity + alerts),
// sections open one at a time and load their data only when opened.
// ============================================================================

// ============================================================================
// ACCESS CONTROL
// ============================================================================
bool WebUIManager::isAuthenticated() {
    if (_sessionToken.length() == 0) return false;
    if (!_server.hasHeader("Cookie")) return false;
    String cookie = _server.header("Cookie");
    // The exact cookie value: "cd_session=<token>" followed by ';' or the end
    String want = "cd_session=" + _sessionToken;
    for (int p = cookie.indexOf(want); p >= 0; p = cookie.indexOf(want, p + 1)) {
        bool startOk = p == 0 || cookie[p - 1] == ' ' || cookie[p - 1] == ';';
        int end = p + want.length();
        bool endOk = end == (int)cookie.length() || cookie[end] == ';';
        if (startOk && endOk) return true;
    }
    return false;
}

// 128 random bits from the hardware generator, as 32 hex characters
String WebUIManager::newSessionToken() {
    char t[33];
    snprintf(t, sizeof(t), "%08lx%08lx%08lx%08lx", (unsigned long)esp_random(), (unsigned long)esp_random(),
             (unsigned long)esp_random(), (unsigned long)esp_random());
    return String(t);
}

void WebUIManager::sendSessionCookie() {
    _server.sendHeader("Set-Cookie", "cd_session=" + _sessionToken + "; Path=/; Max-Age=2592000; HttpOnly; SameSite=Strict");
}

WebUIManager::LoginGuard& WebUIManager::guardFor(uint32_t ip) {
    uint8_t slot = 0;
    for (uint8_t i = 0; i < LOGIN_GUARDS; i++) {
        if (_guards[i].ip == ip) return _guards[i];
        if (_guards[i].lastAt < _guards[slot].lastAt) slot = i;   // Else reuse the oldest one
    }
    _guards[slot] = LoginGuard{ip, 0, 0, 0, 0};
    return _guards[slot];
}

bool WebUIManager::requireAuth() {
    if (isAuthenticated()) return true;
    _server.send(401, "text/plain", "Unauthorized");
    return false;
}

bool WebUIManager::requireSetupMode() {
    if (!_cfg->isConfigured) return true;
    _server.send(403, "text/plain", "Device already configured");
    return false;
}

#define LOGIN_MAX_FAILURES  5
#define LOGIN_LOCKOUT_MS    60000UL

void WebUIManager::handleLogin() {
    IPAddress from = _server.client().remoteIP();
    LoginGuard& g = guardFor((uint32_t)from);
    uint32_t now = millis();
    g.lastAt = now | 1;
    if (g.lockedAt) {
        if (now - g.lockedAt < LOGIN_LOCKOUT_MS) {   // Only this device is locked out
            _server.sendHeader("Location", "/?err=2");
            _server.send(303, "text/plain", "");
            return;
        }
        g.lockedAt = 0;
    }

    String pass = _server.arg("password");
    pass.trim();

    if (pass == _cfg->apPass) {
        g.fails = 0;
        if (_sessionToken.length() == 0) _sessionToken = newSessionToken();
        sendSessionCookie();
        _server.sendHeader("Location", "/");
        _server.send(303, "text/plain", "");
    } else {
        if (++g.fails >= LOGIN_MAX_FAILURES) {
            g.fails    = 0;
            g.lockedAt = now | 1;
            // One alert per device every 10 min: a guesser can't flood Telegram
            if (!g.alertAt || now - g.alertAt > 600000UL) {
                g.alertAt = now | 1;
                ActivityLog.alert("WEB", "5 wrong dashboard passwords from " + from.toString() + ", that device is locked out for 1 minute", LVL_DANGER);
                TelegramQueue.enqueue("🔴 *5 wrong dashboard passwords!*\nFrom " + from.toString() +
                                      ": someone may be trying to guess it. That device is locked out for 1 minute "
                                      "(your other devices can still log in).", LVL_DANGER);
            }
        }
        _server.sendHeader("Location", "/?err=1");
        _server.send(303, "text/plain", "");
    }
}

// ============================================================================
// HTTP SERVER & ROUTES
// ============================================================================
void WebUIManager::begin(SystemConfig* cfg) {
    _cfg = cfg;

    // Cookie header is needed for the session check
    const char* headerkeys[] = {"Cookie"};
    _server.collectHeaders(headerkeys, 1);

    // The browser's icons (web/*.png, in web_pages.h): no login, the login page shows them too; kept a week
    _server.on("/favicon.ico", HTTP_GET, [this]() {
        _server.sendHeader("Cache-Control", "max-age=604800");
        _server.send_P(200, "image/x-icon", (PGM_P)ICON_FAVICON, ICON_FAVICON_LEN);
    });
    for (const char* p : {"/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"})   // iPhone home screen
        _server.on(p, HTTP_GET, [this]() {
            _server.sendHeader("Cache-Control", "max-age=604800");
            _server.send_P(200, "image/png", (PGM_P)ICON_APPLE, ICON_APPLE_LEN);
        });

    // Login & home
    _server.on("/",          HTTP_GET,  [this]() { handleRoot(); });
    _server.on("/api/login", HTTP_POST, [this]() { handleLogin(); });
    _server.on("/api/login", HTTP_GET,  [this]() {
        _server.sendHeader("Location", "/");
        _server.send(302, "text/plain", "");
    });

    // Initial setup (only while unconfigured)
    _server.on("/save-net",      HTTP_POST, [this]() { handleSaveNetworkStep(); });
    _server.on("/api/setup/test", HTTP_GET, [this]() { handleSetupTest(); });
    _server.on("/api/wifi/scan", HTTP_GET,  [this]() { handleWifiScan(); });
    _server.on("/api/wifi/set",  HTTP_POST, [this]() { handleWifiSet(); });
    _server.on("/api/reboot",    HTTP_ANY,  [this]() {
        // Right after the setup DogC counts as set up but nobody is logged in yet: a restart
        // already planned may be brought forward without the login (the setup's button)
        if (_cfg->isConfigured && !_rebootAtMs && !requireAuth()) return;
        _server.send(200, "text/plain", "Rebooting");
        _rebootAtMs = millis() + 500;
    });

    // Captive portal probes
    _server.on("/generate_204",        HTTP_GET, [this]() { handleCaptiveRedirect(); });
    _server.on("/hotspot-detect.html", HTTP_GET, [this]() { handleCaptiveRedirect(); });
    _server.on("/connecttest.txt",     HTTP_GET, [this]() { handleCaptiveRedirect(); });

    // Telegram pairing
    _server.on("/api/tg/start", HTTP_POST, [this]() { handleStartTgPairing(); });
    _server.on("/api/tg/poll",  HTTP_GET,  [this]() { handlePollTgPairing(); });

    // Dashboard (all require login)
    _server.on("/api/status",        HTTP_GET,  [this]() { handleApiStatus(); });
    _server.on("/api/report",        HTTP_GET,  [this]() { handleGetReport(); });
    _server.on("/api/modules",       HTTP_POST, [this]() { handleSaveModules(); });
    _server.on("/api/wl/add",        HTTP_POST, [this]() { handleAddWhitelist(); });
    _server.on("/api/wl/del",        HTTP_POST, [this]() { handleDelWhitelist(); });
    _server.on("/api/wl/trust-all",  HTTP_POST, [this]() { handleTrustAll(); });
    _server.on("/api/factory-reset", HTTP_POST, [this]() { handleFactoryReset(); });
    _server.on("/api/alerts/clear",  HTTP_POST, [this]() {
        if (!requireAuth()) return;
        ActivityLog.clearAlerts();
        _server.send(200, "text/plain", "OK");
    });

    _server.on("/api/links/add",     HTTP_POST, [this]() { handleAddLink(); });
    _server.on("/api/links/del",     HTTP_POST, [this]() { handleDelLink(); });
    _server.on("/api/btc/add",       HTTP_POST, [this]() { handleAddBtc(); });
    _server.on("/api/btc/del",       HTTP_POST, [this]() { handleDelBtc(); });
    _server.on("/api/btc/source",    HTTP_POST, [this]() { handleBtcSource(); });
    _server.on("/api/btc/test",      HTTP_POST, [this]() { handleBtcTest(); });
    _server.on("/api/ble/trust",     HTTP_POST, [this]() { handleBleTrust(); });
    _server.on("/api/ble/untrust",   HTTP_POST, [this]() { handleBleUntrust(); });
    _server.on("/api/ble/forget",    HTTP_POST, [this]() { handleBleForget(); });
    _server.on("/api/ble/settings",  HTTP_POST, [this]() { handleBleSettings(); });
    _server.on("/api/timing",        HTTP_GET,  [this]() {
        if (!requireAuth()) return;
        _server.sendHeader("Cache-Control", "no-store");
        _server.send(200, "application/json", Timing::json());
    });
    _server.on("/api/timing",        HTTP_POST, [this]() { handleTiming(); });
    _server.on("/api/identity",      HTTP_POST, [this]() { handleIdentity(); });
    _server.on("/api/fw/state",      HTTP_GET,  [this]() {
        if (!requireAuth()) return;
        _server.sendHeader("Cache-Control", "no-store");
        _server.send(200, "application/json", FwUpdate::stateJson());
    });
    _server.on("/api/fw/check",      HTTP_POST, [this]() {
        if (!requireAuth()) return;
        FwUpdate::checkSoon();
        _server.send(200, "text/plain", "OK");
    });
    // The scans' buttons. k: listen (listening to the network), arp (asking all the addresses),
    // ports (60 common router ports), deep (all the other router ports), upnp (online ports).
    // a: start, pause (listen, deep: keeps the progress), stop, restart (deep: from port 1)
    _server.on("/api/scan",          HTTP_POST, [this]() {
        if (!requireAuth()) return;
        String k = _server.arg("k"), a = _server.arg("a");
        bool start = a == "start", halt = a == "stop" || a == "pause";
        if (k == "listen" && (start || halt)) {
            _cfg->arpEnabled = start;
            Storage.saveModuleFlags(*_cfg);
            ActivityLog.add("ARP", true, start ? "Listening to the network" : "Listening paused");
        } else if (k == "arp" && start)  Scheduler.requestArpNow();
        else if (k == "arp" && halt)     Scheduler.stop(SystemState::TASK_ARP_SCAN);
        else if (k == "ports" && start)  Scheduler.requestPortsNow();
        else if (k == "ports" && halt)   Scheduler.stop(SystemState::TASK_PORT_SCAN);
        else if (k == "upnp" && start)   UpnpWatchModule::runNow();
        else if (k == "lanp" && start) {
            if (!ArpScannerModule::getDeviceCount()) { _server.send(400, "text/plain", "DogC doesn't know your devices yet: wait for Network Devices to list them (or start its check)."); return; }
            LanWatchModule::runNow();
        }
        else if (k == "lanp" && halt) {
            LanWatchModule::cancelRunNow();
            Scheduler.stop(SystemState::TASK_LAN_PORTS);
        }
        else if (k == "upnp" && halt) {
            UpnpWatchModule::cancelRunNow();
            Scheduler.stop(SystemState::TASK_UPNP_CHECK);
        } else if (k == "deep" && (start || halt || a == "restart")) {
            if (a == "restart") PortScannerModule::deepRestart();
            _cfg->deepScanEnabled = !halt;
            PortScannerModule::setDeepEnabled(!halt);
            Storage.saveModuleFlags(*_cfg);
        } else { _server.send(400, "text/plain", "Unknown command"); return; }
        _server.send(200, "text/plain", "OK");
    });
    _server.on("/api/dhcp/probe",    HTTP_POST, [this]() {
        if (!requireAuth()) return;
        String err;
        if (!DhcpWatchModule::startProbe(err)) { _server.send(400, "text/plain", err); return; }
        _server.send(200, "text/plain", "OK");
    });
    _server.on("/api/upnp/dismiss",  HTTP_POST, [this]() {
        if (!requireAuth()) return;
        UpnpWatchModule::dismiss();
        _server.send(200, "text/plain", "OK");
    });
    _server.on("/api/wsec/dismiss",  HTTP_POST, [this]() {
        if (!requireAuth()) return;
        WifiSecModule::dismiss();
        _server.send(200, "text/plain", "OK");
    });
    _server.on("/api/nas",           HTTP_POST, [this]() {
        if (!requireAuth()) return;
        String op = _server.arg("op");
        if (op == "on") {
            NasLink::setEnabled(_server.arg("v") == "1");
        } else if (op == "pair") {
            String err;
            if (!NasLink::startPairing(_server.arg("pin"), err)) { _server.send(400, "text/plain", err); return; }
        } else if (op == "unpair") {
            NasLink::unpair();
        } else if (op == "backup") {
            NasLink::backupNow();
        } else if (op == "restore") {
            String err;
            if (!NasLink::restoreNow(err)) { _server.send(400, "text/plain", err); return; }
        } else if (op == "keep") {
            NasLink::keepLocal();
        } else if (op == "cmd") {
            NasLink::setCommands(_server.arg("v") == "1");
        } else if (op == "stats") {
            NasLink::setStats(_server.arg("v") == "1");
        } else {
            _server.send(400, "text/plain", "Unknown request");
            return;
        }
        _server.send(200, "text/plain", "OK");
    });

    _server.onNotFound([this]() {
        if (!_cfg->isConfigured || NetManager.fromHotspot(_server.client().remoteIP())) {
            handleCaptiveRedirect();
        } else {
            _server.send(404, "text/plain", "Not Found");
        }
    });

    _server.begin();
    Serial.println(F("[WEB] HTTP Server started on port 80"));
}

void WebUIManager::loop() {
    _server.handleClient();
    setupTestStep();
    if (_rebootAtMs > 0 && millis() >= _rebootAtMs) {
        _rebootAtMs = 0;
        LittleFS.end();
        Serial.println(F("[SYS] Executing scheduled reboot..."));
        Serial.flush();
        DogNetworkManager::leaveForRestart();
        ESP.restart();
    }
}

// The pages are stored gzipped (a quarter of the size): the browser unpacks them
void WebUIManager::sendPage(const uint8_t* gz, size_t len) {
    _server.sendHeader("Content-Encoding", "gzip");
    _server.send_P(200, "text/html", (PGM_P)gz, len);
}

void WebUIManager::handleRoot() {
    // The page lives in the firmware: after an update the browser must not show its old copy
    _server.sendHeader("Cache-Control", "no-cache");
    if (!_cfg->isConfigured) { sendPage(PAGE_SETUP, PAGE_SETUP_LEN); return; }
    if (!isAuthenticated())  { sendPage(PAGE_LOGIN, PAGE_LOGIN_LEN); return; }
    sendPage(PAGE_DASHBOARD, PAGE_DASHBOARD_LEN);
}

void WebUIManager::handleCaptiveRedirect() {
    _server.sendHeader("Location", "http://" + WiFi.softAPIP().toString() + "/", true);
    _server.send(302, "text/plain", "");
}

// ============================================================================
// SETUP WIZARD
// ============================================================================
void WebUIManager::handleWifiScan() {
    if (_cfg->isConfigured) {                 // Changing the Wi-Fi from the dashboard
        if (!requireAuth()) return;
    } else {
        WiFi.mode(WIFI_AP_STA);               // Setup: the hotspot stays, the scan needs the STA side
    }
    // Synchronous scan of 2.4 GHz networks (hidden excluded)
    int n = WiFi.scanNetworks(false, false);
    if (n < 0 && !NetManager.isUplinkConnected()) {   // Busy trying the old Wi-Fi: stop that try, scan
        WiFi.disconnect();
        delay(100);
        n = WiFi.scanNetworks(false, false);
    }
    String json = "[";
    bool first = true;

    for (int i = 0; i < n; i++) {
        String ssid = WiFi.SSID(i);
        ssid.trim();
        if (ssid.length() == 0) continue;

        String escaped;
        jsonAppendEscaped(escaped, ssid);

        // Skip duplicates (repeaters/mesh nodes with the same name)
        if (json.indexOf("\"ssid\":\"" + escaped + "\"") != -1) continue;

        if (!first) json += ",";
        json += "{\"ssid\":\"" + escaped + "\",\"rssi\":" + String(WiFi.RSSI(i)) + "}";
        first = false;
    }
    json += "]";
    WiFi.scanDelete(); // Free the scan results right away

    _server.send(200, "application/json", json);
}

// The setup tries the home Wi-Fi before saving it (the hotspot stays on meanwhile): a wrong
// password is found at once, not after DogC has vanished from the hotspot, and the page can
// show DogC's address on the home Wi-Fi. Without Telegram and with ".local" not working on
// many phones, that address is the only way back to the dashboard.
static String   s_pDog, s_pAp, s_pSsid, s_pPass;   // The settings being tried
static uint32_t s_testAt = 0;                       // Trying since (0 = not trying)
static String   s_testIp, s_testWhy;                // The outcome, kept for the page until the restart
static uint8_t  s_testSt = 0;                       // 0 idle, 1 trying, 2 works (saved), 3 failed
static const uint32_t SETUP_TEST_MS = 30000UL;

void WebUIManager::handleSaveNetworkStep() {
    if (!requireSetupMode()) return;

    String dogName  = _server.arg("dog_name");
    String apPass   = _server.arg("ap_pass");
    String wifiSsid = _server.arg("wifi_ssid");
    String wifiPass = _server.arg("wifi_pass");
    bool   force    = _server.arg("force") == "1";   // "Save anyway": not reachable from here

    dogName.trim();
    wifiSsid.trim();

    Serial.printf("[SETUP] Received -> Dog: '%s' | PassLen: %d | SSID: '%s'%s\n",
                  dogName.c_str(), apPass.length(), wifiSsid.c_str(), force ? " (save anyway)" : "");

    if (dogName.length() == 0 || apPass.length() < 8 || wifiSsid.length() == 0) {
        _server.send(400, "text/plain", "Missing required fields");
        return;
    }
    if (wifiPass.length() > 0 && wifiPass.length() < 8) {
        _server.send(400, "text/plain", "A Wi-Fi password has at least 8 characters.");
        return;
    }

    if (force) {
        s_testAt = 0; s_testSt = 0;
        WiFi.disconnect();
        finishSetup(dogName, apPass, wifiSsid, wifiPass, false);
        _server.send(200, "text/plain", "OK");
        return;
    }

    s_pDog = dogName; s_pAp = apPass; s_pSsid = wifiSsid; s_pPass = wifiPass;
    s_testSt = 1; s_testIp = ""; s_testWhy = "";
    WiFi.mode(WIFI_AP_STA);
    WiFi.disconnect();
    delay(50);
    WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
    s_testAt = millis() | 1;
    _server.send(200, "text/plain", "TESTING");
}

// The outcome is decided here, from loop(): the phone may be off the hotspot for a few
// seconds right then (the hotspot moves to the home Wi-Fi's channel), and DogC must save
// the settings anyway. The page only reads it.
void WebUIManager::setupTestStep() {
    if (s_testSt != 1) return;
    if (WiFi.status() == WL_CONNECTED) {
        s_testIp = WiFi.localIP().toString();
        s_testSt = 2;
        Serial.printf("[SETUP] Home Wi-Fi works: %s\n", s_testIp.c_str());
        finishSetup(s_pDog, s_pAp, s_pSsid, s_pPass, true);
    } else if (millis() - s_testAt > SETUP_TEST_MS) {
        WiFi.disconnect();
        s_testWhy = NetManager.whyNot();
        if (!s_testWhy.length()) s_testWhy = "no answer from it";
        s_testSt = 3;
        Serial.printf("[SETUP] Home Wi-Fi failed: %s\n", s_testWhy.c_str());
    }
}

// Polled by the setup page: {"st":"wait"} / {"st":"ok","ip":...} / {"st":"fail","why":...}
void WebUIManager::handleSetupTest() {
    String j;
    if (s_testSt == 2) {                      // (DogC counts as set up already: no setup-mode check)
        j = "{\"st\":\"ok\",\"ip\":\"" + s_testIp + "\"}";
    } else if (!requireSetupMode()) {
        return;
    } else if (s_testSt == 3) {
        j = "{\"st\":\"fail\",\"why\":\"";
        jsonAppendEscaped(j, s_testWhy);
        j += "\"}";
    } else {
        j = s_testSt == 1 ? F("{\"st\":\"wait\"}") : F("{\"st\":\"idle\"}");
    }
    _server.send(200, "application/json", j);
}

void WebUIManager::finishSetup(const String& dogName, const String& apPass, const String& wifiSsid,
                               const String& wifiPass, bool tested) {
    // 1. Persist to NVS
    Storage.saveNetworkStep(dogName, apPass, wifiSsid, wifiPass);
    Storage.saveUInt("wifi_ok", tested ? 1 : 0);   // Tested: the rescue hotspot may use this password
    _cfg->isConfigured = true;

    Storage.logEvent("SETUP", "Step 1 & 2 saved for " + dogName);
    Serial.println(F("[SETUP] NVS Save OK! Scheduling reboot..."));

    // 2. Reboot from loop(), after the page has read the answer (the phone may need a few
    //    seconds to come back to the hotspot after it moved channel)
    _rebootAtMs = millis() + (tested ? 15000 : 1500);
}

// ============================================================================
// TELEGRAM PAIRING
// ============================================================================
void WebUIManager::handleStartTgPairing() {
    if (!requireAuth()) return;

    if (!NetManager.isUplinkConnected()) {
        _server.send(200, "application/json",
                     "{\"err\":\"Home Wi-Fi is not connected yet. Wait a few seconds and try again.\"}");
        return;
    }

    String token = _server.arg("token");
    token.trim();

    // Check the token right away, so a typo is caught now instead of after a long wait
    String botName;
    int code = TelegramQueue.checkBot(token, botName);
    if (code == 401 || code == 404) {
        _server.send(200, "application/json",
                     "{\"err\":\"This token isn't valid. Copy it again from @BotFather (the whole line, numbers:letters).\"}");
        return;
    }
    if (code != 200) {
        _server.send(200, "application/json",
                     "{\"err\":\"Can't reach Telegram right now. Check that your internet works and try again.\"}");
        return;
    }

    _pendingTgToken = token;
    _pendingBotName = botName;
    uint32_t rnd = (esp_random() % 900000UL) + 100000UL;   // Random 6-digit pairing code
    _pairingCode = String(rnd);

    String json = F("{\"code\":\"");
    json += _pairingCode;
    json += F("\",\"bot\":\"");
    jsonAppendEscaped(json, botName);
    json += F("\"}");
    _server.send(200, "application/json", json);
}

void WebUIManager::handlePollTgPairing() {
    if (!requireAuth()) return;

    if (_pendingTgToken.length() == 0 || _pairingCode.length() == 0) {
        _server.send(200, "application/json", "{\"paired\":false}");
        return;
    }

    String detectedChatId = "";
    int r = TelegramQueue.checkPairingMessage(_pendingTgToken, _pairingCode, detectedChatId);

    if (r == -409 || r == -401) {
        _pendingTgToken = "";
        _pairingCode    = "";
        _server.send(200, "application/json", r == -409
            ? "{\"paired\":false,\"err\":\"This bot is connected to another service (a webhook), so DogC can't read its messages. Create a new bot with @BotFather and use that one.\"}"
            : "{\"paired\":false,\"err\":\"Telegram doesn't accept this token anymore. Copy a fresh one from @BotFather.\"}");
        return;
    }
    if (r != 1) {   // Not yet (or a temporary network hiccup): the page keeps asking
        _server.send(200, "application/json", "{\"paired\":false}");
        return;
    }

    Storage.saveTelegramStep(_pendingTgToken, detectedChatId);
    _cfg->tgPaired   = true;
    _cfg->tgBotToken = _pendingTgToken;
    _cfg->tgChatId   = detectedChatId;

    TelegramQueue.setCredentials(_pendingTgToken, detectedChatId);
    // The daily "still guarding" message is the safety net of Telegram: on from now on
    // (the user can turn it off in the Telegram section)
    _cfg->checkinEnabled = true;
    Storage.saveModuleFlags(*_cfg);
    TelegramQueue.enqueueWelcomeRecovery(*_cfg);
    Storage.logEvent("SETUP", "Telegram paired (ChatID: " + detectedChatId + ")");
    ActivityLog.add("TG", true, "Paired with " + (_pendingBotName.length() ? _pendingBotName : String("your bot")));

    // Send a first "everything OK / what to check" report right after pairing
    Storage.setFirstReportPending(true);
    if (ArpScannerModule::getLastScanSec()) PortScannerModule::sendFirstReport();   // Otherwise after the first look at the network

    String json = F("{\"paired\":true,\"bot\":\"");
    jsonAppendEscaped(json, _pendingBotName);
    json += F("\"}");
    _pendingTgToken = "";
    _pairingCode    = "";
    _server.send(200, "application/json", json);
}

// ============================================================================
// DASHBOARD API
// ============================================================================
void WebUIManager::handleApiStatus() {
    if (!requireAuth()) return;

    bool tgReady = _cfg->tgBotToken.length() > 0 && _cfg->tgChatId.length() > 0;

    String json;
    json.reserve(3900);
    // The browser tells us its time zone (minutes east of UTC): no setting needed
    if (_server.hasArg("tz")) TelegramQueue.setTimezoneOffset(_server.arg("tz").toInt());

    json += F("{\"name\":\"");
    jsonAppendEscaped(json, _cfg->dogName);
    json += F("\",\"epoch\":");
    json += TelegramQueueManager::clockSynced() ? (uint32_t)time(nullptr) : 0u;
    json += F(",\"tgQ\":");
    json += TelegramQueue.pendingCount();
    json += F(",\"tgCert\":");
    json += TelegramQueue.certProblem() ? "true" : "false";
    json += F(",\"checkin\":");
    json += _cfg->checkinEnabled ? "true" : "false";
    json += F(",\"state\":\"");
    json += Scheduler.getStateName();
    json += F("\",\"uplink\":");
    json += NetManager.isUplinkConnected() ? "true" : "false";
    json += F(",\"ip\":\"");
    json += NetManager.getLocalIP();
    json += F("\",\"heap\":");
    json += ESP.getFreeHeap();
    json += F(",\"cpu\":");
    json += CpuLoad::percent();
    json += F(",\"heapTotal\":");
    json += ESP.getHeapSize();
    json += F(",\"gw\":\"");
    json += WiFi.gatewayIP().toString();
    json += '"';
    json += F(",\"host\":\""); jsonAppendEscaped(json, NetManager.localName()); json += '"';
    json += F(",\"ssid\":\""); jsonAppendEscaped(json, NetManager.targetSsid()); json += '"';
    json += F(",\"fwNew\":\""); jsonAppendEscaped(json, FwUpdate::newVersion()); json += '"';
    json += F(",\"rescue\":"); json += NetManager.rescueActive() ? "true" : "false";
    json += F(",\"noNet\":"); json += NetManager.noInternet() ? "true" : "false";
    json += F(",\"gwOff\":"); json += NetManager.routerCutOff() ? "true" : "false";
    json += F(",\"rsSsid\":\""); jsonAppendEscaped(json, NetManager.rescueSsid()); json += '"';
    json += F(",\"why\":\""); jsonAppendEscaped(json, NetManager.isUplinkConnected() ? String("") : NetManager.whyNot()); json += '"';
    // Scheduler health (shown in System)
    json += F(",\"blk\":");
    json += largestFreeBlock();
    json += F(",\"stepMax\":");
    json += Scheduler.getLongestStepMs();
    json += F(",\"stopped\":");
    json += Scheduler.getStoppedTasks();
    json += F(",\"runs\":");
    json += Scheduler.getTasksRun();
    static const uint32_t crashCount = Storage.loadUInt("crash_cnt", 0);   // Read once (updated at boot)
    json += F(",\"crash\":");
    json += crashCount;
    json += F(",\"boot\":\"");
    jsonAppendEscaped(json, CheckinModule::getBootReason());
    json += F("\",\"bootLv\":");
    json += (int)CheckinModule::getBootLevel();
    json += F(",\"minHeap\":");
    json += Scheduler.getMinFreeHeapEver();
    json += F(",\"up\":");
    json += (uint32_t)(millis() / 1000);
    json += F(",\"tg\":");
    json += tgReady ? "true" : "false";
    json += F(",\"arp\":");
    json += _cfg->arpEnabled ? "true" : "false";
    json += F(",\"arpNow\":");                       // "Start" waiting for its turn
    json += Scheduler.arpNowPending() ? "true" : "false";
    json += F(",\"arpAsking\":");                    // Asking the devices now (not only listening)
    json += ArpScannerModule::isAsking() ? "true" : "false";
    json += F(",\"upnpNow\":");
    json += UpnpWatchModule::runNowPending() ? "true" : "false";
    json += F(",\"portsNow\":");
    json += Scheduler.portsNowPending() ? "true" : "false";
    json += F(",\"arpAsk\":");                       // Last check that asked the devices (s since start, 0 = none)
    json += ArpScannerModule::getLastAskedSec();
    json += F(",\"arpAt\":");
    json += ArpScannerModule::getLastScanSec();
    json += F(",\"portAt\":");
    json += PortScannerModule::getLastScanSec();

    // Task currently running (scans run in steps, so the dashboard can show live progress)
    json += F(",\"task\":\"");
    int prog = -1;
    uint32_t eta = 0;   // Slow checks (paced on purpose): seconds left, shown instead of a crawling %
    switch (Scheduler.getState()) {
        case SystemState::TASK_ARP_SCAN:
            json += "arp";
            prog = ArpScannerModule::getProgressPercent();
            eta  = ArpScannerModule::getEtaSec();
            break;
        case SystemState::TASK_PORT_SCAN:
            json += "ports";
            prog = PortScannerModule::getFastProgressPercent();
            eta  = PortScannerModule::getFastEtaSec();
            break;
        case SystemState::TASK_LINK_CHECK:
            json += "links";
            prog = LinkCheckerModule::getProgressPercent();
            break;
        case SystemState::TASK_CRYPTO_CHECK:
            json += "btc";
            prog = BitcoinWatchModule::getProgressPercent();
            break;
        case SystemState::TASK_BLE_SCAN:
            json += "ble";
            prog = BleRadarModule::getProgressPercent();
            break;
        case SystemState::TASK_UPNP_CHECK:
            json += "upnp";
            break;
        case SystemState::TASK_LAN_PORTS:
            json += "lanp";
            prog = LanWatchModule::progress();
            eta  = LanWatchModule::etaSec();
            break;
        default:
            break;
    }
    json += F("\",\"prog\":");
    json += prog;
    json += F(",\"eta\":");
    json += eta;

    // Flash storage usage (cached, refreshed every 30 s)
    if (_fsCheckedMs == 0 || millis() - _fsCheckedMs > 30000UL) {
        _fsCheckedMs = millis();
        _fsUsed  = LittleFS.usedBytes();
        _fsTotal = LittleFS.totalBytes();
    }
    json += F(",\"fsUsed\":");
    json += _fsUsed;
    json += F(",\"fsTotal\":");
    json += _fsTotal;

    // Monitoring modules (short summaries; details are loaded per section)
    auto b = [&json](const __FlashStringHelper* key, bool v) { json += key; json += v ? "true" : "false"; };
    b(F(",\"links\":"), _cfg->linksEnabled);
    json += F(",\"linkN\":");    json += LinkCheckerModule::getCount();
    json += F(",\"linkDown\":"); json += LinkCheckerModule::getDownCount();
    json += F(",\"linkWarn\":"); json += LinkCheckerModule::getWarnCount();
    json += F(",\"linkAt\":");   json += LinkCheckerModule::getLastPassSec();
    b(F(",\"btc\":"), _cfg->cryptoEnabled);
    json += F(",\"btcN\":");     json += BitcoinWatchModule::getCount();
    b(F(",\"btcFail\":"), BitcoinWatchModule::isSourceFailing());
    b(F(",\"btcPub\":"), _cfg->btcPublicApi);
    b(F(",\"deep\":"), _cfg->deepScanEnabled);
    json += F(",\"deepProg\":"); json += PortScannerModule::getDeepProgressPercent();
    b(F(",\"trap\":"), _cfg->decoyEnabled);
    b(F(",\"trapOn\":"), DecoyServicesModule::isActive());
    json += F(",\"trapHits\":"); json += DecoyServicesModule::getHitCount();
    b(F(",\"canary\":"), _cfg->decoyLoginEnabled);
    b(F(",\"canOn\":"), DecoyLoginModule::isActive());
    json += F(",\"canHits\":"); json += DecoyLoginModule::getHitCount();
    b(F(",\"health\":"), _cfg->healthEnabled);
    b(F(",\"hOn\":"), RouterHealthModule::isActive());
    b(F(",\"hBad\":"), RouterHealthModule::isInTrouble());
    json += F(",\"hMs\":");      json += RouterHealthModule::getLatencyMs();
    json += F(",\"hBase\":");    json += RouterHealthModule::getBaselineMs();
    json += F(",\"hLoss\":");    json += RouterHealthModule::getLossPercent();
    // Network integrity (Advanced Security)
    b(F(",\"evil\":"), _cfg->wifiCopyEnabled);
    json += F(",\"evilN\":");  json += NetGuardModule::getCopyCount();
    b(F(",\"mitm\":"), _cfg->routerIdEnabled);
    b(F(",\"mitmA\":"), NetGuardModule::routerIdAlarm());
    b(F(",\"mitmK\":"), NetGuardModule::gatewayMacKnown());
    b(F(",\"dns\":"), _cfg->dnsCheckEnabled);
    json += F(",\"dnsSt\":"); json += NetGuardModule::getDnsState();
    // Open ports to the internet (UPnP)
    b(F(",\"upnp\":"), _cfg->upnpEnabled);
    json += F(",\"upSt\":");   json += UpnpWatchModule::getState();
    json += F(",\"upN\":");    json += UpnpWatchModule::getCount();
    json += F(",\"upRisk\":"); json += UpnpWatchModule::riskyCount();
    json += F(",\"upAt\":");   json += UpnpWatchModule::getLastCheckSec();
    b(F(",\"upBan\":"), _cfg->upnpEnabled && UpnpWatchModule::bannerShown());
    // Risky services on the home devices, untrusted device at night
    b(F(",\"lanp\":"), _cfg->lanPortsEnabled);
    json += F(",\"lanpAt\":"); json += LanWatchModule::getLastCheckSec();
    json += F(",\"lanpNow\":"); json += LanWatchModule::runNowPending() ? "true" : "false";
    json += F(",\"lanpN\":");  json += LanWatchModule::foundCount();
    json += F(",\"lanpD\":");  json += LanWatchModule::dangerCount();
    b(F(",\"night\":"), _cfg->nightWatchEnabled);
    b(F(",\"clock\":"), TelegramQueueManager::clockSynced());
    b(F(",\"dhcp\":"), _cfg->dhcpWatchEnabled);
    json += F(",\"dhSt\":"); json += DhcpWatchModule::state();
    json += F(",\"dhInfo\":\""); jsonAppendEscaped(json, DhcpWatchModule::info()); json += '"';
    json += F(",\"dhPr\":"); json += DhcpWatchModule::probeState();
    json += F(",\"dhPrTxt\":\""); jsonAppendEscaped(json, DhcpWatchModule::probeResult()); json += '"';
    // Bluetooth radar
    b(F(",\"ble\":"), _cfg->bleEnabled);
    b(F(",\"radar\":"), _cfg->bleRadarEnabled);
    b(F(",\"bleOn\":"), BleRadarModule::isListening());
    b(F(",\"bleErr\":"), BleRadarModule::initFailed());
    json += F(",\"bleN\":");  json += BleRadarModule::getNearbyCount();
    json += F(",\"bleAt\":"); json += BleRadarModule::getLastRoundSec();
    json += F(",\"bleAl\":"); json += BleRadarModule::getAlertCount();
    NasLink::appendJson(json);
    WifiSecModule::appendJson(json);
    json += ',';
    ActivityLog.appendJson(json);
    json += '}';

    _server.send(200, "application/json", json);
}

// Detailed data for one section, loaded only when that section is opened
void WebUIManager::handleGetReport() {
    if (!requireAuth()) return;

    String m = _server.arg("m");
    // Bluetooth lists can be long: streamed in small pieces instead of one big string
    if (m == "ble")      { sendBleLive();  return; }
    if (m == "blesaved") { sendBleSaved(); return; }

    String json;
    json.reserve(3072);

    if (m == "lan") {
        json += F("{\"at\":");
        json += ArpScannerModule::getLastScanSec();
        json += F(",\"trunc\":");
        json += ArpScannerModule::isTruncated() ? "true" : "false";
        json += F(",\"dev\":[");
        for (uint8_t i = 0; i < ArpScannerModule::getDeviceCount(); i++) {
            const LanDevice& d = ArpScannerModule::getDevice(i);
            if (i > 0) json += ',';
            json += F("{\"ip\":\"");
            json += IPAddress(d.ip).toString();
            json += F("\",\"mac\":\"");
            json += ArpScannerModule::formatMac(d.mac);
            json += F("\",\"v\":\"");
            json += ArpScannerModule::lookupVendor(d.mac);
            json += F("\",\"n\":\"");
            jsonAppendEscaped(json, ArpScannerModule::getDeviceName(d.mac));
            json += F("\",\"ok\":");
            json += d.trusted ? "true" : "false";
            uint8_t rk = LanWatchModule::maskOf(d.mac);
            if (rk) {                                  // Risky services found on it
                json += F(",\"rk\":\"");
                jsonAppendEscaped(json, LanWatchModule::servicesOf(rk));
                json += F("\",\"rl\":");
                json += LanWatchModule::levelOf(rk);
            }
            json += '}';
        }
        json += F("],\"wl\":[");

        // Whitelist format: MAC|Label (one per line)
        String wl = Storage.readFileChunk(PATH_WHITELIST);
        bool first = true;
        int pos = 0;
        while (pos < (int)wl.length()) {
            int end = wl.indexOf('\n', pos);
            if (end < 0) end = wl.length();
            String line = wl.substring(pos, end);
            pos = end + 1;
            line.trim();
            if (line.length() == 0 || line.startsWith("#")) continue;

            int sep = line.indexOf('|');
            if (!first) json += ',';
            first = false;
            json += F("{\"mac\":\"");
            jsonAppendEscaped(json, sep > 0 ? line.substring(0, sep) : line);
            json += F("\",\"name\":\"");
            jsonAppendEscaped(json, sep > 0 ? line.substring(sep + 1) : String());
            json += F("\"}");
        }
        json += F("]}");
    } else if (m == "ports") {
        json += F("{\"at\":");
        json += PortScannerModule::getLastScanSec();
        json += F(",\"ip\":\"");
        json += PortScannerModule::getLastTarget().toString();
        json += F("\",\"lv\":");
        json += (int)PortScannerModule::getVerdictLevel();
        json += F(",\"verdict\":\"");
        jsonAppendEscaped(json, PortScannerModule::getVerdictText());
        json += F("\",\"ports\":[");
        for (uint8_t i = 0; i < PortScannerModule::getOpenCount(); i++) {
            uint16_t port = PortScannerModule::getOpenPort(i);
            const PortInfo& info = PortScannerModule::getPortInfo(port);
            if (i > 0) json += ',';
            json += F("{\"p\":");
            json += port;
            json += F(",\"n\":\"");
            jsonAppendEscaped(json, info.name);
            json += F("\",\"lv\":");
            json += (int)info.level;
            json += F(",\"note\":\"");
            jsonAppendEscaped(json, info.note);
            json += F("\"}");
        }
        // Deep scan (all ports)
        json += F("],\"deep\":{\"port\":");
        json += PortScannerModule::getDeepPort();
        json += F(",\"cycles\":");
        json += PortScannerModule::getDeepCycles();
        json += F(",\"last\":\"");
        json += PortScannerModule::getDeepLastCycle();
        json += F("\",\"found\":[");
        for (uint8_t i = 0; i < PortScannerModule::getDeepFoundCount(); i++) {
            uint16_t port = PortScannerModule::getDeepFound(i);
            const PortInfo& info = PortScannerModule::getPortInfo(port);
            if (i > 0) json += ',';
            json += F("{\"p\":");
            json += port;
            json += F(",\"n\":\"");
            jsonAppendEscaped(json, info.name);
            json += F("\",\"lv\":");
            json += (int)info.level;
            json += F(",\"note\":\"");
            jsonAppendEscaped(json, info.note);
            json += F("\"}");
        }
        json += F("]}}");
    } else if (m == "links") {
        json += F("{\"at\":");
        json += LinkCheckerModule::getLastPassSec();
        json += F(",\"max\":");
        json += MAX_LINKS;
        json += F(",\"links\":[");
        for (uint8_t i = 0; i < LinkCheckerModule::getCount(); i++) {
            String line, name, url;
            if (!Storage.readLine(PATH_LINKS, i, line)) break;
            LinkCheckerModule::parseLine(line, name, url);
            const LinkStatus& st = LinkCheckerModule::getStatus(i);
            if (i > 0) json += ',';
            json += F("{\"name\":\"");
            jsonAppendEscaped(json, name);
            json += F("\",\"url\":\"");
            jsonAppendEscaped(json, url);
            json += F("\",\"st\":");
            json += st.state;
            json += F(",\"ms\":");
            json += st.ms;
            json += F(",\"d\":\"");
            if (st.state != LINK_UNKNOWN) jsonAppendEscaped(json, LinkCheckerModule::describe(st));
            json += F("\"}");
        }
        json += F("]}");
    } else if (m == "btc") {
        json += F("{\"public\":");
        json += _cfg->btcPublicApi ? "true" : "false";
        json += F(",\"url\":\"");
        jsonAppendEscaped(json, _cfg->btcNodeUrl);
        json += F("\",\"max\":");
        json += MAX_BTC_WALLETS;
        json += F(",\"fail\":");
        json += BitcoinWatchModule::isSourceFailing() ? "true" : "false";
        json += F(",\"w\":[");
        for (uint8_t i = 0; i < BitcoinWatchModule::getCount(); i++) {
            String line, addr, label;
            int64_t lastSats;
            if (!Storage.readLine(PATH_CRYPTO, i, line)) break;
            BitcoinWatchModule::parseLine(line, addr, label, lastSats);
            const BtcWalletStatus& st = BitcoinWatchModule::getStatus(i);
            int64_t sats = st.sats >= 0 ? st.sats : lastSats;
            if (i > 0) json += ',';
            json += F("{\"addr\":\"");
            jsonAppendEscaped(json, addr);
            json += F("\",\"label\":\"");
            jsonAppendEscaped(json, label);
            json += F("\",\"btc\":\"");
            if (sats >= 0) json += BitcoinWatchModule::formatBtc(sats);
            json += F("\",\"pending\":");
            json += st.pending ? "true" : "false";
            json += F(",\"err\":");
            json += st.error ? "true" : "false";
            json += F(",\"at\":");
            json += st.checkedAt;
            json += '}';
        }
        json += F("]}");
    } else if (m == "adv") {
        // Advanced Security: decoy services hits + network integrity details
        json += F("{\"hits\":");
        json += DecoyServicesModule::getHitCount();
        json += F(",\"recent\":[");
        for (uint8_t i = 0; i < DecoyServicesModule::getRecentCount(); i++) {
            const DecoyHit& h = DecoyServicesModule::getRecent(i);
            if (i > 0) json += ',';
            json += F("{\"t\":");
            json += h.t;
            json += F(",\"ip\":\"");
            json += IPAddress(h.ip).toString();
            json += F("\",\"svc\":\"");
            json += h.service == 0 ? "Telnet" : "FTP";
            json += F("\",\"user\":\"");
            jsonAppendEscaped(json, h.user);
            json += F("\"}");
        }
        json += F("],\"canHits\":");
        json += DecoyLoginModule::getHitCount();
        json += F(",\"canRecent\":[");
        for (uint8_t i = 0; i < DecoyLoginModule::getRecentCount(); i++) {
            const LoginHit& h = DecoyLoginModule::getRecent(i);
            if (i > 0) json += ',';
            json += F("{\"t\":");
            json += h.t;
            json += F(",\"ip\":\"");
            json += IPAddress(h.ip).toString();
            json += F("\",\"user\":\"");
            jsonAppendEscaped(json, h.user);
            json += F("\"}");
        }
        json += F("],\"rogue\":[");
        for (uint8_t i = 0; i < NetGuardModule::getCopyCount(); i++) {
            if (i > 0) json += ',';
            json += '"';
            jsonAppendEscaped(json, NetGuardModule::getCopy(i));
            json += '"';
        }
        json += F("],\"known\":");
        json += NetGuardModule::getKnownCount();
        json += F(",\"gwMac\":\"");
        jsonAppendEscaped(json, NetGuardModule::getGatewayMac());
        json += F("\",\"dnsInfo\":\"");
        jsonAppendEscaped(json, NetGuardModule::getDnsInfo());
        json += F("\"}");
    } else if (m == "online") {
        // Online Ports Checker: what is open to the internet through UPnP
        json += F("{\"st\":");
        json += UpnpWatchModule::getState();
        json += F(",\"at\":");
        json += UpnpWatchModule::getLastCheckSec();
        json += F(",\"why\":\"");
        jsonAppendEscaped(json, UpnpWatchModule::getWhy());
        json += F("\",\"up\":[");
        for (uint8_t i = 0; i < UpnpWatchModule::getCount(); i++) {
            const UpnpMap& m = UpnpWatchModule::getMap(i);
            String mac;
            if (i) json += ',';
            json += F("{\"d\":\"");  jsonAppendEscaped(json, m.desc);
            json += F("\",\"w\":\""); jsonAppendEscaped(json, ArpScannerModule::describeIp(m.ip, mac));
            json += F("\",\"p\":\""); json += m.proto == 'U' ? "UDP" : "TCP";
            json += F("\",\"e\":");   json += m.ext;
            json += F(",\"i\":");     json += m.in;
            json += F(",\"r\":");     json += UpnpWatchModule::isRisky(m) ? "true" : "false";
            json += F(",\"on\":");    json += m.enabled ? "true" : "false";
            json += '}';
        }
        json += F("]}");
    } else {
        _server.send(400, "text/plain", "Unknown section");
        return;
    }

    _server.send(200, "application/json", json);
}

void WebUIManager::handleSaveModules() {
    if (!requireAuth()) return;

    // Features that only make sense with instant alerts can't be turned on without Telegram
    const char* tgOnly[] = {"btc", "ble", "trap", "canary", "health", "evil", "mitm", "dns", "night", "checkin"};
    for (const char* key : tgOnly) {
        if (_server.arg(key) == "1" && !TelegramQueue.isConfigured()) {
            _server.send(400, "text/plain", "📲 Set up Telegram alerts first: this feature only makes sense with instant notifications.");
            return;
        }
    }

    // Only the modules sent by the dashboard are changed; the others keep their value
    auto flag = [this](const char* key, bool& target) {
        if (!_server.hasArg(key)) return false;
        target = (_server.arg(key) == "1");
        return true;
    };
    flag("arp",    _cfg->arpEnabled);
    flag("links",  _cfg->linksEnabled);
    flag("ble",    _cfg->bleEnabled);
    if (flag("radar", _cfg->bleRadarEnabled)) BleRadarModule::setEnabled(_cfg->bleRadarEnabled);
    flag("trap",   _cfg->decoyEnabled);
    flag("canary", _cfg->decoyLoginEnabled);
    flag("checkin", _cfg->checkinEnabled);
    flag("health", _cfg->healthEnabled);
    if (flag("btc", _cfg->cryptoEnabled) && _cfg->cryptoEnabled) Scheduler.requestBitcoinCheckSoon();
    if (flag("deep", _cfg->deepScanEnabled)) PortScannerModule::setDeepEnabled(_cfg->deepScanEnabled);
    if (flag("evil", _cfg->wifiCopyEnabled) && _cfg->wifiCopyEnabled) NetGuardModule::resetCopyBaseline();
    flag("dns",  _cfg->dnsCheckEnabled);
    flag("lanp", _cfg->lanPortsEnabled);
    flag("night", _cfg->nightWatchEnabled);
    if (flag("dhcp", _cfg->dhcpWatchEnabled) && _cfg->dhcpWatchEnabled) DhcpWatchModule::resetBaseline();   // Learn again
    if (flag("mitm", _cfg->routerIdEnabled) && _cfg->routerIdEnabled) NetGuardModule::resetGatewayBaseline();

    Storage.saveModuleFlags(*_cfg);
    ActivityLog.add("SYS", true, "Settings saved");
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleAddWhitelist() {
    if (!requireAuth()) return;
    if (!Storage.addMacToWhitelist(_server.arg("mac"), _server.arg("name"))) {
        _server.send(400, "text/plain", "Invalid MAC address. Use the format AA:BB:CC:11:22:33");
        return;
    }
    ArpScannerModule::refreshTrust();
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleDelWhitelist() {
    if (!requireAuth()) return;
    Storage.removeMacFromWhitelist(_server.arg("mac"));
    ArpScannerModule::refreshTrust();
    _server.send(200, "text/plain", "OK");
}

// Trusts every unknown device found by the last scan (handy right after the first setup)
void WebUIManager::handleTrustAll() {
    if (!requireAuth()) return;
    uint8_t added = 0;
    for (uint8_t i = 0; i < ArpScannerModule::getDeviceCount(); i++) {
        const LanDevice& d = ArpScannerModule::getDevice(i);
        if (d.trusted) continue;
        String label = String(ArpScannerModule::lookupVendor(d.mac)) + " @ " + IPAddress(d.ip).toString();
        if (Storage.addMacToWhitelist(ArpScannerModule::formatMac(d.mac), label)) added++;
    }
    ArpScannerModule::refreshTrust();
    ActivityLog.add("SYS", true, "Trusted " + String(added) + " devices from the last scan");
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleFactoryReset() {
    if (!requireAuth()) return;
    String from = _server.client().remoteIP().toString();
    _server.send(200, "text/plain", "Resetting");
    delay(300);
    CheckinModule::announceFactoryReset(false, from);   // NAS + Telegram before everything is erased
    Storage.factoryReset();
}

// ============================================================================
// LINK CHECKING
// ============================================================================
void WebUIManager::handleAddLink() {
    if (!requireAuth()) return;
    String name = _server.arg("name");
    String url  = _server.arg("url");
    name.trim();
    url.trim();
    name.replace("|", "-");
    url.replace("|", "");

    if (!url.startsWith("http://") && !url.startsWith("https://")) {
        _server.send(400, "text/plain", "The link must start with http:// or https://");
        return;
    }
    if (url.length() > MAX_LINK_URL_LEN) {
        _server.send(400, "text/plain", "This link is too long.");
        return;
    }
    if (Storage.countLines(PATH_LINKS) >= MAX_LINKS) {
        _server.send(400, "text/plain", "Limit reached: up to " + String(MAX_LINKS) + " links, to keep memory free.");
        return;
    }
    if (name.length() == 0) {
        // Use the host name as a label: https://www.example.com/page -> www.example.com
        int start = url.indexOf("//") + 2;
        int end = url.indexOf('/', start);
        name = url.substring(start, end > 0 ? end : url.length());
    }

    Storage.appendLine(PATH_LINKS, name + "|" + url);
    LinkCheckerModule::onListChanged();
    Scheduler.requestLinksCheckSoon();
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleDelLink() {
    if (!requireAuth()) return;
    Storage.removeLine(PATH_LINKS, (uint8_t)_server.arg("i").toInt());
    LinkCheckerModule::onListChanged();
    _server.send(200, "text/plain", "OK");
}

// ============================================================================
// BITCOIN WATCH
// ============================================================================
void WebUIManager::handleAddBtc() {
    if (!requireAuth()) return;
    String addr  = _server.arg("addr");
    String label = _server.arg("label");
    addr.trim();
    label.trim();
    label.replace("|", "-");

    if (!BitcoinWatchModule::isValidAddress(addr)) {
        _server.send(400, "text/plain", "This doesn't look like a Bitcoin address (it should start with 1, 3 or bc1).");
        return;
    }
    if (Storage.countLines(PATH_CRYPTO) >= MAX_BTC_WALLETS) {
        _server.send(400, "text/plain", "Limit reached: up to " + String(MAX_BTC_WALLETS) + " addresses.");
        return;
    }
    Storage.appendLine(PATH_CRYPTO, addr + "|" + label + "|-1");
    BitcoinWatchModule::onListChanged();
    Scheduler.requestBitcoinCheckSoon();
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleDelBtc() {
    if (!requireAuth()) return;
    Storage.removeLine(PATH_CRYPTO, (uint8_t)_server.arg("i").toInt());
    BitcoinWatchModule::onListChanged();
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleBtcSource() {
    if (!requireAuth()) return;
    bool publicApi = _server.arg("public") == "1";
    String url = _server.arg("url");
    url.trim();
    if (!publicApi && !url.startsWith("http://") && !url.startsWith("https://")) {
        _server.send(400, "text/plain", "Enter your node address, e.g. http://umbrel.local:3006");
        return;
    }
    _cfg->btcPublicApi = publicApi;
    if (url.length()) _cfg->btcNodeUrl = url;
    Storage.saveBtcSource(_cfg->btcPublicApi, _cfg->btcNodeUrl);
    ActivityLog.add("BTC", true, publicApi ? "Source: public mempool.space API" : "Source: your own node");
    Scheduler.requestBitcoinCheckSoon();
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleBtcTest() {
    if (!requireAuth()) return;
    String result;
    bool ok = BitcoinWatchModule::testConnection(result);
    _server.send(ok ? 200 : 502, "text/plain", (ok ? "✅ " : "❌ ") + result);
}

// ============================================================================
// BLUETOOTH RADAR
// ============================================================================
// Small helper: sends JSON in ~1 KB chunks so long lists never need a big buffer
namespace {
struct ChunkOut {
    WebServer& srv;
    String buf;
    explicit ChunkOut(WebServer& s) : srv(s) {
        buf.reserve(1200);
        srv.setContentLength(CONTENT_LENGTH_UNKNOWN);
        srv.send(200, "application/json", "");
    }
    void flushIfBig() { if (buf.length() > 1000) { srv.sendContent(buf); buf = ""; } }
    void end() { if (buf.length()) srv.sendContent(buf); srv.sendContent(""); }
};
}

void WebUIManager::sendBleLive() {
    if (!requireAuth()) return;

    BleLive* live = new (std::nothrow) BleLive[BLE_LIVE_MAX];
    uint8_t n = live ? BleRadarModule::getLiveSnapshot(live, BLE_LIVE_MAX) : 0;
    BleTrusted* wl = new (std::nothrow) BleTrusted[BLE_WL_MAX];   // Read from flash, released below
    uint8_t nWl = wl ? BleRadarModule::readTrusted(wl) : 0;
    uint32_t nowSec = millis() / 1000;

    ChunkOut out(_server);
    String& j = out.buf;
    j += F("{\"every\":");  j += BleRadarModule::getEveryMin();
    j += F(",\"near\":");   j += BleRadarModule::getNearM();
    j += F(",\"far\":");    j += BleRadarModule::getFarM();
    j += F(",\"ready\":");  j += BleRadarModule::isListening() ? "true" : "false";
    j += F(",\"fail\":");   j += BleRadarModule::initFailed() ? "true" : "false";
    j += F(",\"ram\":");    j += BleRadarModule::getRamCost();
    j += F(",\"learn\":");  j += BleRadarModule::learningCount();
    j += F(",\"saved\":");  j += BleRadarModule::recordCount();
    j += F(",\"trusted\":"); j += nWl;
    j += F(",\"at\":");     j += BleRadarModule::getLastRoundSec();
    j += F(",\"live\":[");
    for (uint8_t i = 0; i < n; i++) {
        const BleLive& d = live[i];
        bool named = d.name[0] != 0;
        if (i) j += ',';
        j += F("{\"k\":\"");
        jsonAppendEscaped(j, BleRadarModule::keyOf(d.mac, d.name, named));
        j += F("\",\"m\":\"");
        jsonAppendEscaped(j, BleRadarModule::keyOf(d.mac, d.name, false));
        j += F("\",\"n\":\"");
        jsonAppendEscaped(j, d.name);
        j += F("\",\"h\":\"");
        j += BleRadarModule::hintText(d.hint);
        j += F("\",\"tr\":");
        j += (d.hint == HINT_FINDMY || d.hint == HINT_TILE || d.hint == HINT_SMARTTAG) ? 1 : 0;
        j += F(",\"r\":");   j += d.rssi;
        j += F(",\"ad\":");  j += d.kind;
        j += F(",\"t\":");   j += d.tag;
        j += F(",\"a\":");   j += nowSec - d.lastSec;
        const char* lbl = BleRadarModule::findTrusted(wl, nWl, d.mac, d.name);
        if (lbl) { j += F(",\"wl\":\""); jsonAppendEscaped(j, lbl); j += '"'; }
        j += '}';
        out.flushIfBig();
    }
    j += F("]}");
    out.end();
    delete[] live;
    delete[] wl;
}

void WebUIManager::sendBleSaved() {
    if (!requireAuth()) return;
    // Both lists live in flash: read into temporary buffers, released at the end
    BleRecord*  rec = new (std::nothrow) BleRecord[BLE_REC_MAX];
    BleTrusted* wl  = new (std::nothrow) BleTrusted[BLE_WL_MAX];
    uint8_t nRec = rec ? BleRadarModule::readRecords(rec) : 0;
    uint8_t nWl  = wl ? BleRadarModule::readTrusted(wl) : 0;
    ChunkOut out(_server);
    String& j = out.buf;
    j += F("{\"rec\":[");
    for (uint8_t i = 0; i < nRec; i++) {
        const BleRecord& r = rec[i];
        if (i) j += ',';
        j += F("{\"k\":\"");
        jsonAppendEscaped(j, BleRadarModule::keyOf(r.mac, r.name, r.named));
        j += F("\",\"m\":\"");
        jsonAppendEscaped(j, BleRadarModule::keyOf(r.mac, r.name, false));
        j += F("\",\"n\":\"");
        jsonAppendEscaped(j, r.named ? r.name : "");
        j += F("\",\"h\":\"");
        j += BleRadarModule::hintText(r.hint);
        j += F("\",\"c\":");  j += r.count;
        j += F(",\"f\":");    j += r.firstEpoch;
        j += F(",\"l\":");    j += r.lastEpoch;
        j += F(",\"b\":");    j += r.bestRssi;
        j += '}';
        out.flushIfBig();
    }
    j += F("],\"wl\":[");
    for (uint8_t i = 0; i < nWl; i++) {
        const BleTrusted& t = wl[i];
        if (i) j += ',';
        j += F("{\"k\":\"");
        jsonAppendEscaped(j, BleRadarModule::keyOf(t.mac, t.name, t.named));
        j += F("\",\"l\":\"");
        jsonAppendEscaped(j, t.label);
        j += F("\"}");
        out.flushIfBig();
    }
    j += F("],\"max\":");
    j += BLE_WL_MAX;
    j += '}';
    out.end();
    delete[] rec;
    delete[] wl;
}

void WebUIManager::handleBleTrust() {
    if (!requireAuth()) return;
    if (BleRadarModule::trustedCount() >= BLE_WL_MAX) {
        _server.send(400, "text/plain", "Limit reached: up to " + String(BLE_WL_MAX) + " trusted Bluetooth devices.");
        return;
    }
    if (!BleRadarModule::trust(_server.arg("k"), _server.arg("name"))) {
        _server.send(400, "text/plain", "This device can't be trusted (unknown address or name).");
        return;
    }
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleBleUntrust() {
    if (!requireAuth()) return;
    BleRadarModule::untrust(_server.arg("k"));
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleBleForget() {
    if (!requireAuth()) return;
    if (_server.arg("all") == "1") BleRadarModule::forgetAll();
    else BleRadarModule::forget(_server.arg("k"));
    _server.send(200, "text/plain", "OK");
}

void WebUIManager::handleBleSettings() {
    if (!requireAuth()) return;
    if (!BleRadarModule::setSettings(_server.arg("every").toInt(), _server.arg("near").toInt(), _server.arg("far").toInt())) {
        _server.send(400, "text/plain", "The alert distance must be shorter than the ignore distance.");
        return;
    }
    ActivityLog.add("BT", true, "Radar settings saved");
    _server.send(200, "text/plain", "OK");
}

// How often a check runs (or how fast the router ports are knocked on): one value at a time
void WebUIManager::handleTiming() {
    if (!requireAuth()) return;
    String k = _server.arg("k");
    if (!Timing::set(k, _server.arg("v").toInt())) {
        _server.send(400, "text/plain", "Value not allowed.");
        return;
    }
    ActivityLog.add("SYS", true, "Timing saved: " + k + " = " + _server.arg("v"));
    _server.send(200, "text/plain", "OK");
}

// ============================================================================
// SYSTEM: NAME & PASSWORD
// ============================================================================
// The home Wi-Fi, changed from the dashboard (also from the DogC-Setup hotspot when the
// old Wi-Fi is gone). Saved, then DogC restarts on it; if it can't join it, the hotspot
// comes back after 2 minutes to try again.
void WebUIManager::handleWifiSet() {
    if (!requireAuth()) return;
    String ssid = _server.arg("ssid");
    String pass = _server.arg("pass");
    ssid.trim();
    if (_server.arg("cur") != _cfg->apPass) {
        _server.send(400, "text/plain", "The DogC password is wrong.");
        return;
    }
    if (ssid.length() == 0 || ssid.length() > 32) {
        _server.send(400, "text/plain", "Choose a Wi-Fi (its name is 1 to 32 characters long).");
        return;
    }
    if (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63)) {
        _server.send(400, "text/plain", "A Wi-Fi password has 8 to 63 characters (empty for an open Wi-Fi).");
        return;
    }
    Storage.saveWifi(ssid, pass);
    Storage.saveUInt("wifi_ok", 0);           // Not joined with these yet: the rescue hotspot uses the setup password
    _cfg->wifiSsid = ssid;
    _cfg->wifiPass = pass;
    ActivityLog.add("WIFI", true, "Wi-Fi changed to " + ssid + " (from " + _server.client().remoteIP().toString() + "), restarting");
    Serial.printf("[NET] Wi-Fi changed to '%s', restarting\n", ssid.c_str());
    _server.send(200, "text/plain", "OK");
    _rebootAtMs = millis() + 1500;
}

void WebUIManager::handleIdentity() {
    if (!requireAuth()) return;
    String name = _server.arg("name");
    String pass = _server.arg("pass");
    name.trim();
    if (_server.arg("cur") != _cfg->apPass) {
        _server.send(400, "text/plain", "The current password is wrong.");
        return;
    }
    if (name.length() == 0 || name.length() > 24) {
        _server.send(400, "text/plain", "The name must be 1 to 24 characters long.");
        return;
    }
    if (pass.length() > 0 && (pass.length() < 8 || pass.length() > 63)) {
        _server.send(400, "text/plain", "The new password needs 8 to 63 characters.");
        return;
    }
    bool passChanged = pass.length() > 0 && pass != _cfg->apPass;
    _cfg->dogName = name;
    if (passChanged) {
        _cfg->apPass = pass;
        // Every other logged-in browser is logged out; this one gets the new session
        _sessionToken = newSessionToken();
        sendSessionCookie();
    }
    Storage.saveIdentity(_cfg->dogName, _cfg->apPass);
    NetManager.applyName(_cfg->dogName);      // <name>.local follows the new name
    ActivityLog.add("SYS", true, passChanged ? "Name and password saved" : "Name saved");

    // A password change is worth knowing about (and keeps a backup, like the welcome message)
    if (passChanged && TelegramQueue.isConfigured()) {
        TelegramQueue.enqueue("🔐 *The dashboard password was changed* (from " + _server.client().remoteIP().toString() +
                              ").\n\nNew password backup: `" + pass + "`\n\nIf it wasn't you, someone else has your old password: change it again right away.",
                              LVL_WARN);
    }
    _server.send(200, "text/plain", "OK");
}
