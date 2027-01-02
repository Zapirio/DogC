#include "monitor/decoy_services.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"

static WiFiServer s_telnet(23);
static WiFiServer s_ftp(21);
static uint32_t s_credsAt[4] = {0};   // Anti-spam for credential alerts (separate from simple touches)
SystemConfig* DecoyServicesModule::_cfg = nullptr;
bool          DecoyServicesModule::_active = false;
unsigned long DecoyServicesModule::_lastPollMs = 0;

WiFiClient    DecoyServicesModule::_client;
bool          DecoyServicesModule::_busy = false;
uint8_t       DecoyServicesModule::_service = 0;
uint8_t       DecoyServicesModule::_stage = 0;
unsigned long DecoyServicesModule::_sessionStart = 0;
IPAddress     DecoyServicesModule::_peer;
char          DecoyServicesModule::_user[20] = {0};
char          DecoyServicesModule::_pass[20] = {0};
char          DecoyServicesModule::_line[40] = {0};
uint8_t       DecoyServicesModule::_lineLen = 0;

uint32_t DecoyServicesModule::_hitCount = 0;
DecoyHit  DecoyServicesModule::_recent[DECOY_RECENT_HITS];
uint8_t  DecoyServicesModule::_recentCount = 0;
uint32_t DecoyServicesModule::_alertIp[4] = {0};
uint32_t DecoyServicesModule::_alertAt[4] = {0};

static const char* serviceName(uint8_t s) { return s == 0 ? "Telnet" : "FTP"; }

// ============================================================================
// LIFECYCLE
// Armed only when enabled by the user AND Telegram is set up AND Wi-Fi is up.
// Checked continuously, so it starts again by itself after a reboot or a
// Wi-Fi reconnection.
// ============================================================================
void DecoyServicesModule::loop() {
    bool want = _cfg && _cfg->decoyEnabled && TelegramQueue.isConfigured() &&
                NetManager.isUplinkConnected();
    if (want && !_active) start();
    else if (!want && _active) stop();
    if (!_active) return;

    if (_busy) {
        serviceSession();
        return;
    }

    if (millis() - _lastPollMs < 100) return;   // Accept checks 10 times per second is plenty
    _lastPollMs = millis();
    acceptFrom(s_telnet, 0);
    if (!_busy) acceptFrom(s_ftp, 1);
}

void DecoyServicesModule::start() {
    s_telnet.begin();
    s_ftp.begin();
    _active = true;
    ActivityLog.add("DECOY", true, "Decoy services on: Telnet and FTP");
    Serial.println(F("[DECOY] On, ports 23 and 21"));
}

void DecoyServicesModule::stop() {
    if (_busy) closeSession();
    s_telnet.end();
    s_ftp.end();
    _active = false;
    if (_cfg && !_cfg->decoyEnabled) ActivityLog.add("DECOY", true, "Decoy services off");
    Serial.println(F("[DECOY] Off"));
}

// ============================================================================
// DECOY SESSIONS
// ============================================================================
void DecoyServicesModule::acceptFrom(WiFiServer& server, uint8_t service) {
    WiFiClient c = server.accept();
    if (!c) return;

    _client       = c;
    _busy         = true;
    _service      = service;
    _stage        = 0;
    _sessionStart = millis();
    _peer         = c.remoteIP();
    _user[0] = _pass[0] = 0;
    _lineLen = 0;

    if (service == 0) {
        _client.print("\r\nBusyBox v1.19.4 built-in shell\r\nRouter login: ");
    } else {
        _client.print("220 (vsFTPd 2.3.4)\r\n");
    }
    Serial.printf("[DECOY] Connection to decoy %s from %s\n", serviceName(service), _peer.toString().c_str());
}

// Reads one text line without blocking; returns true when a full line is in _line
bool DecoyServicesModule::readLine() {
    for (uint8_t n = 0; n < 64 && _client.available(); n++) {
        int c = _client.read();
        if (c < 0) break;
        if (c == 0xFF) {                 // Telnet option negotiation (IAC x y): skip it
            _client.read();
            _client.read();
            continue;
        }
        if (c == '\r') continue;
        if (c == '\n') {
            _line[_lineLen] = 0;
            _lineLen = 0;
            return true;
        }
        if (c >= 0x20 && c < 0x7F && _lineLen < sizeof(_line) - 1) {
            _line[_lineLen++] = (char)c;
        }
    }
    return false;
}

void DecoyServicesModule::serviceSession() {
    if (!_client.connected() || millis() - _sessionStart > DECOY_SESSION_TIMEOUT_MS) {
        report();
        closeSession();
        return;
    }

    if (!readLine()) return;

    if (_service == 0) {
        // Telnet: "login:" then "Password:", then always refuse
        if (_stage == 0) {
            strlcpy(_user, _line, sizeof(_user));
            _client.print("Password: ");
            _stage = 1;
        } else {
            strlcpy(_pass, _line, sizeof(_pass));
            _client.print("\r\nLogin incorrect\r\n");
            report();
            closeSession();
        }
        return;
    }

    // FTP: USER / PASS, then always refuse
    if (strncasecmp(_line, "USER ", 5) == 0) {
        strlcpy(_user, _line + 5, sizeof(_user));
        _client.print("331 Please specify the password.\r\n");
    } else if (strncasecmp(_line, "PASS ", 5) == 0) {
        strlcpy(_pass, _line + 5, sizeof(_pass));
        _client.print("530 Login incorrect.\r\n");
        report();
        closeSession();
    } else if (strncasecmp(_line, "QUIT", 4) == 0) {
        _client.print("221 Goodbye.\r\n");
        report();
        closeSession();
    } else {
        _client.print("530 Please login with USER and PASS.\r\n");
    }
}

void DecoyServicesModule::closeSession() {
    _client.stop();
    _busy = false;
}

// Backticks would break Telegram's code formatting
static String codeSafe(const char* s) {
    String out(s);
    out.replace("`", "'");
    return out;
}

void DecoyServicesModule::report() {
    uint32_t ip  = (uint32_t)_peer;
    uint32_t now = millis() / 1000;
    _hitCount++;

    // Remember for the dashboard (newest first)
    memmove(&_recent[1], &_recent[0], sizeof(DecoyHit) * (DECOY_RECENT_HITS - 1));
    _recent[0].t       = now;
    _recent[0].ip      = ip;
    _recent[0].service = _service;
    strlcpy(_recent[0].user, _user, sizeof(_recent[0].user));
    if (_recentCount < DECOY_RECENT_HITS) _recentCount++;

    // Anti-spam per source IP. Credential captures have their own timer, so the
    // valuable alert (what the visitor typed) isn't swallowed by the first "touch".
    bool withCreds = _user[0] || _pass[0];
    uint8_t slot = 0;
    bool found = false;
    for (uint8_t i = 0; i < 4; i++) {
        if (_alertIp[i] == ip) { slot = i; found = true; break; }
        if (_alertAt[i] < _alertAt[slot]) slot = i;   // Otherwise reuse the oldest slot
    }
    if (!found) {
        _alertIp[slot] = ip;
        _alertAt[slot] = 0;
        s_credsAt[slot] = 0;
    }
    uint32_t& last = withCreds ? s_credsAt[slot] : _alertAt[slot];
    if (last != 0 && now - last < DECOY_REALERT_MS / 1000) return;
    last = now ? now : 1;

    // Identify the device with the last network scan, if possible
    String mac;
    String who = ArpScannerModule::describeIp(ip, mac);

    const char* svc = serviceName(_service);
    ActivityLog.alert("DECOY", String(withCreds ? "Login attempt" : "Decoy service touched") + " by " + who + " (decoy " + svc + ")", LVL_DANGER);
    Storage.logEvent("DECOY", "Decoy " + String(svc) + " touched by " + who + " user='" + _user + "'");

    String msg = "🔴 *Someone touched a decoy service!*\n\n";
    msg += withCreds ? "Someone tried to log in to the decoy " + String(svc) + " on DogC.\n"
                     : "Someone connected to the decoy " + String(svc) + " on DogC.\n";
    msg += "• From: " + TelegramQueueManager::escapeMarkdown(who) + "\n";
    if (mac.length()) msg += "• MAC: `" + mac + "`\n";
    if (_user[0]) msg += "• Tried username: `" + codeSafe(_user) + "`\n";
    if (_pass[0]) msg += "• Tried password: `" + codeSafe(_pass) + "`\n";
    msg += "\nNothing on a home network should touch this service: it usually means a compromised "
           "device or an uninvited visitor looking around your network. If you just used a network scanner app "
           "(e.g. Fing), you can ignore this.";
    TelegramQueue.enqueue(msg, LVL_DANGER);
}
