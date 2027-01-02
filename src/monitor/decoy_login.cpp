#include "monitor/decoy_login.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"

static WiFiServer s_server(DECOY_LOGIN_PORT);

// HTTP request, parsed as it arrives (only what we need is kept)
static char     s_line[128];      // Current header line
static uint8_t  s_lineLen = 0;
static char     s_body[192];      // Form body, or the query string of a GET
static uint8_t  s_bodyLen = 0;
static bool     s_inBody = false, s_gotFirstLine = false, s_isPost = false, s_isFavicon = false;
static uint16_t s_contentLen = 0, s_bodyRead = 0;

// Anti-spam per source IP: visits and login attempts have separate timers,
// so the valuable alert (what was typed) is never swallowed by the first visit
static uint32_t s_ip[4] = {0}, s_visitAt[4] = {0}, s_loginAt[4] = {0};

// ---------------------------------------------------------------------------
// Pages (flash only). The login looks like a generic device panel (no real brand).
// ---------------------------------------------------------------------------
static const char LOGIN_PAGE[] PROGMEM =
"<!DOCTYPE html><html><head><meta charset=UTF-8><meta name=viewport content=\"width=device-width,initial-scale=1\">"
"<title>Device Administration</title><style>body{font-family:sans-serif;background:#111;color:#eee;display:flex;"
"justify-content:center;padding-top:60px}form{background:#1b1b1b;border:1px solid #333;border-radius:8px;padding:24px;width:300px}"
"h2{margin:0 0 4px}p{color:#999;font-size:13px;margin:0 0 16px}input{width:100%;box-sizing:border-box;padding:9px;"
"margin:6px 0;border:1px solid #444;border-radius:5px;background:#000;color:#fff}button{width:100%;padding:10px;margin-top:10px;"
"border:0;border-radius:5px;background:#2563eb;color:#fff;font-weight:600}</style></head><body>"
"<form method=POST action=/login><h2>Administration</h2><p>Sign in to manage this device</p>"
"<input name=username placeholder=Username autocomplete=off><input name=password type=password placeholder=Password>"
"<button type=submit>Log in</button></form></body></html>";

// After a login attempt: a boring white page with a meaningless error
static const char ERROR_PAGE[] PROGMEM =
"<!DOCTYPE html><html><head><title>Error</title></head>"
"<body style=\"background:#fff;color:#000;font-family:'Courier New',Courier,monospace;margin:24px\">"
"Error 0x0000003F: request could not be processed.<br>Please try again later.</body></html>";

SystemConfig* DecoyLoginModule::_cfg = nullptr;
bool          DecoyLoginModule::_active = false;
unsigned long DecoyLoginModule::_lastPollMs = 0;
WiFiClient    DecoyLoginModule::_client;
bool          DecoyLoginModule::_busy = false;
unsigned long DecoyLoginModule::_sessionStart = 0;
IPAddress     DecoyLoginModule::_peer;
char          DecoyLoginModule::_user[20] = {0};
char          DecoyLoginModule::_pass[20] = {0};
uint32_t      DecoyLoginModule::_hitCount = 0;
LoginHit     DecoyLoginModule::_recent[DECOY_LOGIN_RECENT];
uint8_t       DecoyLoginModule::_recentCount = 0;

// ============================================================================
// LIFECYCLE: armed only when enabled AND Telegram is set up AND Wi-Fi is up.
// Checked continuously, so it re-arms by itself after a reboot or reconnection.
// ============================================================================
void DecoyLoginModule::loop() {
    bool want = _cfg && _cfg->decoyLoginEnabled && TelegramQueue.isConfigured() &&
                NetManager.isUplinkConnected();
    if (want && !_active) start();
    else if (!want && _active) stop();
    if (!_active) return;

    if (_busy) {
        serviceRequest();
        return;
    }
    if (millis() - _lastPollMs < 100) return;
    _lastPollMs = millis();
    accept();
}

void DecoyLoginModule::start() {
    s_server.begin();
    _active = true;
    ActivityLog.add("LOGIN", true, "Decoy login page on");
    Serial.printf("[LOGIN] On, port %u\n", DECOY_LOGIN_PORT);
}

void DecoyLoginModule::stop() {
    if (_busy) closeSession();
    s_server.end();
    _active = false;
    if (_cfg && !_cfg->decoyLoginEnabled) ActivityLog.add("LOGIN", true, "Decoy login page off");
}

void DecoyLoginModule::accept() {
    WiFiClient c = s_server.accept();
    if (!c) return;
    _client       = c;
    _busy         = true;
    _sessionStart = millis();
    _peer         = c.remoteIP();
    _user[0] = _pass[0] = 0;
    s_lineLen = s_bodyLen = 0;
    s_inBody = s_gotFirstLine = s_isPost = s_isFavicon = false;
    s_contentLen = s_bodyRead = 0;
    s_body[0] = 0;
}

void DecoyLoginModule::closeSession() {
    _client.stop();
    _busy = false;
}

// Copies "key=value" from the form/query into out, decoding '+' and %XX
static void grabField(const char* const keys[], uint8_t n, char* out, size_t outLen) {
    out[0] = 0;
    for (uint8_t k = 0; k < n; k++) {
        const char* p = strstr(s_body, keys[k]);
        if (!p || (p != s_body && p[-1] != '&' && p[-1] != '?')) continue;
        p += strlen(keys[k]);
        size_t w = 0;
        while (*p && *p != '&' && w < outLen - 1) {
            char c = *p++;
            if (c == '+') c = ' ';
            else if (c == '%' && isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1])) {
                char hex[3] = {p[0], p[1], 0};
                c = (char)strtol(hex, nullptr, 16);
                p += 2;
            }
            if (c >= 0x20 && c < 0x7F) out[w++] = c;
        }
        out[w] = 0;
        if (w) return;
    }
}

// Username and password from the form or the query string received so far
static void grabCredentials(char* user, size_t ul, char* pass, size_t pl) {
    s_body[s_bodyLen] = 0;
    static const char* const userKeys[] = {"username=", "user=", "login=", "email="};
    static const char* const passKeys[] = {"password=", "pass=", "pwd="};
    grabField(userKeys, 4, user, ul);
    grabField(passKeys, 3, pass, pl);
}

// Reads the request line, Content-Length and form body as they arrive (a real
// browser sends ~600 bytes of headers, so nothing big is buffered), then answers.
void DecoyLoginModule::serviceRequest() {
    if (!_client.connected() || millis() - _sessionStart > DECOY_LOGIN_TIMEOUT_MS) {
        // Never finished: a port scanner, or a login sent in pieces (or with a wrong
        // Content-Length). A started POST is still a login attempt, with what arrived.
        bool attempt = s_isPost;
        if (attempt) grabCredentials(_user, sizeof(_user), _pass, sizeof(_pass));
        report(attempt || _user[0] || _pass[0]);
        closeSession();
        return;
    }

    bool done = false;
    while (_client.available() && !done) {
        char c = (char)_client.read();

        if (s_inBody) {
            if (s_bodyLen < sizeof(s_body) - 1) s_body[s_bodyLen++] = c;
            if (++s_bodyRead >= s_contentLen) done = true;
            continue;
        }
        if (c == '\r') continue;
        if (c != '\n') {
            if (s_lineLen < sizeof(s_line) - 1) s_line[s_lineLen++] = c;
            continue;
        }

        s_line[s_lineLen] = 0;
        if (!s_gotFirstLine) {
            s_gotFirstLine = true;
            s_isPost    = strncmp(s_line, "POST", 4) == 0;
            s_isFavicon = strstr(s_line, "favicon") != nullptr;
            const char* q = strchr(s_line, '?');          // Credentials in a GET query
            if (q) {
                const char* end = strchr(q, ' ');
                size_t len = end ? (size_t)(end - q - 1) : strlen(q + 1);
                if (len > sizeof(s_body) - 1) len = sizeof(s_body) - 1;
                memcpy(s_body, q + 1, len);
                s_bodyLen = len;
            }
        } else if (s_lineLen == 0) {                     // Blank line: headers done
            if (s_isPost && s_contentLen > 0) {
                s_inBody  = true;
                s_bodyLen = 0;
            } else {
                done = true;
            }
        } else if (strncasecmp(s_line, "Content-Length:", 15) == 0) {
            int cl = atoi(s_line + 15);                     // A negative or huge length can't stall it
            s_contentLen = (uint16_t)(cl < 0 ? 0 : min(cl, 4096));
        }
        s_lineLen = 0;
    }
    if (!done) return;

    if (s_isFavicon) {   // Browsers ask for the icon automatically: not a separate visit
        _client.print(F("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n"));
        closeSession();
        return;
    }

    grabCredentials(_user, sizeof(_user), _pass, sizeof(_pass));
    bool loginAttempt = s_isPost || _user[0] || _pass[0];

    if (loginAttempt) {
        _client.print(F("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"));
        _client.print(ERROR_PAGE);
    } else {
        _client.print(F("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"));
        _client.print(LOGIN_PAGE);
    }
    report(loginAttempt);
    closeSession();
}

// Backticks would break Telegram's code formatting
static String codeSafe(const char* s) {
    String out(s);
    out.replace("`", "'");
    return out;
}

void DecoyLoginModule::report(bool loginAttempt) {
    uint32_t ip  = (uint32_t)_peer;
    uint32_t now = millis() / 1000;
    _hitCount++;

    memmove(&_recent[1], &_recent[0], sizeof(LoginHit) * (DECOY_LOGIN_RECENT - 1));
    _recent[0].t  = now;
    _recent[0].ip = ip;
    strlcpy(_recent[0].user, _user, sizeof(_recent[0].user));
    if (_recentCount < DECOY_LOGIN_RECENT) _recentCount++;

    // Anti-spam slot for this IP (or the oldest one)
    uint8_t slot = 0;
    bool found = false;
    for (uint8_t i = 0; i < 4; i++) {
        if (s_ip[i] == ip) { slot = i; found = true; break; }
        if (max(s_visitAt[i], s_loginAt[i]) < max(s_visitAt[slot], s_loginAt[slot])) slot = i;
    }
    if (!found) {
        s_ip[slot] = ip;
        s_visitAt[slot] = s_loginAt[slot] = 0;
    }
    uint32_t& last = loginAttempt ? s_loginAt[slot] : s_visitAt[slot];
    if (last != 0 && now - last < DECOY_LOGIN_REALERT_MS / 1000) return;
    last = now ? now : 1;

    String mac;
    String who = ArpScannerModule::describeIp(ip, mac);
    ActivityLog.alert("LOGIN", String(loginAttempt ? "Login attempt" : "Decoy login page opened") + " by " + who, LVL_DANGER);
    Storage.logEvent("LOGIN", (loginAttempt ? "Login attempt by " : "Visit by ") + who + " user='" + _user + "'");

    String msg = loginAttempt ? "🔴 *Decoy login page: someone tried to log in!*\n\n"
                              : "🔴 *Someone opened your decoy login page*\n\n";
    msg += "• From: " + TelegramQueueManager::escapeMarkdown(who) + "\n";
    if (mac.length()) msg += "• MAC: `" + mac + "`\n";
    if (_user[0]) msg += "• Username tried: `" + codeSafe(_user) + "`\n";
    if (_pass[0]) msg += "• Password tried: `" + codeSafe(_pass) + "`\n";
    msg += loginAttempt
        ? "\nThey only got a meaningless error page. Nobody at home should ever log in there: "
          "it's very likely an uninvited visitor or a compromised device. Disconnect devices you don't know and change your Wi-Fi password."
        : "\nNobody at home has a reason to open this page. If it wasn't you testing, keep an eye on this device.";
    TelegramQueue.enqueue(msg, LVL_DANGER);
}
