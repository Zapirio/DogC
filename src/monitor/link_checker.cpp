#include "monitor/link_checker.h"
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/mem_guard.h"

#define MBEDTLS_X509_VERIFY_FAILED (-0x2700)

LinkStatus LinkCheckerModule::_status[MAX_LINKS];
uint8_t  LinkCheckerModule::_notified[MAX_LINKS] = {0};
uint8_t  LinkCheckerModule::_count = 0;
bool     LinkCheckerModule::_running = false;
uint8_t  LinkCheckerModule::_idx = 0;
bool     LinkCheckerModule::_retrying = false;
uint32_t LinkCheckerModule::_retryAt = 0;
static const uint32_t LINK_RETRY_PAUSE_MS = 8000UL;   // Pause before checking a failed link again
uint32_t LinkCheckerModule::_lastPassSec = 0;

// ============================================================================
// HELPERS
// ============================================================================
bool LinkCheckerModule::parseLine(const String& line, String& name, String& url) {
    int sep = line.indexOf('|');
    if (sep < 0) return false;
    name = line.substring(0, sep);
    url  = line.substring(sep + 1);
    int sep2 = url.indexOf('|');          // Ignore extra fields from older formats
    if (sep2 >= 0) url = url.substring(0, sep2);
    name.trim();
    url.trim();
    if (name.length() == 0) name = url;
    return url.startsWith("http://") || url.startsWith("https://");
}

// Online = the site answers: 2xx, redirects (3xx), and "access restricted" codes
// (401/403/405/429) that many sites return to bots while they are perfectly up.
bool LinkCheckerModule::isUp(int code) {
    if (code >= 200 && code < 400) return true;
    return code == 401 || code == 403 || code == 405 || code == 429;
}

static String days(int d) {
    return String(d) + (d == 1 ? " day" : " days");
}

String LinkCheckerModule::describe(const LinkStatus& st) {
    int code = st.code;
    switch (st.issue) {
        case ISSUE_CERT_EXPIRED:
            return "Certificate expired " + (st.certDays == -1 ? String("yesterday") : days(-st.certDays) + " ago") +
                   ": browsers block the site";
        case ISSUE_CERT_INVALID:
            return "Online, but its certificate isn't trusted: visitors may see a security warning";
        case ISSUE_CERT_EXPIRING:
            return "Online · certificate expires " + (st.certDays == 0 ? String("today") : "in " + days(st.certDays)) +
                   ": renew it";
        case ISSUE_SLOW:
            return "Online but very slow (" + String(st.ms / 1000.0f, 1) + " s)";
        default:
            break;
    }
    if (code >= 200 && code < 300) return "OK (" + String(code) + ")";
    if (code >= 300 && code < 400) return "Redirect (" + String(code) + "), online";
    if (code == 401 || code == 403) return "Online, access restricted (" + String(code) + ")";
    if (code == 404) return "Page not found (404)";
    if (code == 410) return "Page removed (410)";
    if (code == 429) return "Online, too many requests (429)";
    if (code >= 500) return "Server error (" + String(code) + ")";
    if (code >= 400) return "Error " + String(code);
    if (code == HTTPC_ERROR_CONNECTION_REFUSED) return "No response (connection failed)";
    if (code == HTTPC_ERROR_READ_TIMEOUT) return "No response (timeout)";
    return "No response";
}

uint8_t LinkCheckerModule::getDownCount() {
    uint8_t n = 0;
    for (uint8_t i = 0; i < _count; i++) n += _status[i].state == LINK_DOWN;
    return n;
}

uint8_t LinkCheckerModule::getWarnCount() {
    uint8_t n = 0;
    for (uint8_t i = 0; i < _count; i++) n += _status[i].state == LINK_WARN;
    return n;
}

uint8_t LinkCheckerModule::getProgressPercent() {
    if (!_running || _count == 0) return 100;
    return (uint8_t)((_idx * 100U) / _count);
}

void LinkCheckerModule::onListChanged() {
    _count = Storage.countLines(PATH_LINKS);
    if (_count > MAX_LINKS) _count = MAX_LINKS;
    memset(_status, 0, sizeof(_status));
    memset(_notified, 0, sizeof(_notified));
    for (uint8_t i = 0; i < MAX_LINKS; i++) _status[i].certDays = INT16_MIN;
    _running = false;
    _retrying = false;
    LittleFS.remove(PATH_LINK_SEEN);
}

// What was reported for each link is kept in flash (one byte per link), so a
// restart doesn't repeat "link down" for a problem already known
void LinkCheckerModule::begin() {
    _count = Storage.countLines(PATH_LINKS);
    if (_count > MAX_LINKS) _count = MAX_LINKS;
    memset(_status, 0, sizeof(_status));
    for (uint8_t i = 0; i < MAX_LINKS; i++) _status[i].certDays = INT16_MIN;
    memset(_notified, 0, sizeof(_notified));
    File f = LittleFS.open(PATH_LINK_SEEN, FILE_READ);
    if (f) { f.read(_notified, sizeof(_notified)); f.close(); }
}

static void saveNotified(const uint8_t* n, size_t len) {
    File f = LittleFS.open(PATH_LINK_SEEN, FILE_WRITE);
    if (f) { f.write(n, len); f.close(); }
}

// Days since 1970-01-01 for a calendar date (no timegm() needed)
static int32_t daysFromCivil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int32_t)doe - 719468;
}

// GET without following redirects and without reading the body.
// verify: check the certificate with the built-in root store; certDays/certFail are filled when given.
static int fetch(const String& url, bool verify, int16_t* certDays, bool* certFail) {
    HTTPClient http;
    http.setConnectTimeout(5000);
    http.setTimeout(6000);
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);   // A redirect means "online"
    http.setUserAgent("Mozilla/5.0 (compatible; DogC link check)");

    int code;
    if (url.startsWith("https://")) {
        WiFiClientSecure client;
        if (verify) client.useBuiltinCACertBundle();
        else client.setInsecure();
        if (!http.begin(client, url)) return HTTPC_ERROR_CONNECTION_REFUSED;
        code = http.GET();

        // Expiry date of the site's certificate (read while the connection is open)
        if (code > 0 && certDays && TelegramQueueManager::clockSynced()) {
            const mbedtls_x509_crt* crt = client.getPeerCertificate();
            if (crt) {
                int32_t expiry = daysFromCivil(crt->valid_to.year, crt->valid_to.mon, crt->valid_to.day);
                int32_t today  = (int32_t)(time(nullptr) / 86400);
                *certDays = (int16_t)constrain(expiry - today, -9999, 9999);
            }
        }
        http.end();
        if (code < 0 && certFail) {
            char err[8];
            *certFail = client.lastError(err, sizeof(err)) == MBEDTLS_X509_VERIFY_FAILED;
        }
    } else {
        WiFiClient client;
        if (!http.begin(client, url)) return HTTPC_ERROR_CONNECTION_REFUSED;
        code = http.GET();
        http.end();
    }
    return code;
}

void LinkCheckerModule::check(const String& url, LinkStatus& st) {
    st.issue    = ISSUE_NONE;
    st.certDays = INT16_MIN;
    unsigned long start = millis();

    bool certFail = false;
    st.code = fetch(url, true, &st.certDays, &certFail);
    if (certFail) {
        // Untrusted certificate: is the site at least reachable?
        st.code = fetch(url, false, nullptr, nullptr);
        if (isUp(st.code)) st.issue = ISSUE_CERT_INVALID;
    }
    st.ms = (uint16_t)min(millis() - start, 65535UL);

    bool up = isUp(st.code);
    if (up && st.issue == ISSUE_NONE && st.certDays != INT16_MIN) {
        if (st.certDays < 0) st.issue = ISSUE_CERT_EXPIRED;
        else if (st.certDays <= LINK_CERT_WARN_DAYS) st.issue = ISSUE_CERT_EXPIRING;
    }
    if (up && st.issue == ISSUE_NONE && st.ms > LINK_SLOW_MS) st.issue = ISSUE_SLOW;

    if (!up || st.issue == ISSUE_CERT_EXPIRED) st.state = LINK_DOWN;
    else st.state = st.issue == ISSUE_NONE ? LINK_UP : LINK_WARN;
}

// ============================================================================
// SCHEDULER STEP
// ============================================================================
bool LinkCheckerModule::runStep() {
    if (!_running) {
        _count = Storage.countLines(PATH_LINKS);
        if (_count > MAX_LINKS) _count = MAX_LINKS;
        if (_count == 0) return true;          // Nothing to check
        if (!NetManager.isUplinkConnected()) {
            ActivityLog.add("LINKS", false, "Skipped: Wi-Fi not connected");
            return true;
        }
        _idx      = 0;
        _retrying = false;
        _running  = true;
        return false;
    }

    if (!NetManager.isUplinkConnected()) {
        _running = false;
        ActivityLog.add("LINKS", false, "Check stopped: Wi-Fi connection lost");
        return true;
    }

    if (_idx >= _count) {
        finishPass();
        return true;
    }

    if (_retrying && (long)(millis() - _retryAt) < 0) return false;   // Pause before the second try

    String line, name, url;
    if (!Storage.readLine(PATH_LINKS, _idx, line) || !parseLine(line, name, url)) {
        _idx++;
        return false;
    }

    // HTTPS needs TLS memory: if it's short right now, keep the previous result and move on
    if (url.startsWith("https://") && !tlsMemoryOk()) {
        ActivityLog.add("LINKS", false, "Low RAM, skipped " + name + " this time");
        _idx++;
        return false;
    }

    LinkStatus st;
    check(url, st);

    // Retry once, after a short pause, before calling a link "down" (a single
    // hiccup is not an outage). The pause doesn't block: the step just returns.
    if (!isUp(st.code) && !_retrying) {
        _retrying = true;
        _retryAt  = millis() + LINK_RETRY_PAUSE_MS;
        return false;
    }
    _retrying = false;

    _status[_idx] = st;
    Serial.printf("[LINKS] %s -> %d (%u ms, issue %u, cert %d days)\n", url.c_str(), st.code, st.ms, st.issue, st.certDays);
    _idx++;
    return false;
}

void LinkCheckerModule::finishPass() {
    _running     = false;
    _lastPassSec = millis() / 1000;

    uint8_t down = getDownCount(), warn = getWarnCount();
    if (down)      ActivityLog.note("LINKS", LVL_DANGER, String(down) + " of " + String(_count) + " links down");
    else if (warn) ActivityLog.note("LINKS", LVL_WARN, String(warn) + " link(s) need attention");
    else           ActivityLog.note("LINKS", LVL_OK, "All " + String(_count) + " links online");

    // What changed since the last message? (unknown -> fine is not news)
    bool changed = false, recovered = false;
    for (uint8_t i = 0; i < _count; i++) {
        uint8_t key  = _status[i].state * 16 + _status[i].issue;
        uint8_t prev = _notified[i];
        if (_status[i].state == LINK_UNKNOWN || key == prev) continue;
        bool wasProblem = (prev >> 4) == LINK_DOWN || (prev >> 4) == LINK_WARN;
        bool isProblem  = _status[i].state != LINK_UP;
        if (isProblem || wasProblem) changed = true;
        if (wasProblem && !isProblem) recovered = true;
    }
    uint8_t before[MAX_LINKS];
    memcpy(before, _notified, sizeof(before));
    if (!changed) {
        for (uint8_t i = 0; i < _count; i++) {
            if (_status[i].state != LINK_UNKNOWN) _notified[i] = _status[i].state * 16 + _status[i].issue;
        }
        if (memcmp(before, _notified, sizeof(before))) saveNotified(_notified, sizeof(_notified));
        return;
    }

    // One message for the whole pass: everything currently wrong + what got fixed
    String downList, warnList, okList;
    for (uint8_t i = 0; i < _count; i++) {
        const LinkStatus& st = _status[i];
        if (st.state == LINK_UNKNOWN) continue;
        bool wasProblem = (_notified[i] >> 4) == LINK_DOWN || (_notified[i] >> 4) == LINK_WARN;
        String line, name, url;
        if (!Storage.readLine(PATH_LINKS, i, line) || !parseLine(line, name, url)) continue;
        String safeName = TelegramQueueManager::escapeMarkdown(name);
        if (st.state == LINK_DOWN) {
            downList += "• " + safeName + ": " + describe(st) + "\n  " + TelegramQueueManager::escapeMarkdown(url) + "\n";
        } else if (st.state == LINK_WARN) {
            warnList += "• " + safeName + ": " + describe(st) + "\n";
        } else if (wasProblem) {
            okList += "• " + safeName + "\n";
        }
        _notified[i] = st.state * 16 + st.issue;
    }

    String msg;
    AlertLevel level;
    if (down) {
        level = LVL_DANGER;
        msg = "🔴 *Link check: " + String(down) + " of " + String(_count) + " links down*\n\n" + downList;
        ActivityLog.alert("LINKS", String(down) + " link" + (down == 1 ? " is" : "s are") + " down", LVL_DANGER);
    } else if (warn) {
        level = LVL_WARN;
        msg = "⚠️ *Link check: " + String(warn) + " link" + (warn == 1 ? " needs" : "s need") + " attention*\n";
        ActivityLog.alert("LINKS", String(warn) + " link(s) need attention", LVL_WARN);
    } else {
        level = LVL_OK;
        msg = "✅ *All your links are fine again*\n";
        ActivityLog.alert("LINKS", "All links are fine again", LVL_OK);
    }
    if (warnList.length()) msg += (down ? "\n⚠️ *Needs attention:*\n" : "\n") + warnList;
    if (okList.length() && recovered) msg += "\n✅ *Back to normal:*\n" + okList;
    TelegramQueue.enqueue(msg, level);   // Ignored if Telegram isn't set up
    saveNotified(_notified, sizeof(_notified));
}
