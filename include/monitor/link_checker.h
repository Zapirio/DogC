#pragma once
#include <Arduino.h>
#include "config.h"

// Link state shown in the dashboard
enum LinkState : uint8_t { LINK_UNKNOWN = 0, LINK_UP = 1, LINK_DOWN = 2, LINK_WARN = 3 };

// Extra problem found on a link that answers
enum LinkIssue : uint8_t {
    ISSUE_NONE = 0,
    ISSUE_CERT_INVALID,    // Certificate not trusted / wrong name: visitors may see a security warning
    ISSUE_CERT_EXPIRED,    // Browsers block the site: counts as down
    ISSUE_CERT_EXPIRING,   // Expires within LINK_CERT_WARN_DAYS
    ISSUE_SLOW             // Answered, but very slowly
};

#define LINK_CERT_WARN_DAYS 14
#define LINK_SLOW_MS        4000

struct LinkStatus {
    int16_t  code;       // Last HTTP status code (negative = no answer)
    uint16_t ms;         // Response time
    uint8_t  state;      // LinkState
    uint8_t  issue;      // LinkIssue
    int16_t  certDays;   // Days until the certificate expires (INT16_MIN = unknown)
};

// Checks the user's URLs, one per scheduler step (each check can take a few seconds).
//  - HTTPS certificates are verified with the built-in root store, and their expiry
//    date is checked (the TLS library doesn't, so we do it with the NTP clock)
//  - Redirects (3xx) count as online; a link is retried once before calling it down
//  - After a full pass, ONE Telegram message lists what changed (down, warnings,
//    back to normal): no repeats while nothing changes
class LinkCheckerModule {
public:
    static bool runStep();                    // Scheduler step, true when the pass is complete
    static void abort() { _running = false; _retrying = false; }   // Scheduler time budget
    static uint8_t getProgressPercent();

    static uint8_t getCount() { return _count; }
    static const LinkStatus& getStatus(uint8_t i) { return _status[i]; }
    static uint8_t getDownCount();
    static uint8_t getWarnCount();
    static uint32_t getLastPassSec() { return _lastPassSec; }

    // Call after adding/removing a link (indexes change)
    static void onListChanged();      // The list was edited: what was reported is forgotten
    static void begin();              // At boot: counts the links, reads what was already reported

    static bool parseLine(const String& line, String& name, String& url);
    static String describe(const LinkStatus& st);

private:
    static LinkStatus _status[MAX_LINKS];
    static uint8_t  _notified[MAX_LINKS];   // state/issue already reported to the user
    static uint8_t  _count;
    static bool     _running;
    static uint8_t  _idx;
    static bool     _retrying;
    static uint32_t _retryAt;      // When the second try of a failed link may run
    static uint32_t _lastPassSec;

    static void check(const String& url, LinkStatus& st);
    static bool isUp(int code);
    static void finishPass();
};
