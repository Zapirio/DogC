#pragma once
#include <Arduino.h>
#include "config.h"

// Severity shown with an icon in the dashboard: ✅ OK, ⚠️ warning, 🔴 danger
enum AlertLevel : uint8_t {
    LVL_OK     = 0,
    LVL_WARN   = 1,
    LVL_DANGER = 2
};

// Lightweight in-RAM feed shown at the top of the dashboard.
// Uses fixed-size buffers (no heap allocations), so any module can call it safely.
// Activity (newest first): a check that gives the same result as that source's last line
// moves that line to the top with the new time, instead of adding one more; each source
// keeps at most ACTIVITY_PER_SRC lines, so a frequent check (the network listener every
// 5 minutes) can't push the others out. Alerts: consecutive identical alerts are merged
// with a repeat counter.
struct ActivityEntry {
    uint32_t t;        // Uptime in seconds when the entry was (last) recorded
    uint16_t repeat;   // How many times this message was repeated in a row
    uint8_t  level;    // AlertLevel
    char     src[7];   // Short source tag (e.g. "ARP", "PORTS", "TG")
    char     msg[ACTIVITY_MSG_LEN];
};

class ActivityLogManager {
public:
    // Records the outcome of a task (shown in the "Activity" feed). ok=false -> warning
    void add(const char* src, bool ok, const String& msg) { note(src, ok ? LVL_OK : LVL_WARN, msg); }
    void note(const char* src, AlertLevel level, const String& msg);

    // Records a security alert (shown in the "Alerts" list)
    void alert(const char* src, const String& msg, AlertLevel level = LVL_WARN);

    // Appends "act":[...],"alr":[...],"alTotal":n to a JSON object being built
    void appendJson(String& out) const;

    uint32_t alertTotal() const { return _alertTotal; }   // Alerts since boot
    void clearAlerts() { _alrCount = 0; }                  // "Clear" on the dashboard (the total stays)

private:
    ActivityEntry _act[ACTIVITY_LOG_SIZE];   // newest first (index 0)
    ActivityEntry _alr[ALERT_LOG_SIZE];
    uint8_t _actCount = 0;
    uint8_t _alrHead = 0, _alrCount = 0;
    uint32_t _alertTotal = 0;

    static void push(ActivityEntry* buf, uint8_t size, uint8_t& head, uint8_t& count,
                     const char* src, uint8_t level, const String& msg);
    static void appendArray(String& out, const ActivityEntry* buf, uint8_t size,
                            uint8_t head, uint8_t count);
};

extern ActivityLogManager ActivityLog;
