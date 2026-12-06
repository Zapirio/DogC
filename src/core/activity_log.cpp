#include "core/activity_log.h"
#include "core/json_util.h"
#include "core/nas_link.h"

ActivityLogManager ActivityLog;

void ActivityLogManager::note(const char* src, AlertLevel level, const String& msg) {
    push(_act, ACTIVITY_LOG_SIZE, _actHead, _actCount, src, level, msg);
}

void ActivityLogManager::alert(const char* src, const String& msg, AlertLevel level) {
    _alertTotal++;
    push(_alr, ALERT_LOG_SIZE, _alrHead, _alrCount, src, level, msg);
}

void ActivityLogManager::push(ActivityEntry* buf, uint8_t size, uint8_t& head, uint8_t& count,
                              const char* src, uint8_t level, const String& msg) {
    uint32_t now = millis() / 1000;

    if (count > 0) {
        // Merge with the newest entry if it is the exact same message
        ActivityEntry& last = buf[head];
        if (last.level == level &&
            strncmp(last.src, src, sizeof(last.src) - 1) == 0 &&
            strncmp(last.msg, msg.c_str(), sizeof(last.msg) - 1) == 0) {
            last.t = now;
            if (last.repeat < 9999) last.repeat++;
            return;
        }
        head = (head + 1) % size;
    }
    NasLink::capture('A', level, src, msg.c_str());   // Copy for the NAS log (if NAS Backup is on)

    ActivityEntry& e = buf[head];
    e.t      = now;
    e.repeat = 1;
    e.level  = level;
    strlcpy(e.src, src, sizeof(e.src));
    strlcpy(e.msg, msg.c_str(), sizeof(e.msg));
    if (count < size) count++;
}

void ActivityLogManager::appendArray(String& out, const ActivityEntry* buf, uint8_t size,
                                     uint8_t head, uint8_t count) {
    out += '[';
    for (uint8_t i = 0; i < count; i++) {
        const ActivityEntry& e = buf[(head + size - i) % size];  // newest first
        if (i > 0) out += ',';
        out += F("{\"t\":");
        out += e.t;
        out += F(",\"n\":");
        out += e.repeat;
        out += F(",\"lv\":");
        out += e.level;
        out += F(",\"src\":\"");
        jsonAppendEscaped(out, e.src);
        out += F("\",\"msg\":\"");
        jsonAppendEscaped(out, e.msg);
        out += F("\"}");
    }
    out += ']';
}

void ActivityLogManager::appendJson(String& out) const {
    out += F("\"act\":");
    appendArray(out, _act, ACTIVITY_LOG_SIZE, _actHead, _actCount);
    out += F(",\"alr\":");
    appendArray(out, _alr, ALERT_LOG_SIZE, _alrHead, _alrCount);
    out += F(",\"alTotal\":");
    out += _alertTotal;
}
