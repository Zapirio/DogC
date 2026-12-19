#include "core/activity_log.h"
#include "core/json_util.h"
#include "core/nas_link.h"

ActivityLogManager ActivityLog;

void ActivityLogManager::note(const char* src, AlertLevel level, const String& msg) {
    // Lines of this source; the same result as its last one: that line goes (it comes back on top)
    int same = -1, mine = 0, oldest = -1;
    for (uint8_t i = 0; i < _actCount; i++) {
        const ActivityEntry& e = _act[i];
        if (strncmp(e.src, src, sizeof(e.src) - 1) != 0) continue;
        if (mine == 0 && e.level == level && strncmp(e.msg, msg.c_str(), sizeof(e.msg) - 1) == 0) same = i;
        mine++;
        oldest = i;
    }
    if (same < 0) NasLink::capture('A', level, src, msg.c_str());   // Copy for the NAS log (only news)
    int drop = same >= 0 ? same : mine >= ACTIVITY_PER_SRC ? oldest : _actCount >= ACTIVITY_LOG_SIZE ? ACTIVITY_LOG_SIZE - 1 : -1;
    if (drop >= 0) {
        memmove(&_act[drop], &_act[drop + 1], sizeof(ActivityEntry) * (_actCount - drop - 1));
        _actCount--;
    }
    memmove(&_act[1], &_act[0], sizeof(ActivityEntry) * _actCount);
    ActivityEntry& e = _act[0];
    e.t      = millis() / 1000;
    e.repeat = 1;
    e.level  = level;
    strlcpy(e.src, src, sizeof(e.src));
    strlcpy(e.msg, msg.c_str(), sizeof(e.msg));
    _actCount++;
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

static void appendOne(String& out, const ActivityEntry& e, bool comma) {
    if (comma) out += ',';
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

void ActivityLogManager::appendArray(String& out, const ActivityEntry* buf, uint8_t size,
                                     uint8_t head, uint8_t count) {
    out += '[';
    for (uint8_t i = 0; i < count; i++) appendOne(out, buf[(head + size - i) % size], i > 0);  // newest first
    out += ']';
}

void ActivityLogManager::appendJson(String& out) const {
    out += F("\"act\":[");
    for (uint8_t i = 0; i < _actCount; i++) appendOne(out, _act[i], i > 0);   // already newest first
    out += F("],\"alr\":");
    appendArray(out, _alr, ALERT_LOG_SIZE, _alrHead, _alrCount);
    out += F(",\"alTotal\":");
    out += _alertTotal;
}
