// The dashboard feed. Like the real one, every entry is also copied to the NAS log.
#pragma once
#include <Arduino.h>
#include <vector>
#include "config.h"

enum AlertLevel : uint8_t { LVL_OK = 0, LVL_WARN = 1, LVL_DANGER = 2 };
namespace NasLink { void capture(char kind, uint8_t level, const char* src, const char* msg); }

class ActivityLogManager {
public:
    std::vector<std::string> lines;
    void add(const char* src, bool ok, const String& msg) { note(src, ok ? LVL_OK : LVL_WARN, msg); }
    void note(const char* src, AlertLevel lv, const String& msg) {
        lines.push_back(std::string(src) + ": " + msg.s);
        if (simVerbose) printf("      [dog] %s: %s\n", src, msg.c_str());
        NasLink::capture('A', lv, src, msg.c_str());
    }
    void alert(const char* src, const String& msg, AlertLevel lv = LVL_WARN) { note(src, lv, msg); }
};
extern ActivityLogManager ActivityLog;
