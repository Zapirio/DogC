#pragma once
#include <Arduino.h>
#include <vector>
enum AlertLevel : uint8_t { LVL_OK = 0, LVL_WARN = 1, LVL_DANGER = 2 };
struct ActivityLogManager {
    std::vector<std::string> lines;
    void note(const char* src, AlertLevel lv, const String& m) { lines.push_back(std::string(src) + " " + std::to_string(lv) + " " + m.s); if (simVerbose) printf("      [log] %s: %s\n", src, m.c_str()); }
    void add(const char* src, bool ok, const String& m) { note(src, ok ? LVL_OK : LVL_WARN, m); }
    void alert(const char* src, const String& m, AlertLevel lv = LVL_WARN) { note(src, lv, m); }
};
extern ActivityLogManager ActivityLog;
