#pragma once
#include <Arduino.h>
#include <vector>
#include "core/activity_log.h"
extern bool simTg, simClock;
extern time_t simLocal;
struct TelegramQueueManager {
    bool isConfigured() const { return simTg; }
    static bool clockSynced() { return simClock; }
    time_t localNow() const { return simClock ? simLocal : 0; }
    std::vector<std::pair<int, std::string>> sent;   // level, text
    bool enqueue(const String& t, AlertLevel lv) { sent.push_back({lv, t.s}); if (simVerbose) printf("      [telegram %d] %s\n", lv, t.c_str()); return true; }
    static String escapeMarkdown(const String& in) {
        String o; for (char c : in) { if (c == '_' || c == '*' || c == '`' || c == '[') o += '\\'; o += c; } return o;
    }
};
extern TelegramQueueManager TelegramQueue;
