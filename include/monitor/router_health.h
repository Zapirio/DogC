#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

#define HEALTH_WINDOW 12   // Samples evaluated (12 x 5 s = last minute)

// Router health / overload checker: pings the router every 5 seconds (ESP-IDF async
// ping, its own tiny task) and raises an alert when the router stops answering
// or becomes very slow for about a minute - typical of a flood of traffic,
// an overload or an outage. Needs Telegram; alerts sent while the connection is
// down are delivered as soon as it comes back.
class RouterHealthModule {
public:
    static void begin(SystemConfig* cfg) { _cfg = cfg; }
    static void loop();

    static bool isActive() { return _session != nullptr; }
    static bool isInTrouble() { return _trouble; }
    static uint8_t getLossPercent() { return _lossPct; }
    static int16_t getLatencyMs() { return _medianMs; }      // -1 = no data
    static int16_t getBaselineMs() { return _baselineMs; }   // Normal latency learned over time

private:
    static SystemConfig* _cfg;
    static void* _session;
    static unsigned long _lastEvalMs;

    static uint8_t  _lossPct;
    static int16_t  _medianMs;
    static int16_t  _baselineMs;
    static bool     _trouble;
    static uint8_t  _badEvals;
    static uint8_t  _goodEvals;
    static unsigned long _troubleSince;
    static uint8_t  _worstLoss;
    static int16_t  _worstMs;
    static unsigned long _downSince;   // Wi-Fi/router unreachable since (0 = connected)

    static void start();
    static void stop();
    static void evaluate();
};
