#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClient.h>
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"

#define TOP_PORTS_COUNT 60

// Plain-language description of a TCP service, for non-expert users
struct PortInfo {
    uint16_t    port;
    AlertLevel  level;   // LVL_OK = normal for a router, LVL_WARN = worth a look, LVL_DANGER = should be off
    const char* name;
    const char* note;
};

class PortScannerModule {
public:
    // Scheduler step: checks a few of the Top 60 TCP ports on the router per call.
    // Returns true when the scan is complete.
    static bool runFastScanStep();
    static uint32_t getFastEtaSec();       // Seconds left in the running quick check (0: none)
    static uint8_t getFastProgressPercent();
    static void abortFastScan() { _fastRunning = false; }   // Used by the scheduler's time budget

    // Results of the last completed fast scan (for the Web UI)
    static uint32_t getLastScanSec() { return _lastScanSec; }   // Uptime seconds, 0 = never
    static IPAddress getLastTarget() { return _lastTarget; }
    static uint8_t getOpenCount() { return _openCount; }
    static uint16_t getOpenPort(uint8_t i) { return _openPorts[i]; }
    static AlertLevel getVerdictLevel();
    static const char* getVerdictText();
    static const PortInfo& getPortInfo(uint16_t port);

    // Deep scan: all 65,535 router ports, slowly in idle time, only when the user starts it.
    // Pause keeps the progress (even after a restart); a finished round stops by itself.
    static void setDeepEnabled(bool on);
    static void deepRestart();    // From port 1 again, forgetting this round's findings
    // Sent once after Telegram is paired (also from the network scan: the ports may never be checked)
    static void sendFirstReport();
    static void stepIdleScan();   // Hook for Scheduler.registerIdleStepTask()
    static bool isDeepEnabled() { return _deepEnabled; }
    static uint32_t getDeepPort() { return _deepPort; }
    static uint8_t getDeepProgressPercent();
    static uint8_t getDeepFoundCount() { return _deepFoundCount; }
    static uint16_t getDeepFound(uint8_t i) { return _deepFound[i]; }
    static uint32_t getDeepCycles() { return _deepCycles; }
    static const String& getDeepLastCycle() { return _deepLast; }   // CSV of ports found by the last full cycle

private:
    // Deep scan
    static bool     _deepEnabled;
    static uint32_t _deepPort;
    static unsigned long _deepNextMs;
    static uint16_t _deepSinceSave;
    static uint16_t _deepFound[24];
    static uint8_t  _deepFoundCount;
    static String   _deepLast;
    static uint32_t _deepCycles;
    static bool isTopPort(uint16_t port);
    static String deepFoundCsv();
    static void finishDeepCycle();

    // Last completed fast scan
    static uint16_t  _openPorts[TOP_PORTS_COUNT];
    static uint8_t   _openCount;
    static IPAddress _lastTarget;
    static uint32_t  _lastScanSec;
    static String    _lastDangerSet;   // Dangerous ports already alerted (avoids repeating the same alert)

    // Fast scan in progress
    static bool      _fastRunning;
    static IPAddress _fastTarget;
    static uint8_t   _fastIndex;
    static uint16_t  _scanPorts[TOP_PORTS_COUNT];
    static uint8_t   _scanCount;
    static void finishFastScan();

    static bool checkTcpPort(const IPAddress& ip, uint16_t port, uint16_t timeoutMs = 180);
    static String getServiceName(uint16_t port);
};
