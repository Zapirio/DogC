#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// Two checks built on the network scan (ARP):
//
// 🧪 Risky services on the home devices (default on, works without Telegram)
//    Once a day DogC tries a few ports that should not be open on a home
//    device (Telnet, network ADB = 🔴; FTP, remote desktop, VNC, MQTT = ⚠️). One
//    port per step, short timeouts. The router is left out (it has its own check).
//    New findings: Telegram (once per device + port, remembered in flash and on
//    the NAS); every finding: badge in the device list + activity log.
//
// 🌙 Unknown device at night (default on, needs Telegram: it is an instant alert)
//    An untrusted device that *arrives* between 00:00 and 06:00 (local time),
//    i.e. was not seen for at least an hour, is reported 🔴, at most once a night
//    per device. Needs the clock from the internet.
#define LANP_PORTS 7

class LanWatchModule {
public:
    static void begin(SystemConfig* cfg);

    // --- Risky services (scheduler task) ---
    static bool isDue();          // Only after Start (runNow): automatic rounds got DogC blocked by modems
    static void runNow()        { _runNow = true; }
    static bool runNowPending() { return _runNow; }
    static void cancelRunNow()  { _runNow = false; }
    static bool runStep();
    static void abort();
    static uint8_t  progress();
    static uint32_t etaSec();     // Seconds left in the running round (one port every PROBE_GAP_MS)
    static uint32_t getLastCheckSec() { return _lastSec; }
    static uint8_t  maskOf(const uint8_t* mac);            // Bits of the ports open on that device
    static String   servicesOf(uint8_t mask);              // "Telnet, FTP"
    static uint8_t  levelOf(uint8_t mask);                 // AlertLevel of those services
    static uint8_t  foundCount();                           // Devices with something open
    static uint8_t  dangerCount();                          // ... with a 🔴 service

    // --- Night watch (called by the network scan) ---
    static bool nightNow();                                 // 00:00-06:00 local time, clock known
    static bool nightActive();                              // ...and the night watch is on, with Telegram
    // After each scan. newMacs: devices the scan reports as new right now (not repeated here)
    static void onScan(const uint8_t* const* newMacs, uint8_t newCount);

private:
    static SystemConfig* _cfg;
    static uint32_t _lastSec;
    static bool _runNow;
};
