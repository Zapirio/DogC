#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include "config.h"
#include "core/storage.h"

#define NG_MAX_COPIES  4    // Suspicious access points remembered for the dashboard
#define NG_MAX_KNOWN  6    // Own access points (router + mesh/extenders) learned at first scan
#define NG_DNS_HOST   "one.one.one.one"   // Cloudflare: must resolve to 1.1.1.1 / 1.0.0.1

// Network integrity checks, all opt-in and Telegram-only:
//  - Wi-Fi lookalikes: a nearby access point uses your Wi-Fi name. The first scan learns
//    your own access points (router, mesh nodes, extenders); later, a NEW one with
//    your name is a warning, and an OPEN one with your name is a danger (classic
//    made to get the Wi-Fi password).
//  - Router identity: the router (gateway) suddenly answers from a different MAC,
//    a sign that another device answers for it. The real MAC is saved in flash.
//  - DNS check: a host with a fixed, well-known address resolves elsewhere.
// Runs as a cooperative scheduler task (async Wi-Fi scan, one action per step).
class NetGuardModule {
public:
    static void begin(SystemConfig* cfg);
    static bool isDue();          // Any enabled check is due now
    static bool runStep();        // One action per call; true when the due checks are done
    static void abort();          // Stops cleanly (used by the scheduler's time budget)

    // Dashboard
    static uint8_t getCopyCount() { return _copyCount; }
    static const String& getCopy(uint8_t i) { return _copies[i]; }
    static uint8_t getKnownCount() { return _knownCount; }
    static bool gatewayMacKnown() { return _gwMacKnown; }
    static String getGatewayMac();
    static bool routerIdAlarm() { return _routerIdAlarm; }
    static int8_t getDnsState() { return _dnsState; }   // -1 unknown, 0 ok, 1 suspicious
    static const String& getDnsInfo() { return _dnsInfo; }

    // Called when the user turns a check on: re-learn what "normal" looks like
    static void resetGatewayBaseline();
    static void resetCopyBaseline();

private:
    enum Phase : uint8_t { PH_IDLE, PH_COPY_WAIT, PH_ROUTER_ID, PH_DNS };
    static SystemConfig* _cfg;
    static Phase _phase;
    static bool _doCopy, _doRouterId, _doDns;
    static unsigned long _lastCopyMs, _lastRouterIdMs, _lastDnsMs;
    static unsigned long _copyStartMs;

    static String   _copies[NG_MAX_COPIES];
    static uint8_t  _copyCount;
    static String   _copySig;            // Last alerted set (alert only on change)
    static uint8_t  _known[NG_MAX_KNOWN][6];
    static uint8_t  _knownCount;

    static uint8_t _gwMac[6];
    static bool    _gwMacKnown;
    static bool    _routerIdAlarm;

    static int8_t _dnsState;
    static String _dnsInfo;

    static void startCopyScan();
    static void finishCopyScan();
    static bool isKnown(const uint8_t* bssid);
    static void saveKnown();
    static void checkRouterId();
    static void checkDns();
    static bool readGatewayMac(uint8_t* out);
};
