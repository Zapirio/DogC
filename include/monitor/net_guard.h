#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include "config.h"
#include "core/storage.h"

#define NG_MAX_ROGUE  4    // Suspicious access points remembered for the dashboard
#define NG_MAX_KNOWN  6    // Own access points (router + mesh/extenders) learned at first scan
#define NG_DNS_HOST   "one.one.one.one"   // Cloudflare: must resolve to 1.1.1.1 / 1.0.0.1

// Network integrity checks, all opt-in and Telegram-only:
//  - Evil Twin: a nearby access point uses your Wi-Fi name. The first scan learns
//    your own access points (router, mesh nodes, extenders); later, a NEW one with
//    your name is a warning, and an OPEN one with your name is a danger (classic
//    trap to steal the Wi-Fi password).
//  - MITM watchout: the router (gateway) suddenly answers from a different MAC,
//    a sign of ARP poisoning / man-in-the-middle. The real MAC is saved in flash.
//  - DNS hijack: a host with a fixed, well-known address resolves elsewhere.
// Runs as a cooperative scheduler task (async Wi-Fi scan, one action per step).
class NetGuardModule {
public:
    static void begin(SystemConfig* cfg);
    static bool isDue();          // Any enabled check is due now
    static bool runStep();        // One action per call; true when the due checks are done
    static void abort();          // Stops cleanly (used by the scheduler's time budget)

    // Dashboard
    static uint8_t getRogueCount() { return _rogueCount; }
    static const String& getRogue(uint8_t i) { return _rogue[i]; }
    static uint8_t getKnownCount() { return _knownCount; }
    static bool gatewayMacKnown() { return _gwMacKnown; }
    static String getGatewayMac();
    static bool mitmAlarm() { return _mitmAlarm; }
    static int8_t getDnsState() { return _dnsState; }   // -1 unknown, 0 ok, 1 suspicious
    static const String& getDnsInfo() { return _dnsInfo; }

    // Called when the user turns a check on: re-learn what "normal" looks like
    static void resetGatewayBaseline();
    static void resetEvilBaseline();

private:
    enum Phase : uint8_t { PH_IDLE, PH_EVIL_WAIT, PH_MITM, PH_DNS };
    static SystemConfig* _cfg;
    static Phase _phase;
    static bool _doEvil, _doMitm, _doDns;
    static unsigned long _lastEvilMs, _lastMitmMs, _lastDnsMs;
    static unsigned long _evilStartMs;

    static String   _rogue[NG_MAX_ROGUE];
    static uint8_t  _rogueCount;
    static String   _rogueSig;            // Last alerted set (alert only on change)
    static uint8_t  _known[NG_MAX_KNOWN][6];
    static uint8_t  _knownCount;

    static uint8_t _gwMac[6];
    static bool    _gwMacKnown;
    static bool    _mitmAlarm;

    static int8_t _dnsState;
    static String _dnsInfo;

    static void startEvilScan();
    static void finishEvilScan();
    static bool isKnown(const uint8_t* bssid);
    static void saveKnown();
    static void checkMitm();
    static void checkDns();
    static bool readGatewayMac(uint8_t* out);
};
