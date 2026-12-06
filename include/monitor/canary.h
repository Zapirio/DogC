#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include "config.h"
#include "core/storage.h"

#define CANARY_PORT           8080      // Port 80 is the real dashboard; 8080 is where attackers look for admin panels
#define CANARY_TIMEOUT_MS     15000UL   // Max time a visitor can keep the connection open
#define CANARY_REALERT_MS     600000UL  // Same IP alerts again only after 10 minutes (separately for visits and logins)
#define CANARY_RECENT         3         // Hits remembered for the dashboard

struct CanaryHit {
    uint32_t t;          // Uptime seconds
    uint32_t ip;
    char     user[20];   // Username typed ("" = only opened the page)
};

// Canary login page: a fake "Device Administration" login on port 8080.
// Nobody at home has a reason to open it, so a visit is suspicious and a login
// attempt is a clear sign of an intruder. After the login the visitor gets a
// boring white error page; the owner gets a Telegram alert with who it was and
// what they typed. Independent from the honeypot. Event-driven, non-blocking,
// pages stored in flash (PROGMEM). Opt-in, needs Telegram, re-arms after reboot.
class CanaryModule {
public:
    static void begin(SystemConfig* cfg) { _cfg = cfg; }
    static void loop();

    static bool isActive() { return _active; }
    static uint32_t getHitCount() { return _hitCount; }
    static uint8_t getRecentCount() { return _recentCount; }
    static const CanaryHit& getRecent(uint8_t i) { return _recent[i]; }   // 0 = newest

private:
    static SystemConfig* _cfg;
    static bool _active;
    static unsigned long _lastPollMs;

    static WiFiClient _client;
    static bool       _busy;
    static unsigned long _sessionStart;
    static IPAddress  _peer;
    static char       _user[20];
    static char       _pass[20];

    static uint32_t  _hitCount;
    static CanaryHit _recent[CANARY_RECENT];
    static uint8_t   _recentCount;

    static void start();
    static void stop();
    static void accept();
    static void serviceRequest();
    static void closeSession();
    static void report(bool loginAttempt);
};
