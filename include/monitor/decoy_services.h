#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include "config.h"
#include "core/storage.h"

#define DECOY_SESSION_TIMEOUT_MS 15000UL   // Max time a visitor can stay connected
#define DECOY_REALERT_MS         600000UL  // Same source IP alerts again only after 10 minutes
#define DECOY_RECENT_HITS        3         // Hits remembered for the dashboard

struct DecoyHit {
    uint32_t t;          // Uptime seconds
    uint32_t ip;
    uint8_t  service;    // 0 = Telnet, 1 = FTP
    char     user[20];
};

// Decoy services: pretend Telnet (23) and FTP (21) services that look like an old,
// neglected device. Nothing legitimate on a home network should ever connect to
// them, so any connection is a strong sign of a compromised device or an uninvited visitor
// probing the network; usernames/passwords typed are captured. (The decoy web login
// is a separate module: DecoyLoginModule.) Event-driven from the main loop.
// Starts automatically at boot when enabled and Telegram is set up.
class DecoyServicesModule {
public:
    static void begin(SystemConfig* cfg) { _cfg = cfg; }
    static void loop();

    static bool isActive() { return _active; }
    static uint32_t getHitCount() { return _hitCount; }
    static uint8_t getRecentCount() { return _recentCount; }
    static const DecoyHit& getRecent(uint8_t i) { return _recent[i]; }   // 0 = newest

private:
    static SystemConfig* _cfg;
    static bool _active;
    static unsigned long _lastPollMs;

    // One visitor at a time is enough
    static WiFiClient _client;
    static bool     _busy;
    static uint8_t  _service;
    static uint8_t  _stage;
    static unsigned long _sessionStart;
    static IPAddress _peer;
    static char     _user[20];
    static char     _pass[20];
    static char     _line[40];
    static uint8_t  _lineLen;

    static uint32_t _hitCount;
    static DecoyHit  _recent[DECOY_RECENT_HITS];
    static uint8_t  _recentCount;
    static uint32_t _alertIp[4];
    static uint32_t _alertAt[4];

    static void start();
    static void stop();
    static void acceptFrom(WiFiServer& server, uint8_t service);
    static void serviceSession();
    static bool readLine();
    static void closeSession();
    static void report();
};
