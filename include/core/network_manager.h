#ifndef CORE_NETWORK_MANAGER_H
#define CORE_NETWORK_MANAGER_H

#include <Arduino.h>
#include <WiFi.h>
#include <DNSServer.h>
#include <ESPmDNS.h>
#include "config.h"
#include "core/storage.h"

class DogNetworkManager {
public:
    void begin(const SystemConfig& cfg);
    void loop();

    bool isUplinkConnected();
    String getLocalIP();
    String getApIP();

    // The dashboard answers at <dog name>.local (e.g. "DogC Home" ->
    // dogc-home.local) and, as before, at dogc.local. Called again when
    // the name changes.
    void   applyName(const String& dogName);
    String localName() const { return _mdnsName; }
    static String hostNameFor(const String& dogName);
    static String dhcpNameFor(const String& dogName);   // For the router's device list ("DogC")

    // No home Wi-Fi for 2 minutes: a hotspot comes back, to reach the dashboard and change
    // the Wi-Fi; off again once the Wi-Fi works. "DogC-Rescue" with the home Wi-Fi's own
    // password when DogC already joined it with that password, otherwise "DogC-Setup" with
    // the setup password (a typo at setup, an open Wi-Fi). Changing anything still needs
    // the dashboard login.
    bool   rescueActive() const { return _rescue; }
    String rescueSsid() const { return _rescueSsid; }
    bool   rescueHomePass() const { return _rescueHome; }
    // Internet check (System, every few minutes, chosen by the user): on the Wi-Fi but no
    // internet twice in a row (10 s apart) = the hotspot comes on too, and goes away once
    // a check finds the internet again. Catches a router that keeps DogC connected but cut off.
    bool   noInternet() const { return _netDown; }
    bool   routerCutOff() const { return _gwDown; }   // Internet yes, router no: cut off the home network?
    bool   fromHotspot(IPAddress ip) const;
    // The hotspot on request (Telegram /hotspot): on for `ms` even with the Wi-Fi and the
    // internet working (when the router hides DogC from home); a phone still on it keeps
    // it up to 30 more minutes. hotspotOff() ends it (the usual rules apply again).
    void   hotspotFor(uint32_t ms);
    void   hotspotOff();
    bool   hotspotHeld() const;
    uint32_t hotspotLeftSec() const;
    String targetSsid() const { return _targetSsid; }
    String whyNot() const;            // Why the Wi-Fi refused DogC, in plain words ("" = no idea yet)
    static void leaveForRestart();    // Says goodbye to the router before a planned restart

private:
    DNSServer _dnsServer;
    bool _captiveActive = false;
    bool _hasUplink = false;
    bool _wasConnected = false;   // Used to log connection lost / restored events
    String _targetSsid;
    String _targetPass;
    unsigned long _lastReconnectAttempt = 0;
    String   _mdnsName;               // "<dog name>" for <dog name>.local
    uint32_t _aliasIp = 0;            // Address dogc.local points to (0 = not set)
    unsigned long _lastAliasCheck = 0;
    void refreshAlias();

    const SystemConfig* _cfg = nullptr;
    bool _rescue = false;
    bool _rescueHome = false;         // The hotspot has the home Wi-Fi's password
    bool _wifiOk = false;             // DogC already joined this Wi-Fi with this password
    String _rescueSsid;
    volatile uint8_t _reason = 0;     // Last "disconnected" reason from the Wi-Fi driver
    volatile uint32_t _assocAt = 0;
    volatile uint32_t _lastFailAt = 0;
    uint8_t _apPhones = 0;            // Phones on the rescue hotspot (last count)
    uint8_t _failStreak = 0;          // Tries in a row that didn't join: the wait grows
    unsigned long _nextTryAt = 0;     // Next try of the home Wi-Fi (0 = now)
    bool    _staPaused = false;       // Home Wi-Fi tries stopped while a phone uses the hotspot
    unsigned long _downSince = 0;     // Home Wi-Fi missing since (0 = connected)
    unsigned long _upSince = 0;       // Connected since (0 = not connected)
    unsigned long _holdUntil = 0;     // Hotspot asked for (Telegram): kept on until then (0 = no)
    bool _rescueForNet = false;       // The hotspot is on because of the internet (for the log)
    bool _netDown = false;
    bool _gwDown = false;             // Internet works but the router doesn't answer DogC            // The last internet checks failed (hotspot on for that)
    uint8_t _netFails = 0;            // Failed checks in a row
    unsigned long _netNextAt = 0;     // Next internet check (0 = not planned yet)
    unsigned long _netOkSince = 0;    // Internet back since (hotspot still on for a phone)
    void checkInternet(unsigned long now);
    static bool internetOk();
    static bool routerOk();
    void startRescue();
    void stopRescue();

    void startAccessPoint(const String& ssid, const String& pass, bool enableCaptive);
    void connectUplink(const String& ssid, const String& pass);
    void setupMDNS();
};

extern DogNetworkManager NetManager;

#endif // CORE_NETWORK_MANAGER_H
