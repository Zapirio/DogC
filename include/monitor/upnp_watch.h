#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// Open ports to the internet (UPnP IGD, the standard most home routers follow).
// Many apps and devices (game consoles, cameras, file sharing) ask the router to
// open a port from the internet by themselves. DogC asks the router which
// ports are open and who opened them. Read only: it never changes the router.
//
//  1. SSDP: "is there an Internet Gateway?" (UDP multicast, standard)
//  2. The router's description (XML, read in pieces): which service handles ports
//     (WANIPConnection v2/v1, or WANPPPConnection on DSL modems)
//  3. GetGenericPortMappingEntry 0, 1, 2... until the router says "no more"
//
// Every change goes to the activity log (and the NAS log). Telegram only for:
// the first result, a device or port never seen before (⚠️), and a risky port or
// an untrusted device (🔴). UPnP being on shows a closable dashboard banner.
// What was already seen is kept in flash (PATH_UPNP_SEEN), copied to the NAS daily.
#define UPNP_MAX_MAPS 16

struct UpnpMap {
    uint32_t ip;          // Device inside the home
    uint16_t ext, in;     // Port open on the internet side, port on the device
    char     proto;       // 'T' TCP, 'U' UDP
    bool     enabled;
    char     desc[24];    // What the app wrote, e.g. "Plex Media Server"
};

class UpnpWatchModule {
public:
    static void begin(SystemConfig* cfg);
    static bool isDue();
    static bool runStep();
    static void abort();
    // Only when the user asks ("Start" in the dashboard): it asks the router
    static void runNow()            { _runNow = true; }
    static bool runNowPending()     { return _runNow; }
    static void cancelRunNow()      { _runNow = false; }

    // 0 not checked yet, 1 UPnP off (or not supported), 2 on, 3 found but the list couldn't be read
    static uint8_t  getState()       { return _state; }
    static uint8_t  getCount()       { return _count; }
    static const UpnpMap& getMap(uint8_t i) { return _maps[i]; }
    static uint32_t getLastCheckSec() { return _lastSec; }
    static const String& getWhy()    { return _why; }    // State 3: why, in plain words
    static uint8_t  riskyCount();
    static bool     isRisky(const UpnpMap& m);
    static bool     bannerShown();
    static void     dismiss();       // The ✕ on the dashboard banner

    // Used by the check itself (upnp_watch.cpp)
    static void     _publish(uint8_t state);
    static void     _resetBanner();

private:
    static bool _runNow;
    static SystemConfig* _cfg;
    static UpnpMap* _maps;           // Heap, exactly _count entries (none while nothing is open)
    static uint8_t  _count, _state;
    static uint32_t _lastSec;
    static bool     _dismissed;
    static String   _why;
};
