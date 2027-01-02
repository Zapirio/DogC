#pragma once
#include <Arduino.h>

// ============================================================================
// HOW OFTEN EACH CHECK RUNS: chosen by the user in the dashboard
// Each check itself runs as fast as it safely can (that is fixed); the user only
// chooses how often it runs, and how fast the router's ports are knocked on.
// Routers differ: some cut off a device that asks too much, so the user can space
// the checks out without touching the code. Times are approximate: a check waits
// while another one is running.
// Kept in NVS (keys "t_..."), copied to the NAS with the other settings.
// ============================================================================
namespace Timing {

enum Id : uint8_t {
    ARP = 0,    // Network devices: minutes between rounds
    PORTS,      // Router ports, the 60 common ones: hours between rounds
    PORT_SPEED, // Router ports, the 60 common ones: ports per minute
    DEEP_SPEED, // Deep scan of all the ports: ports per minute
    UPNP,       // Online ports (UPnP): minutes between checks
    LANP,       // Risky services on the home devices: hours between rounds
    LINKS,      // Link checking: minutes between rounds
    BTC,        // Bitcoin watch: minutes between checks (at least 10)
    WIFI_COPY,       // Wi-Fi lookalikes: minutes between Wi-Fi scans
    ROUTER_ID,       // Router identity: seconds between checks
    DNS,        // DNS check: minutes between checks
    NET,        // Internet check for the rescue hotspot: minutes between checks (0 = off)
    COUNT
};

void     begin();                            // Reads the saved values
uint16_t get(Id id);                         // In the unit of the setting (see above)
bool     set(const String& key, long value); // false: unknown key or out of range
String   json();                             // {"arp":30,...} for the dashboard

// The same values in milliseconds, for the timers
uint32_t ms(Id id);                          // Interval between rounds
uint32_t gapMs(Id id);                       // PORT_SPEED / DEEP_SPEED: time between two ports

}
