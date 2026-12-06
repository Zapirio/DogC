#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// Wi-Fi security check: how well the home Wi-Fi is protected (encryption) and
// whether the router has WPS on (a known weak spot).
//  - No Wi-Fi scan: the driver already knows it from the router's beacons for
//    the network DogC is connected to. Costs nothing.
//  - Checked after every (re)connection (a router reset can turn WPS back on)
//    and once a day.
//  - The result is kept in flash (NVS): messages only when something changes.
//    The first result is always reported once.
//  - Weaker than before at a reconnection = 🔴: settings changed, or DogC
//    joined a fake copy of the network.
//  - Problems stay as a banner on the dashboard until closed with ✕; a new or
//    different problem shows it again.
namespace WifiSecModule {
    void begin(SystemConfig* cfg);
    void loop();
    void appendJson(String& out);   // ,"ws":{...} for /api/status
    void dismiss();                 // The ✕ on the dashboard banner
}
