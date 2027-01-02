#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// Unexpected network settings (another DHCP server), the passive way: DogC checks what it
// received itself when it joined the Wi-Fi: which device gave it its address
// (the DHCP server), which router and which DNS it was told to use.
//  - Nothing is sent: it only reads what the chip already knows. Costs nothing.
//  - Checked 5 s after every (re)connection (the moment another server can answer
//    first) and every 10 min (an address renewed through the wrong device).
//  - The first values are learned (kept in NVS). A different DHCP server or router
//    = 🔴, a different DNS alone = ⚠️. One message per change, and one when it's
//    back to normal. After replacing the router: switch it off and on to re-learn.
namespace DhcpWatchModule {
    void begin(SystemConfig* cfg);
    void loop();
    void resetBaseline();           // Learn the current values again (switched on / new router)
    uint8_t state();                // 0 not checked yet, 1 as learned, 2 different (alarm)
    String  info();                 // "DHCP 192.168.1.1 · router 192.168.1.1 · DNS 192.168.1.1"

    // 🧪 Experimental, only when the user presses the button: DogC asks the
    // network "who gives me an address?" (a DHCPDISCOVER, like a phone joining)
    // and listens 4 s to who answers. It takes no address. The answers reach the
    // port DogC's own DHCP client uses: it is shared for those 4 seconds only.
    bool    startProbe(String& err);
    uint8_t probeState();           // 0 never, 1 running, 2 done
    String  probeResult();          // Plain text for the dashboard
}
