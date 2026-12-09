#pragma once
#include <Arduino.h>
#include "config.h"

// One probe of the home network at a time, for all of DogC: a question to a device
// (ARP "who has 192.168.1.23?", a name lookup), a knock on a port of the router or of
// a device, a UPnP request. Never more than one every PROBE_GAP_MS, whatever module
// asks, so two checks can't add up to a burst. Home routers (Arris and others) guard
// against devices that ask many addresses or knock on many doors in a short time: they
// cut them off the network, while still showing them connected.
// Not while NAS Backup has the radio on another channel (the answers would be lost).
namespace ProbeGate {
    bool ready();   // A probe could go now
    bool take();    // true: send it now (the next one waits PROBE_GAP_MS); false: not yet
    void touch();   // A check that holds the gate for a short burst (the network scan) sent
                    // one more probe: the others keep waiting PROBE_GAP_MS from now
}
