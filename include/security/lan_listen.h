#pragma once
#include <Arduino.h>

// ============================================================================
// LISTENING TO THE HOME NETWORK (no questions asked)
// Devices announce themselves all the time: they ask for an address (DHCP renewals),
// ask who has an address (ARP), announce their name (mDNS, SSDP) and other broadcasts.
// Every such message that reaches DogC carries the sender's address and MAC: noted here,
// with the time. The network scan (arp_scanner) then skips the devices heard in the last
// few minutes and asks only the others: far fewer questions to the router.
// Seen on a real home network: 7 devices out of 10 were heard on their own.
// ============================================================================
namespace LanListen {
    void loop();   // Starts listening once the Wi-Fi works (cheap, call often)

    // The MAC heard from this address (last byte) within maxAgeMs; false if none.
    // A host heard with two MACs in that time gives the most recent one.
    bool heard(uint8_t host, uint32_t maxAgeMs, uint8_t* macOut);

    // A MAC other than `mac` was heard from this address in the last sinceMs (someone else
    // took that address: ask everyone, not only the old device)
    bool otherMac(uint8_t host, const uint8_t* mac, uint32_t sinceMs);

    // Addresses heard in the last maxAgeMs, as bits (host 1..254 -> bit host)
    void hosts(uint32_t maxAgeMs, uint8_t bits[32]);

}
