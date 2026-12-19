#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"

#define MAX_LAN_DEVICES       32     // Devices kept per scan (also size of alert memory and name cache)
// Gentle: a burst of requests for every address is what routers' anti-scan protection looks
// for (an Arris cut DogC off with 254 questions a minute). So a round asks as little as it can:
//  - a full round (.1-.254, one a second, ~4 min) only after the start and once a day;
//  - the usual rounds look only around the addresses seen in the last day (zones), where
//    the router gives new devices an address;
//  - devices heard announcing themselves in the last 5 minutes (lan_listen.h) aren't asked;
//  - a known device is asked directly ("are you still there?", to its MAC), not everyone.
// The round holds the probe gate (core/probe_gate.h): no other check probes meanwhile.
#define ARP_BATCH_WAIT_MS     500    // Time given to devices to reply before the last read of the table
#define ARP_HARVEST_MS        100    // The table is read this often while asking (10 entries: never full)

#define DEVICE_NAME_LEN       24     // Max device name length (incl. terminator)
#define NAME_QUERY_PORT       53535  // Local UDP port used for name lookups
#define NAME_DEVICES_PER_STEP 1      // Devices queried per step (one every ARP_STEP_MS)
#define NAME_WAIT_MS          800    // Time to collect replies after the last query
#define NAME_RETRY_SCANS      10     // Devices without a name are asked again every N scans

struct LanDevice {
    uint32_t ip;        // IPv4 as stored by lwIP / IPAddress
    uint8_t  mac[6];
    bool     trusted;
};

// Device names learned from the router (reverse DNS), Windows (NetBIOS) or Apple/Linux (mDNS)
struct NameCacheEntry {
    uint8_t mac[6];
    uint8_t tries;
    char    name[DEVICE_NAME_LEN];
};

class ArpScannerModule {
public:
    // Scheduler step: runs one small chunk of the scan (never blocks for long).
    // Returns true when the scan (including name lookup) is complete.
    static bool runScanStep();

    // What the next round does (the scheduler chooses before starting it):
    //  LISTEN: asks nobody, lists the devices heard talking (the default, see config.h)
    //  AUTO:   the automatic scan (zones around the known devices, all of them once a day)
    //  FULL:   all 254 addresses (the first time, or "Scan now")
    enum Round : uint8_t { ROUND_LISTEN, ROUND_AUTO, ROUND_FULL };
    static void setNextRound(Round r) { _round = r; }
    static uint32_t getLastAskedSec() { return _lastAskedMs / 1000; }
    static bool isAsking() { return _phase != PH_IDLE && _round != ROUND_LISTEN; }   // A round that asks the devices
    static uint8_t getProgressPercent();
    static uint32_t getEtaSec();   // Seconds left in the running round (an estimate: some get skipped)
    static void abort();   // Stops a scan cleanly (used by the scheduler's time budget)

    // Resets the anti-spam memory (devices already alerted)
    static void clearAlertCache();

    // Re-checks the last results against the whitelist (call after the user edits it)
    static void refreshTrust();

    // Results of the last completed scan (for the Web UI)
    static uint8_t getDeviceCount() { return _deviceCount; }
    static const LanDevice& getDevice(uint8_t i) { return _devices[i]; }
    static bool isTruncated() { return _truncated; }
    static uint32_t getLastScanSec() { return _lastScanSec; }   // Uptime seconds, 0 = never

    static String formatMac(const uint8_t* mac);
    static const char* lookupVendor(const uint8_t* mac);
    static const char* getDeviceName(const uint8_t* mac);       // "" if unknown

    // "Name (192.168.1.23)" from the last scan, or just the IP; macOut gets the MAC if known
    static String describeIp(uint32_t ip, String& macOut);

private:
    enum Phase : uint8_t { PH_IDLE, PH_ARP, PH_NAMES };
    static Phase _phase;

    // Last completed scan
    static LanDevice _devices[MAX_LAN_DEVICES];
    static uint8_t   _deviceCount;
    static bool      _truncated;
    static uint32_t  _lastScanSec;

    // ARP phase
    static LanDevice _scan[MAX_LAN_DEVICES];
    static uint8_t   _scanCount;
    static bool      _scanTruncated;
    static uint16_t  _nextHost;
    static unsigned long _batchSentMs;
    static unsigned long _harvestMs;     // Last read of the ARP table
    static unsigned long _nameSentMs;    // Last name question
    static uint8_t   _targets[32];      // Addresses this round looks at (bit = last byte)
    static uint8_t   _nTargets, _doneTargets, _probes, _skipped, _unicast;
    static bool      _full;              // This round looks at all 254 addresses
    static Round     _round;             // What this round does
    static unsigned long _lastAskedMs;   // Last round that asked the devices (0 = none since the start)
    static unsigned long _lastFullMs;    // Last full round (0 = none since the start)
    static unsigned long _roundStartMs;  // When this round started
    static IPAddress _localIp;
    static IPAddress _gatewayIp;
    static uint8_t   _myMac[6];

    // Name phase
    static WiFiUDP   _udp;
    static bool      _udpOpen;
    static uint32_t  _nameMask;       // Bit i = device i needs a name lookup
    static uint8_t   _nameIdx;
    static uint8_t   _nameNonce;
    static uint8_t   _scanNumber;
    static unsigned long _nameDeadline;
    static NameCacheEntry _names[MAX_LAN_DEVICES];
    static uint8_t   _nameCount;

    // Anti-spam memory of alerted MACs (FIFO)
    static uint8_t _alertedMacs[MAX_LAN_DEVICES][6];
    static uint8_t _alertedCount;
    static bool    _gatewayAutoWhitelisted;

    static void buildTargets();
    static bool listenRound();
    static bool targeted(uint8_t h) { return _targets[h >> 3] & (1 << (h & 7)); }
    static bool sendProbe(uint8_t host);
    static void harvestArpTable();
    static void addScanResult(uint32_t ip, const uint8_t* mac);
    static void publishResults();
    static void reportScan();
    static void abortScan(const char* reason);

    static bool startNamePhase();
    static bool stepNamePhase();
    static void sendNameQueries(uint8_t idx);
    static void pollNameReplies();
    static void handleNameReply(const uint8_t* buf, size_t len);
    static NameCacheEntry* findName(const uint8_t* mac);
    static NameCacheEntry* getOrCreateName(const uint8_t* mac);

    static bool wasAlreadyAlerted(const uint8_t* mac);
    static void loadAlerted();     // From flash, once (what was reported before a restart)
    static void saveAlerted();
    static bool _alertedLoaded;
    static void markAsAlerted(const uint8_t* mac);
};
