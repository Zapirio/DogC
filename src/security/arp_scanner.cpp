#include "security/arp_scanner.h"
#include "core/probe_gate.h"
#include "security/lan_listen.h"
#include "core/activity_log.h"
#include "core/scheduler.h"
#include "security/port_scanner.h"
#include "monitor/lan_watch.h"

#include "core/lwip_lock.h"

extern "C" {
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
  #include "lwip/ip4_addr.h"
}

ArpScannerModule::Phase ArpScannerModule::_phase = ArpScannerModule::PH_IDLE;

LanDevice ArpScannerModule::_devices[MAX_LAN_DEVICES];
uint8_t   ArpScannerModule::_deviceCount = 0;
bool      ArpScannerModule::_truncated = false;
uint32_t  ArpScannerModule::_lastScanSec = 0;

LanDevice ArpScannerModule::_scan[MAX_LAN_DEVICES];
uint8_t   ArpScannerModule::_scanCount = 0;
bool      ArpScannerModule::_scanTruncated = false;
uint16_t  ArpScannerModule::_nextHost = 1;
unsigned long ArpScannerModule::_batchSentMs = 0;
unsigned long ArpScannerModule::_harvestMs = 0;
unsigned long ArpScannerModule::_nameSentMs = 0;
uint8_t   ArpScannerModule::_targets[32];
uint8_t   ArpScannerModule::_nTargets = 0, ArpScannerModule::_doneTargets = 0, ArpScannerModule::_probes = 0,
          ArpScannerModule::_skipped = 0, ArpScannerModule::_unicast = 0;
bool      ArpScannerModule::_full = false;
ArpScannerModule::Round ArpScannerModule::_round = ArpScannerModule::ROUND_LISTEN;
unsigned long ArpScannerModule::_lastAskedMs = 0;
unsigned long ArpScannerModule::_lastFullMs = 0;
unsigned long ArpScannerModule::_roundStartMs = 0;
IPAddress ArpScannerModule::_localIp;
IPAddress ArpScannerModule::_gatewayIp;
uint8_t   ArpScannerModule::_myMac[6] = {0};

WiFiUDP   ArpScannerModule::_udp;
bool      ArpScannerModule::_udpOpen = false;
uint32_t  ArpScannerModule::_nameMask = 0;
uint8_t   ArpScannerModule::_nameIdx = 0;
uint8_t   ArpScannerModule::_nameNonce = 0;
uint8_t   ArpScannerModule::_scanNumber = 0;
unsigned long ArpScannerModule::_nameDeadline = 0;
NameCacheEntry ArpScannerModule::_names[MAX_LAN_DEVICES];
uint8_t   ArpScannerModule::_nameCount = 0;

uint8_t ArpScannerModule::_alertedMacs[MAX_LAN_DEVICES][6];
uint8_t ArpScannerModule::_alertedCount = 0;
bool    ArpScannerModule::_gatewayAutoWhitelisted = false;
bool    ArpScannerModule::_alertedLoaded = false;

// ============================================================================
// HELPERS
// ============================================================================
void ArpScannerModule::clearAlertCache() {
    _alertedCount = 0;
    _alertedLoaded = true;
    LittleFS.remove(PATH_ARP_SEEN);
}

// The unknown devices already reported are kept in flash (MACs, 6 bytes each):
// after a restart DogC doesn't report the same devices again. Written only
// when a new device was reported; the NAS Backup copies the file once a day.
void ArpScannerModule::loadAlerted() {
    if (_alertedLoaded) return;
    _alertedLoaded = true;
    File f = LittleFS.open(PATH_ARP_SEEN, FILE_READ);
    if (!f) return;
    size_t n = f.read((uint8_t*)_alertedMacs, sizeof(_alertedMacs));
    f.close();
    _alertedCount = n / 6;
}

void ArpScannerModule::saveAlerted() {
    File f = LittleFS.open(PATH_ARP_SEEN, FILE_WRITE);
    if (!f) return;
    f.write((const uint8_t*)_alertedMacs, (size_t)_alertedCount * 6);
    f.close();
}

String ArpScannerModule::formatMac(const uint8_t* mac) {
    char buf[18];
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return String(buf);
}

bool ArpScannerModule::wasAlreadyAlerted(const uint8_t* mac) {
    for (uint8_t i = 0; i < _alertedCount; i++) {
        if (memcmp(_alertedMacs[i], mac, 6) == 0) return true;
    }
    return false;
}

void ArpScannerModule::markAsAlerted(const uint8_t* mac) {
    if (_alertedCount < MAX_LAN_DEVICES) {
        memcpy(_alertedMacs[_alertedCount++], mac, 6);
    } else {
        // FIFO: drop the oldest entry when the memory is full
        memmove(_alertedMacs[0], _alertedMacs[1], (MAX_LAN_DEVICES - 1) * 6);
        memcpy(_alertedMacs[MAX_LAN_DEVICES - 1], mac, 6);
    }
}

// Tiny OUI table kept in flash to label the most common devices
struct OuiEntry { uint8_t oui[3]; const char* vendor; };
static const OuiEntry OUI_TABLE[] = {
    {{0x24, 0x0A, 0xC4}, "Espressif IoT"}, {{0x3C, 0x61, 0x05}, "Espressif IoT"},
    {{0xDC, 0x54, 0x75}, "Espressif IoT"}, {{0x48, 0x27, 0xE2}, "Espressif IoT"},
    {{0xB8, 0x27, 0xEB}, "Raspberry Pi"},  {{0xDC, 0xA6, 0x32}, "Raspberry Pi"},
    {{0xE4, 0x5F, 0x01}, "Raspberry Pi"},
    {{0xF0, 0x18, 0x98}, "Apple"}, {{0xAC, 0xBC, 0x32}, "Apple"}, {{0x3C, 0x06, 0x30}, "Apple"},
    {{0x28, 0x6C, 0x07}, "Xiaomi"}, {{0x64, 0xCC, 0x2E}, "Xiaomi"}, {{0x78, 0x11, 0xDC}, "Xiaomi"},
    {{0x50, 0xC7, 0xBF}, "TP-Link"}, {{0xB0, 0xBE, 0x76}, "TP-Link"}, {{0xC0, 0x25, 0xE9}, "TP-Link"},
    {{0x8C, 0xF5, 0xA3}, "Samsung"}, {{0xAC, 0x5F, 0x3E}, "Samsung"}, {{0xCC, 0x07, 0xAB}, "Samsung"},
};

const char* ArpScannerModule::lookupVendor(const uint8_t* mac) {
    for (const OuiEntry& e : OUI_TABLE) {
        if (memcmp(e.oui, mac, 3) == 0) return e.vendor;
    }
    // "Locally administered" bit: modern phones/PCs use a random private MAC per network
    if (mac[0] & 0x02) return "Private MAC (phone/PC)";
    return "Unknown vendor";
}

uint8_t ArpScannerModule::getProgressPercent() {
    switch (_phase) {
        case PH_ARP:
            return (uint8_t)(_nTargets ? ((uint32_t)_doneTargets * 90UL) / _nTargets : 0);
        case PH_NAMES:
            return (uint8_t)(90 + (_deviceCount ? (_nameIdx * 9U) / _deviceCount : 9));
        default:
            return 100;
    }
}

uint32_t ArpScannerModule::getEtaSec() {
    if (_phase != PH_ARP || _doneTargets >= _nTargets) return 0;
    return (uint32_t)(_nTargets - _doneTargets) * (ARP_STEP_MS / 1000UL);
}

void ArpScannerModule::refreshTrust() {
    for (uint8_t i = 0; i < _deviceCount; i++) {
        _devices[i].trusted = Storage.isMacWhitelisted(formatMac(_devices[i].mac));
    }
}

void ArpScannerModule::abort() {
    if (_udpOpen) {
        _udp.stop();
        _udpOpen = false;
    }
    _phase = PH_IDLE;
}

void ArpScannerModule::abortScan(const char* reason) {
    if (_udpOpen) {
        _udp.stop();
        _udpOpen = false;
    }
    _phase = PH_IDLE;
    ActivityLog.add("ARP", false, reason);
}

// ============================================================================
// INCREMENTAL SCAN
// 1. ARP phase: each step either sends a batch of ARP requests or (after
//    ARP_BATCH_WAIT_MS) reads the ARP table. The table holds only ARP_TABLE_SIZE
//    (10) entries, so it is read after every batch, before new replies evict
//    older ones. The scan covers the /24 network around the device's own IP.
// 2. Name phase: asks names for devices not identified yet (see below).
// 3. Report: activity entry, dashboard alerts, Telegram alert.
// ============================================================================
bool ArpScannerModule::runScanStep() {
    if (_phase == PH_IDLE) {
        if (!NetManager.isUplinkConnected()) {
            ActivityLog.add("ARP", false, "Skipped: Wi-Fi not connected");
            return true;
        }
        _localIp   = WiFi.localIP();
        _gatewayIp = WiFi.gatewayIP();
        WiFi.macAddress(_myMac);
        _scanCount     = 0;
        _scanTruncated = false;
        _nextHost      = 1;
        _batchSentMs   = 0;               // Nothing asked yet: the first request waits for the gate
        _harvestMs     = 0;
        if (_round == ROUND_LISTEN) return listenRound();
        buildTargets();
        _roundStartMs  = millis();
        _phase         = PH_ARP;
        Serial.printf("[ARP] Starting a %s round: %u addresses to look at\n", _full ? "full" : "usual", _nTargets);
        return false;
    }

    if (!NetManager.isUplinkConnected()) {
        abortScan("Scan aborted: Wi-Fi connection lost");
        return true;
    }

    if (_phase == PH_ARP) {
        uint32_t now = millis();
        // Read the table often: it holds only 10 entries, replies arrive within ~0.5 s
        if (_batchSentMs && now - _harvestMs >= ARP_HARVEST_MS) {
            harvestArpTable();
            _harvestMs = now;
        }

        // Addresses not in this round, or heard announcing themselves a moment ago: no question
        while (_nextHost <= 254) {
            uint8_t h = (uint8_t)_nextHost, mac[6];
            if (!targeted(h)) { _nextHost++; continue; }
            if (!LanListen::heard(h, ARP_HEARD_SKIP_MS, mac)) break;
            addScanResult(IPAddress(_localIp[0], _localIp[1], _localIp[2], h), mac);
            _skipped++; _doneTargets++; _nextHost++;
        }

        if (_nextHost > 254) {
            // Everyone asked: give the last ones time to reply, read the table a last time
            if (_batchSentMs && now - _batchSentMs < ARP_BATCH_WAIT_MS) return false;
            if (_batchSentMs) harvestArpTable();
            _batchSentMs = 0;
            ProbeGate::touch();                 // The other checks wait a little after the round
            if (_full) _lastFullMs = millis() | 1;
            _lastAskedMs = millis() | 1;
            Scheduler.firstScanDone(TaskScheduler::FIRST_ARP);   // The first complete check is done
            // Some devices never answer the question (a travel router here) but talk on their
            // own: heard during the round, or in the 5 minutes before it = online
            for (int h = 1; h <= 254; h++) {
                if (!targeted(h)) continue;
                uint32_t ip = IPAddress(_localIp[0], _localIp[1], _localIp[2], h);
                bool found = false;
                for (uint8_t i = 0; i < _scanCount && !found; i++) found = _scan[i].ip == ip;
                uint8_t mac[6];
                if (!found && LanListen::heard(h, ARP_HEARD_SKIP_MS + (now - _roundStartMs), mac)) { addScanResult(ip, mac); _skipped++; }
            }
            Serial.printf("[ARP] %s round: %u heard (not asked), %u asked (%u directly to the device)\n",
                          _full ? "Full" : "Usual", _skipped, _probes, _unicast);
            publishResults();
            if (startNamePhase()) {
                _phase = PH_NAMES;
                return false;
            }
            reportScan();
            _phase = PH_IDLE;
            return true;
        }

        // The round starts when the gate is free, then holds it: one question every step
        if (!_batchSentMs) { if (!ProbeGate::take()) return false; }
        else if (now - _batchSentMs < ARP_STEP_MS) return false;
        else ProbeGate::touch();
        if (!sendProbe((uint8_t)_nextHost++)) {
            abortScan("Network interface lost during scan");
            return true;
        }
        return false;
    }

    // PH_NAMES
    if (stepNamePhase()) {
        reportScan();
        _phase = PH_IDLE;
        return true;
    }
    return false;
}

// Only listening (the default): no question to anyone. The devices heard talking in the
// last ARP_LISTEN_WINDOW_MS are online; those found by the last check that asked stay listed
// for that long too (some devices hardly ever talk on their own).
bool ArpScannerModule::listenRound() {
    uint8_t bits[32] = {0}, mac[6];
    LanListen::hosts(ARP_LISTEN_WINDOW_MS, bits);
    for (int h = 1; h <= 254; h++) {
        if (!(bits[h >> 3] & (1 << (h & 7))) || h == _localIp[3]) continue;
        if (LanListen::heard(h, ARP_LISTEN_WINDOW_MS, mac))
            addScanResult(IPAddress(_localIp[0], _localIp[1], _localIp[2], h), mac);
    }
    uint8_t heard = _scanCount;
    if (_lastAskedMs && millis() - _lastAskedMs < ARP_LISTEN_WINDOW_MS) {
        for (uint8_t i = 0; i < _deviceCount; i++) {
            bool found = false;
            for (uint8_t j = 0; j < _scanCount && !found; j++) found = _scan[j].ip == _devices[i].ip;
            if (!found) addScanResult(_devices[i].ip, _devices[i].mac);
        }
    }
    Serial.printf("[ARP] Listening round: %u heard talking, %u from the last check\n", heard, _scanCount - heard);
    _full = false;
    _nTargets = _doneTargets = 0;
    publishResults();
    if (startNamePhase()) { _phase = PH_NAMES; return false; }
    reportScan();
    _phase = PH_IDLE;
    return true;
}

// Which addresses this round looks at: all of them after the start and once a day,
// otherwise the zones around the addresses seen in the last day (and the router's)
void ArpScannerModule::buildTargets() {
    memset(_targets, 0, sizeof(_targets));
    _full = _round == ROUND_FULL || !_lastFullMs || millis() - _lastFullMs >= ARP_FULL_EVERY_MS;
    if (_full) {
        memset(_targets, 0xFF, sizeof(_targets));
    } else {
        uint8_t known[32] = {0};
        for (uint8_t i = 0; i < _deviceCount; i++) { uint8_t h = IPAddress(_devices[i].ip)[3]; known[h >> 3] |= 1 << (h & 7); }
        LanListen::hosts(ARP_KNOWN_MS, known);
        uint8_t g = _gatewayIp[3]; known[g >> 3] |= 1 << (g & 7);
        for (int h = 1; h <= 254; h++) {
            if (!(known[h >> 3] & (1 << (h & 7)))) continue;
            for (int z = h - ARP_ZONE_BELOW; z <= h + ARP_ZONE_ABOVE; z++)
                if (z >= 1 && z <= 254) _targets[z >> 3] |= 1 << (z & 7);
        }
    }
    _targets[0] &= ~1;                                                    // .0 is the network itself
    _targets[31] &= ~0x80;                                                // .255 is "everyone"
    uint8_t me = _localIp[3]; _targets[me >> 3] &= ~(1 << (me & 7));       // Not ourselves
    _nTargets = 0;
    for (int h = 1; h <= 254; h++) if (targeted(h)) _nTargets++;
    _doneTargets = _probes = _skipped = _unicast = 0;
}

// One question about one address. A device DogC already knows (same address, and nobody
// else heard there lately) is asked directly, to its MAC: the router sees an ordinary
// "are you still there?", like every device does. Otherwise the usual question to everyone.
bool ArpScannerModule::sendProbe(uint8_t host) {
    uint8_t mac[6];
    bool known = false;
    uint32_t ip = IPAddress(_localIp[0], _localIp[1], _localIp[2], host);
    for (uint8_t i = 0; i < _deviceCount && !known; i++)
        if (_devices[i].ip == ip) { memcpy(mac, _devices[i].mac, 6); known = true; }
    if (!known) known = LanListen::heard(host, ARP_KNOWN_MS, mac);
    if (known && LanListen::otherMac(host, mac, ARP_KNOWN_MS)) known = false;   // Someone else used it

    TcpipCoreLock lock;
    struct netif* nif = netif_default;
    if (nif == nullptr) return false;
    ip4_addr_t target;
    IP4_ADDR(&target, _localIp[0], _localIp[1], _localIp[2], host);
    bool sent = false;
    if (known && nif->linkoutput) {
        struct pbuf* p = pbuf_alloc(PBUF_RAW, 42, PBUF_RAM);
        if (p) {
            uint8_t* f = (uint8_t*)p->payload;
            uint32_t me = (uint32_t)_localIp;
            memcpy(f, mac, 6); memcpy(f + 6, _myMac, 6); f[12] = 0x08; f[13] = 0x06;   // Ethernet: to that device
            f[14] = 0; f[15] = 1; f[16] = 0x08; f[17] = 0; f[18] = 6; f[19] = 4;         // ARP for IPv4
            f[20] = 0; f[21] = 1;                                                         // Request
            memcpy(f + 22, _myMac, 6); memcpy(f + 28, &me, 4);
            memset(f + 32, 0, 6);      memcpy(f + 38, &target.addr, 4);
            sent = nif->linkoutput(nif, p) == ERR_OK;
            pbuf_free(p);
        }
        if (sent) _unicast++;
    }
    if (!sent) etharp_request(nif, &target);
    _probes++;
    _doneTargets++;
    _batchSentMs = millis() | 1;   // (0 = nothing waiting)
    return true;
}

void ArpScannerModule::harvestArpTable() {
    TcpipCoreLock lock;   // Only quick copies while locked: no file I/O or logging here
    for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
        ip4_addr_t* ipAddr = nullptr;
        struct netif* entryNetif = nullptr;
        struct eth_addr* ethAddr = nullptr;

        if (etharp_get_entry(i, &ipAddr, &entryNetif, &ethAddr) != 1) continue;
        if (memcmp(ethAddr->addr, _myMac, 6) == 0) continue;

        IPAddress ip(ip4_addr_get_u32(ipAddr));
        if (ip[0] != _localIp[0] || ip[1] != _localIp[1] || ip[2] != _localIp[2]) continue;

        addScanResult(ip4_addr_get_u32(ipAddr), ethAddr->addr);
    }
}

void ArpScannerModule::addScanResult(uint32_t ip, const uint8_t* mac) {
    for (uint8_t i = 0; i < _scanCount; i++) {
        if (memcmp(_scan[i].mac, mac, 6) == 0) {
            _scan[i].ip = ip;   // Already known (entries persist across reads)
            return;
        }
    }
    if (_scanCount >= MAX_LAN_DEVICES) {
        _scanTruncated = true;
        return;
    }
    LanDevice& d = _scan[_scanCount++];
    d.ip = ip;
    memcpy(d.mac, mac, 6);
    d.trusted = false;
}

void ArpScannerModule::publishResults() {
    for (uint8_t i = 0; i < _scanCount; i++) {
        LanDevice& d = _scan[i];
        String macStr = formatMac(d.mac);

        // Auto-trust the home router (gateway) on the first scan after boot
        if (!_gatewayAutoWhitelisted && IPAddress(d.ip) == _gatewayIp) {
            Storage.addMacToWhitelist(macStr, "Home Router (Gateway)");
            _gatewayAutoWhitelisted = true;
        }
        d.trusted = Storage.isMacWhitelisted(macStr);
    }

    memcpy(_devices, _scan, sizeof(LanDevice) * _scanCount);
    _deviceCount = _scanCount;
    _truncated   = _scanTruncated;
}

void ArpScannerModule::reportScan() {
    loadAlerted();
    uint8_t unknownCount = 0;
    uint8_t newUnknown   = 0;
    uint8_t named        = 0;
    String firstNew;
    String tgList;
    const uint8_t* newMacs[MAX_LAN_DEVICES];   // For the night watch: these are in this scan's own message

    for (uint8_t i = 0; i < _deviceCount; i++) {
        const LanDevice& d = _devices[i];
        const char* name = getDeviceName(d.mac);
        if (name[0]) named++;
        if (d.trusted) continue;

        unknownCount++;
        if (wasAlreadyAlerted(d.mac)) continue;

        markAsAlerted(d.mac);
        newMacs[newUnknown] = d.mac;
        newUnknown++;

        IPAddress ip(d.ip);
        String macStr = formatMac(d.mac);
        String label  = name[0] ? String(name) : String(lookupVendor(d.mac));
        Storage.logEvent("ARP", "Unknown device: IP=" + ip.toString() + " MAC=" + macStr + " (" + label + ")");

        if (newUnknown == 1) firstNew = label + " (" + ip.toString() + ")";
        if (newUnknown <= 8) {
            tgList += "• " + TelegramQueueManager::escapeMarkdown(label) + " - `" + ip.toString() + "` `" + macStr + "`\n";
        }
    }

    _lastScanSec = millis() / 1000;
    if (newUnknown) saveAlerted();

    ActivityLog.note("ARP", unknownCount ? LVL_WARN : LVL_OK,
                     String(_deviceCount) + " devices online, " + String(unknownCount) + " unknown" +
                     (_truncated ? " (list truncated)" : ""));

    // One alert per scan, even when many new devices appear at once (e.g. first scan)
    if (newUnknown == 1) {
        ActivityLog.alert("ARP", "Unknown device: " + firstNew);
    } else if (newUnknown > 1) {
        ActivityLog.alert("ARP", String(newUnknown) + " new unknown devices, review them in LAN Devices");
    }

    if (newUnknown > 0) {
        // At night a new unknown device is more serious (🌙 night watch on)
        bool night = LanWatchModule::nightActive();
        String tg = newUnknown == 1 ? String(night ? "🔴 *🌙 New unknown device on your Wi-Fi, at night*\n\n" : "⚠️ *New unknown device on your Wi-Fi*\n\n")
                                    : String(night ? "🔴 *🌙 " : "⚠️ *") + String(newUnknown) + " new unknown devices on your Wi-Fi" +
                                      (night ? ", at night*\n\n" : "*\n\n");
        tg += tgList;
        if (newUnknown > 8) tg += "...and " + String(newUnknown - 8) + " more\n";
        tg += "\nIf you recognize them, open http://" + String(MDNS_HOSTNAME) + ".local and press Trust.";
        if (night) tg += " If not, someone may be using your Wi-Fi: change its password.";
        TelegramQueue.enqueue(tg, night ? LVL_DANGER : LVL_WARN);
    }
    LanWatchModule::onScan(newMacs, newUnknown);

    Serial.printf("[ARP] Scan finished. Active: %u | Unknown: %u | New: %u | Named: %u | Free Heap: %lu B\n",
                  _deviceCount, unknownCount, newUnknown, named, (unsigned long)ESP.getFreeHeap());
    PortScannerModule::sendFirstReport();   // After Telegram pairing: once, with what DogC saw
}

// ============================================================================
// DEVICE NAMES
// The router knows names because devices announce them when they ask for an
// IP (DHCP); we can't see that exchange, so we ask in three ways:
//  1. Reverse DNS (PTR) to the router: many routers answer with the DHCP name
//  2. NetBIOS node status (UDP 137): Windows PCs, NAS, Samba
//  3. Unicast mDNS reverse lookup (UDP 5353): Apple devices, Linux (Avahi)
// Query IDs encode: [nonce:8][method:2][device index:6]
// ============================================================================
static uint8_t s_pkt[64];
static uint8_t s_rx[512];

String ArpScannerModule::describeIp(uint32_t ip, String& macOut) {
    macOut = "";
    IPAddress addr(ip);
    for (uint8_t i = 0; i < _deviceCount; i++) {
        if (_devices[i].ip != ip) continue;
        macOut = formatMac(_devices[i].mac);
        const char* name = getDeviceName(_devices[i].mac);
        return String(name[0] ? name : lookupVendor(_devices[i].mac)) + " (" + addr.toString() + ")";
    }
    return addr.toString();
}

const char* ArpScannerModule::getDeviceName(const uint8_t* mac) {
    NameCacheEntry* e = findName(mac);
    return e ? e->name : "";
}

NameCacheEntry* ArpScannerModule::findName(const uint8_t* mac) {
    for (uint8_t i = 0; i < _nameCount; i++) {
        if (memcmp(_names[i].mac, mac, 6) == 0) return &_names[i];
    }
    return nullptr;
}

NameCacheEntry* ArpScannerModule::getOrCreateName(const uint8_t* mac) {
    NameCacheEntry* e = findName(mac);
    if (e) return e;
    if (_nameCount >= MAX_LAN_DEVICES) {
        // FIFO: forget the oldest device
        memmove(&_names[0], &_names[1], sizeof(NameCacheEntry) * (MAX_LAN_DEVICES - 1));
        _nameCount = MAX_LAN_DEVICES - 1;
    }
    e = &_names[_nameCount++];
    memset(e, 0, sizeof(NameCacheEntry));
    memcpy(e->mac, mac, 6);
    return e;
}

bool ArpScannerModule::startNamePhase() {
    _scanNumber++;
    _nameMask = 0;
    for (uint8_t i = 0; i < _deviceCount; i++) {
        NameCacheEntry* e = findName(_devices[i].mac);
        if (e && e->name[0]) continue;                                           // Already named
        if (e && e->tries > 0 && (_round == ROUND_LISTEN || (_scanNumber % NAME_RETRY_SCANS) != 0)) continue; // Retry later (only when asking)
        _nameMask |= (1UL << i);
    }
    if (_nameMask == 0) return false;

    if (!_udp.begin(NAME_QUERY_PORT)) {
        Serial.println(F("[ARP] Name lookup: UDP socket unavailable"));
        return false;
    }
    _udpOpen      = true;
    _nameNonce++;
    _nameIdx      = 0;
    _nameDeadline = 0;
    return true;
}

bool ArpScannerModule::stepNamePhase() {
    pollNameReplies();

    if (_nameIdx < _deviceCount) {
        // Skip the devices that already have a name; one question every ARP_STEP_MS
        while (_nameIdx < _deviceCount && !(_nameMask & (1UL << _nameIdx))) _nameIdx++;
        if (_nameIdx < _deviceCount) {
            if (millis() - _nameSentMs < ARP_STEP_MS) return false;
            _nameSentMs = millis();
            ProbeGate::touch();
        }
        uint8_t sent = 0;
        while (_nameIdx < _deviceCount && sent < NAME_DEVICES_PER_STEP) {
            uint8_t i = _nameIdx++;
            if (!(_nameMask & (1UL << i))) continue;
            sendNameQueries(i);
            sent++;
        }
        if (_nameIdx >= _deviceCount) {
            _nameDeadline = millis() + NAME_WAIT_MS;
        }
        return false;
    }

    if ((long)(millis() - _nameDeadline) < 0) return false;

    pollNameReplies();
    _udp.stop();
    _udpOpen = false;
    return true;
}

// Writes "d.c.b.a.in-addr.arpa" as DNS labels; returns new position
static size_t writeReverseName(uint8_t* buf, size_t p, const IPAddress& ip) {
    for (int i = 3; i >= 0; i--) {
        char oct[4];
        int n = snprintf(oct, sizeof(oct), "%u", (unsigned)ip[i]);
        buf[p++] = (uint8_t)n;
        memcpy(buf + p, oct, n);
        p += n;
    }
    buf[p++] = 7; memcpy(buf + p, "in-addr", 7); p += 7;
    buf[p++] = 4; memcpy(buf + p, "arpa", 4);    p += 4;
    buf[p++] = 0;
    return p;
}

static size_t writeDnsHeader(uint8_t* buf, uint16_t id, bool recursion) {
    memset(buf, 0, 12);
    buf[0] = id >> 8;
    buf[1] = id & 0xFF;
    buf[2] = recursion ? 0x01 : 0x00;   // RD flag
    buf[5] = 1;                          // QDCOUNT = 1
    return 12;
}

void ArpScannerModule::sendNameQueries(uint8_t idx) {
    const LanDevice& d = _devices[idx];
    IPAddress ip(d.ip);

    NameCacheEntry* e = getOrCreateName(d.mac);
    if (e->tries < 255) e->tries++;

    uint16_t base = ((uint16_t)_nameNonce << 8) | (idx & 0x3F);
    size_t p;

    // 1. Reverse DNS to the router
    p = writeDnsHeader(s_pkt, base | (1 << 6), true);
    p = writeReverseName(s_pkt, p, ip);
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x0C;   // QTYPE PTR
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x01;   // QCLASS IN
    _udp.beginPacket(_gatewayIp, 53);
    _udp.write(s_pkt, p);
    _udp.endPacket();

    // 2. NetBIOS node status ("*" wildcard name)
    p = writeDnsHeader(s_pkt, base | (2 << 6), false);
    s_pkt[p++] = 0x20;
    s_pkt[p++] = 'C'; s_pkt[p++] = 'K';      // '*' (0x2A) in NetBIOS encoding
    for (uint8_t i = 0; i < 30; i++) s_pkt[p++] = 'A';   // 15 x 0x00
    s_pkt[p++] = 0x00;
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x21;   // QTYPE NBSTAT
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x01;   // QCLASS IN
    _udp.beginPacket(ip, 137);
    _udp.write(s_pkt, p);
    _udp.endPacket();

    // 3. Unicast mDNS reverse lookup (answered directly to our port)
    p = writeDnsHeader(s_pkt, base | (3 << 6), false);
    p = writeReverseName(s_pkt, p, ip);
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x0C;
    s_pkt[p++] = 0x00; s_pkt[p++] = 0x01;
    _udp.beginPacket(ip, 5353);
    _udp.write(s_pkt, p);
    _udp.endPacket();
}

void ArpScannerModule::pollNameReplies() {
    if (!_udpOpen) return;
    for (uint8_t n = 0; n < 16; n++) {
        int len = _udp.parsePacket();
        if (len <= 0) return;
        int got = _udp.read(s_rx, sizeof(s_rx));
        if (got > 0) handleNameReply(s_rx, (size_t)got);
    }
}

// Skips a (possibly compressed) DNS name; returns false if malformed
static bool skipDnsName(const uint8_t* b, size_t len, size_t& p) {
    while (p < len) {
        uint8_t l = b[p];
        if (l == 0) { p++; return true; }
        if ((l & 0xC0) == 0xC0) { p += 2; return p <= len; }
        p += l + 1;
    }
    return false;
}

// Copies the first label of a (possibly compressed) DNS name, e.g. "Annas-iPhone" from "Annas-iPhone.local"
static bool readFirstLabel(const uint8_t* b, size_t len, size_t p, char* out, size_t outLen) {
    for (uint8_t hops = 0; hops < 8 && p < len; hops++) {
        uint8_t l = b[p];
        if ((l & 0xC0) == 0xC0) {
            if (p + 1 >= len) return false;
            p = ((size_t)(l & 0x3F) << 8) | b[p + 1];
            continue;
        }
        if (l == 0 || p + 1 + l > len) return false;
        size_t n = l < outLen - 1 ? l : outLen - 1;
        memcpy(out, b + p + 1, n);
        out[n] = 0;
        return true;
    }
    return false;
}

// Keeps printable ASCII, trims spaces; rejects empty names or ones made only of digits/dots/dashes
static bool cleanName(char* s) {
    size_t w = 0;
    bool hasLetter = false;
    for (size_t r = 0; s[r]; r++) {
        char c = s[r];
        if (c < 0x20 || c > 0x7E) c = '-';
        if (isalpha((unsigned char)c)) hasLetter = true;
        s[w++] = c;
    }
    while (w > 0 && s[w - 1] == ' ') w--;
    s[w] = 0;
    return w > 0 && hasLetter;
}

void ArpScannerModule::handleNameReply(const uint8_t* b, size_t len) {
    if (len < 12) return;
    uint16_t id = ((uint16_t)b[0] << 8) | b[1];
    if ((id >> 8) != _nameNonce) return;              // Reply from an older lookup
    uint8_t method = (id >> 6) & 0x03;
    uint8_t idx    = id & 0x3F;
    if (idx >= _deviceCount || method == 0) return;
    if (!(b[2] & 0x80)) return;                       // Not a response
    if ((b[3] & 0x0F) != 0) return;                   // Error (e.g. name not found)

    uint16_t qd = ((uint16_t)b[4] << 8) | b[5];
    uint16_t an = ((uint16_t)b[6] << 8) | b[7];
    if (an == 0) return;

    size_t p = 12;
    for (uint16_t q = 0; q < qd; q++) {
        if (!skipDnsName(b, len, p)) return;
        p += 4;
    }
    if (!skipDnsName(b, len, p) || p + 10 > len) return;
    uint16_t type = ((uint16_t)b[p] << 8) | b[p + 1];
    p += 10;   // type, class, ttl, rdlength

    char name[DEVICE_NAME_LEN] = {0};
    if (type == 0x000C) {
        // PTR: the answer is a host name
        if (!readFirstLabel(b, len, p, name, sizeof(name))) return;
    } else if (type == 0x0021) {
        // NBSTAT: list of 18-byte entries (15-char name, suffix, flags)
        if (p >= len) return;
        uint8_t count = b[p++];
        bool found = false;
        for (uint8_t i = 0; i < count && p + 18 <= len; i++, p += 18) {
            uint8_t suffix = b[p + 15];
            bool group = b[p + 16] & 0x80;
            if (suffix == 0x00 && !group) {
                size_t n = 15 < sizeof(name) - 1 ? 15 : sizeof(name) - 1;
                memcpy(name, b + p, n);
                name[n] = 0;
                found = true;
                break;
            }
        }
        if (!found) return;
    } else {
        return;
    }

    if (!cleanName(name)) return;

    // Ignore placeholder names some routers build from the IP (e.g. "host-192-168-1-5")
    IPAddress ip(_devices[idx].ip);
    char dashed[16];
    snprintf(dashed, sizeof(dashed), "%u-%u-%u-%u", ip[0], ip[1], ip[2], ip[3]);
    if (strstr(name, dashed) != nullptr) return;

    NameCacheEntry* e = getOrCreateName(_devices[idx].mac);
    // The router's DHCP name wins: it's the same name the user sees in the router page
    if (e->name[0] == 0 || method == 1) {
        strlcpy(e->name, name, sizeof(e->name));
    }
}
