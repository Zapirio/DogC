#include "security/port_scanner.h"
#include "core/timing.h"
#include "core/probe_gate.h"
#include "security/arp_scanner.h"

// Top 60 most common TCP ports (PROGMEM = kept in flash)
const uint16_t TOP_60_PORTS[TOP_PORTS_COUNT] PROGMEM = {
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80,
    81, 88, 110, 111, 119, 123, 135, 137, 138, 139,
    143, 161, 162, 179, 194, 389, 443, 445, 465, 500,
    514, 515, 548, 554, 587, 631, 636, 873, 993, 995,
    1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 3000,
    3306, 3389, 5000, 5060, 5432, 5900, 8000, 8080, 8443, 8883
};

// Plain-language explanations (string literals live in flash).
// The check runs from inside the home network: it shows what the router offers
// to local devices, not necessarily what is reachable from the internet.
static const PortInfo PORT_INFO[] = {
    {20,   LVL_WARN,   "FTP data",   "File transfer without encryption. Fine if you share a USB drive this way, otherwise turn it off."},
    {21,   LVL_WARN,   "FTP",        "File transfer without encryption. Fine if you share a USB drive this way, otherwise turn it off."},
    {22,   LVL_WARN,   "SSH",        "Remote command access. Fine if you enabled it yourself, otherwise turn it off."},
    {23,   LVL_DANGER, "Telnet",     "Old remote access without encryption. It should be turned off."},
    {25,   LVL_WARN,   "SMTP",       "Mail server. Unusual on a home router."},
    {53,   LVL_OK,     "DNS",        "Translates website names into addresses. Normal for a router."},
    {80,   LVL_OK,     "HTTP",       "Router settings page. Normal."},
    {110,  LVL_WARN,   "POP3",       "Mail service. Unusual on a home router."},
    {111,  LVL_WARN,   "RPC",        "Remote service used by Linux/NAS devices. Unusual on a router."},
    {123,  LVL_OK,     "NTP",        "Clock synchronization. Normal."},
    {135,  LVL_WARN,   "MS-RPC",     "Windows remote service. Unusual on a router."},
    {137,  LVL_WARN,   "NetBIOS",    "Old Windows file sharing. Fine if you share a USB drive, otherwise turn it off."},
    {138,  LVL_WARN,   "NetBIOS",    "Old Windows file sharing. Fine if you share a USB drive, otherwise turn it off."},
    {139,  LVL_WARN,   "NetBIOS",    "Old Windows file sharing. Fine if you share a USB drive, otherwise turn it off."},
    {143,  LVL_WARN,   "IMAP",       "Mail service. Unusual on a home router."},
    {161,  LVL_WARN,   "SNMP",       "Network management. Often on by default; safer off if you don't use it."},
    {162,  LVL_WARN,   "SNMP",       "Network management. Often on by default; safer off if you don't use it."},
    {443,  LVL_OK,     "HTTPS",      "Router settings page (encrypted). Normal."},
    {445,  LVL_WARN,   "SMB",        "Windows file sharing. Fine if you share a USB drive from the router, otherwise turn it off."},
    {500,  LVL_WARN,   "VPN (IKE)",  "VPN service. Fine if you set up a VPN yourself."},
    {515,  LVL_OK,     "Printer",    "Printer sharing. Normal if a printer is connected."},
    {548,  LVL_WARN,   "AFP",        "Apple file sharing. Fine if you use it, otherwise turn it off."},
    {554,  LVL_WARN,   "RTSP",       "Video streaming (cameras). Unusual on a router."},
    {631,  LVL_OK,     "IPP",        "Printer sharing. Normal if a printer is connected."},
    {873,  LVL_WARN,   "rsync",      "File synchronization. Unusual on a router."},
    {1080, LVL_WARN,   "SOCKS",      "Proxy service. Unusual on a home router."},
    {1194, LVL_WARN,   "OpenVPN",    "VPN service. Fine if you set up a VPN yourself."},
    {1433, LVL_WARN,   "MSSQL",      "Database. Unusual on a router."},
    {1521, LVL_WARN,   "Oracle DB",  "Database. Unusual on a router."},
    {1723, LVL_WARN,   "PPTP VPN",   "Old VPN type with weak security. Prefer a modern VPN."},
    {1883, LVL_WARN,   "MQTT",       "Smart-home messaging without encryption."},
    {2049, LVL_WARN,   "NFS",        "File sharing. Unusual on a router."},
    {3306, LVL_WARN,   "MySQL",      "Database. Unusual on a router."},
    {3389, LVL_DANGER, "RDP",        "Windows Remote Desktop. It should not be open on a router."},
    {5000, LVL_WARN,   "UPnP",       "Lets apps open ports automatically. Common, but safer off if you don't need it."},
    {5060, LVL_OK,     "SIP (VoIP)", "Internet telephone. Normal if your router handles your phone line."},
    {5432, LVL_WARN,   "PostgreSQL", "Database. Unusual on a router."},
    {5900, LVL_DANGER, "VNC",        "Remote screen control. It should not be open on a router."},
    {8080, LVL_OK,     "HTTP-Alt",   "Alternative settings page. Usually normal."},
    {8443, LVL_OK,     "HTTPS-Alt",  "Alternative settings page (encrypted). Usually normal."},
};
static const PortInfo UNKNOWN_PORT_INFO = {0, LVL_WARN, "TCP", "Less common service. Fine if you recognize it, otherwise check your router settings."};

static const char* levelIcon(AlertLevel lv) {
    return lv == LVL_DANGER ? "🔴" : lv == LVL_WARN ? "⚠️" : "✅";
}

bool      PortScannerModule::_deepEnabled = false;
uint32_t  PortScannerModule::_deepPort = 1;
unsigned long PortScannerModule::_deepNextMs = 0;
uint16_t  PortScannerModule::_deepSinceSave = 0;
uint16_t  PortScannerModule::_deepFound[24];
uint8_t   PortScannerModule::_deepFoundCount = 0;
String    PortScannerModule::_deepLast = "";
uint32_t  PortScannerModule::_deepCycles = 0;

uint16_t  PortScannerModule::_openPorts[TOP_PORTS_COUNT];
uint8_t   PortScannerModule::_openCount = 0;
IPAddress PortScannerModule::_lastTarget;
uint32_t  PortScannerModule::_lastScanSec = 0;
String    PortScannerModule::_lastDangerSet = "";

bool      PortScannerModule::_fastRunning = false;
IPAddress PortScannerModule::_fastTarget;
uint8_t   PortScannerModule::_fastIndex = 0;
uint16_t  PortScannerModule::_scanPorts[TOP_PORTS_COUNT];
uint8_t   PortScannerModule::_scanCount = 0;

bool PortScannerModule::checkTcpPort(const IPAddress& ip, uint16_t port, uint16_t timeoutMs) {
    WiFiClient client;
    bool open = client.connect(ip, port, timeoutMs);
    if (open) {
        client.stop();
    }
    return open;
}

const PortInfo& PortScannerModule::getPortInfo(uint16_t port) {
    for (const PortInfo& p : PORT_INFO) {
        if (p.port == port) return p;
    }
    return UNKNOWN_PORT_INFO;
}

String PortScannerModule::getServiceName(uint16_t port) {
    return String(getPortInfo(port).name);
}

AlertLevel PortScannerModule::getVerdictLevel() {
    AlertLevel worst = LVL_OK;
    for (uint8_t i = 0; i < _openCount; i++) {
        AlertLevel lv = getPortInfo(_openPorts[i]).level;
        if (lv > worst) worst = lv;
    }
    return worst;
}

const char* PortScannerModule::getVerdictText() {
    switch (getVerdictLevel()) {
        case LVL_DANGER:
            return "Risky services are open on your router. Consider turning them off in the router settings.";
        case LVL_WARN:
            return "Looks mostly fine, but some services are worth a look.";
        default:
            return _openCount == 0
                ? "Everything looks fine to me: no common service is open on your router."
                : "Everything looks fine to me: only the usual router services are open.";
    }
}

// ============================================================================
// 1. FAST PORT SCANNER (TOP 60 PORTS ON THE ROUTER), INCREMENTAL
// Checks FAST_PORTS_PER_STEP ports per scheduler step so the web server stays responsive.
// ============================================================================
#define FAST_PORTS_PER_STEP  1
// The speed (ports per minute) is chosen by the user, 5 by default: 60 ports in ~12 min.
// A burst of knocks is what routers block as a port scan; and each knock goes through the gate.
#define FAST_PORT_GAP_MS     Timing::gapMs(Timing::PORT_SPEED)
static uint32_t s_fastNextMs = 0;

bool PortScannerModule::runFastScanStep() {
    if (!_fastRunning) {
        if (!NetManager.isUplinkConnected()) {
            ActivityLog.add("PORTS", false, "Skipped: Wi-Fi not connected");
            return true;
        }
        _fastTarget  = WiFi.gatewayIP();   // Target: the home router
        _fastIndex   = 0;
        _scanCount   = 0;
        _fastRunning = true;
        Serial.printf("[PORTS] Starting Fast Scan (Top 60) on %s...\n", _fastTarget.toString().c_str());
        return false;
    }

    if (!NetManager.isUplinkConnected()) {
        _fastRunning = false;
        ActivityLog.add("PORTS", false, "Scan aborted: Wi-Fi connection lost");
        return true;
    }

    if ((int32_t)(millis() - s_fastNextMs) < 0) return false;
    if (!ProbeGate::take()) return false;   // One probe of the network at a time, for all of DogC
    s_fastNextMs = millis() + FAST_PORT_GAP_MS;
    for (uint8_t n = 0; n < FAST_PORTS_PER_STEP && _fastIndex < TOP_PORTS_COUNT; n++, _fastIndex++) {
        uint16_t port = pgm_read_word(&TOP_60_PORTS[_fastIndex]);
        if (checkTcpPort(_fastTarget, port, 160)) {
            _scanPorts[_scanCount++] = port;
        }
    }

    if (_fastIndex < TOP_PORTS_COUNT) return false;

    finishFastScan();
    return true;
}

uint32_t PortScannerModule::getFastEtaSec() {
    if (!_fastRunning || _fastIndex >= TOP_PORTS_COUNT) return 0;
    return (uint32_t)(TOP_PORTS_COUNT - _fastIndex) * FAST_PORT_GAP_MS / 1000UL;
}

uint8_t PortScannerModule::getFastProgressPercent() {
    if (!_fastRunning) return 100;
    return (uint8_t)((_fastIndex * 100UL) / TOP_PORTS_COUNT);
}

void PortScannerModule::finishFastScan() {
    _fastRunning = false;

    // Publish results
    memcpy(_openPorts, _scanPorts, sizeof(uint16_t) * _scanCount);
    _openCount   = _scanCount;
    _lastTarget  = _fastTarget;
    _lastScanSec = millis() / 1000;

    String ipStr = _lastTarget.toString();
    Storage.logEvent("PORTS", "Fast scan on " + ipStr + " found " + String(_openCount) + " open ports.");

    // Count per level and collect dangerous ports
    uint8_t warnCount = 0, dangerCount = 0;
    String dangerSet;
    String dangerLines;
    for (uint8_t i = 0; i < _openCount; i++) {
        const PortInfo& info = getPortInfo(_openPorts[i]);
        if (info.level == LVL_WARN) warnCount++;
        if (info.level == LVL_DANGER) {
            dangerCount++;
            if (dangerSet.length()) dangerSet += ", ";
            dangerSet += String(_openPorts[i]) + " " + info.name;
            dangerLines += "• " + String(_openPorts[i]) + " " + info.name + ": " + info.note + "\n";
        }
    }

    AlertLevel verdict = getVerdictLevel();
    String summary;
    if (verdict == LVL_DANGER) {
        summary = "Router ports: " + String(dangerCount) + " risky service" + (dangerCount == 1 ? "" : "s") + " open";
    } else if (verdict == LVL_WARN) {
        summary = "Router ports: mostly fine, " + String(warnCount) + " worth a look";
    } else {
        summary = "Router ports: everything looks fine (" + String(_openCount) + " usual service" +
                  (_openCount == 1 ? "" : "s") + ")";
    }
    ActivityLog.note("PORTS", verdict, summary);

    // Alert only when the set of dangerous ports changes, not on every periodic check.
    // What was reported is kept in flash, so a restart doesn't repeat it.
    static bool loaded = false;
    if (!loaded) { loaded = true; _lastDangerSet = Storage.readFileChunk(PATH_PORT_SEEN); }
    if (dangerSet.length() > 0 && dangerSet != _lastDangerSet) {
        ActivityLog.alert("PORTS", "Risky services open on router: " + dangerSet, LVL_DANGER);

        String alert = "🔴 *Risky services open on your router* (" + ipStr + ")\n\n";
        alert += dangerLines;
        alert += "\nYou can usually turn them off in the router settings: http://" + ipStr;
        TelegramQueue.enqueue(alert, LVL_DANGER);
    }
    if (dangerSet != _lastDangerSet) {
        if (dangerSet.length()) Storage.overwriteFile(PATH_PORT_SEEN, dangerSet);
        else LittleFS.remove(PATH_PORT_SEEN);
    }
    _lastDangerSet = dangerSet;

    sendFirstReport();

    Serial.printf("[PORTS] Fast scan finished. Open: %u | Free Heap: %lu B\n",
                  _openCount, (unsigned long)ESP.getFreeHeap());
}

// Sent once after Telegram is paired, even when everything is fine, so the user
// knows the guard is working. Later messages are sent only when something is wrong.
void PortScannerModule::sendFirstReport() {
    if (!Storage.isFirstReportPending()) return;

    AlertLevel verdict = getVerdictLevel();
    String msg = String(levelIcon(verdict)) + " *First check complete*\n\n";
    msg += "🔌 *Router ports:* ";
    if (_lastScanSec) { msg += getVerdictText(); msg += "\n"; }
    else msg += "not checked yet: press Check now in the dashboard when you like (it knocks on your router's doors).\n";
    for (uint8_t i = 0; i < _openCount && i < 10; i++) {
        const PortInfo& info = getPortInfo(_openPorts[i]);
        msg += String(levelIcon(info.level)) + " " + String(_openPorts[i]) + " " + info.name + "\n";
    }
    if (_openCount > 10) msg += "...and " + String(_openCount - 10) + " more\n";

    if (ArpScannerModule::getLastScanSec() > 0) {
        uint8_t total = ArpScannerModule::getDeviceCount();
        uint8_t untrusted = 0;
        for (uint8_t i = 0; i < total; i++) {
            if (!ArpScannerModule::getDevice(i).trusted) untrusted++;
        }
        msg += "\n🛡️ *Home network:* " + String(total) + " devices online";
        if (untrusted > 0) {
            msg += ", " + String(untrusted) + " not trusted yet. Review them in the dashboard: http://" +
                   String(MDNS_HOSTNAME) + ".local\n";
        } else {
            msg += ", all trusted.\n";
        }
    }

    msg += "\nFrom now on I'll message you only when something needs your attention.";

    if (TelegramQueue.enqueue(msg, LVL_WARN)) {   // Rings once even if all is fine: it is the first feedback
        Storage.setFirstReportPending(false);
    }
}

// ============================================================================
// 2. DEEP PORT SCANNER (ALL 65,535 PORTS, SLOW AND STEADY)
// One port at a time at the speed chosen by the user, only while the scheduler is idle. The 60 ports
// of the quick check are skipped. Progress and findings are saved in NVS, so a
// reboot resumes where it stopped. At 5 ports a minute a full cycle takes about 9 days.
// ============================================================================
#define DEEP_MAX_FOUND (sizeof(_deepFound) / sizeof(_deepFound[0]))

bool PortScannerModule::isTopPort(uint16_t port) {
    for (uint8_t i = 0; i < TOP_PORTS_COUNT; i++) {
        if (pgm_read_word(&TOP_60_PORTS[i]) == port) return true;
    }
    return false;
}

String PortScannerModule::deepFoundCsv() {
    String csv;
    for (uint8_t i = 0; i < _deepFoundCount; i++) {
        if (i) csv += ',';
        csv += _deepFound[i];
    }
    return csv;
}

void PortScannerModule::deepRestart() {
    bool was = _deepEnabled;
    if (was) setDeepEnabled(false);
    _deepPort = 1;
    _deepSinceSave = 0;
    _deepFoundCount = 0;
    Storage.saveUInt("deep_port", 1);
    Storage.saveString("deep_found", "");
    if (was) setDeepEnabled(true);
}

void PortScannerModule::setDeepEnabled(bool on) {
    if (on && !_deepEnabled) {
        _deepPort   = Storage.loadUInt("deep_port", 1);
        _deepCycles = Storage.loadUInt("deep_cycles", 0);
        _deepLast   = Storage.loadString("deep_last", "");
        if (_deepPort < 1 || _deepPort > 65535) _deepPort = 1;

        // Ports found so far in the current cycle
        _deepFoundCount = 0;
        String csv = Storage.loadString("deep_found", "");
        int pos = 0;
        while (pos < (int)csv.length() && _deepFoundCount < DEEP_MAX_FOUND) {
            int end = csv.indexOf(',', pos);
            if (end < 0) end = csv.length();
            long v = csv.substring(pos, end).toInt();
            if (v > 0 && v <= 65535) _deepFound[_deepFoundCount++] = (uint16_t)v;
            pos = end + 1;
        }
        _deepEnabled = true;
        _deepNextMs  = millis() + 30000UL;   // Let the boot tasks run first
        Serial.printf("[DEEP] Enabled, resuming at port %lu\n", (unsigned long)_deepPort);
    } else if (!on && _deepEnabled) {
        Storage.saveUInt("deep_port", _deepPort);
        _deepEnabled = false;
    }
}

uint8_t PortScannerModule::getDeepProgressPercent() {
    return (uint8_t)(((_deepPort - 1) * 100UL) / 65535UL);
}

void PortScannerModule::stepIdleScan() {
    if (!_deepEnabled || !NetManager.isUplinkConnected()) return;
    if ((long)(millis() - _deepNextMs) < 0) return;
    if (ESP.getFreeHeap() < MIN_HEAP_FOR_SCAN) return;
    if (!ProbeGate::take()) return;           // One probe of the network at a time, for all of DogC
    _deepNextMs = millis() + Timing::gapMs(Timing::DEEP_SPEED);

    while (_deepPort <= 65535 && isTopPort((uint16_t)_deepPort)) _deepPort++;
    if (_deepPort > 65535) {
        finishDeepCycle();
        return;
    }

    uint16_t port = (uint16_t)_deepPort;
    if (checkTcpPort(WiFi.gatewayIP(), port, 200)) {
        bool known = false;
        for (uint8_t i = 0; i < _deepFoundCount; i++) known |= (_deepFound[i] == port);
        if (!known && _deepFoundCount < DEEP_MAX_FOUND) {
            _deepFound[_deepFoundCount++] = port;
            Storage.saveString("deep_found", deepFoundCsv());
            const PortInfo& info = getPortInfo(port);
            ActivityLog.note("DEEP", info.level, "Deep scan: port " + String(port) + " (" + info.name + ") open on router");
        }
    }

    _deepPort++;
    if (++_deepSinceSave >= DEEP_SCAN_SAVE_EVERY) {
        _deepSinceSave = 0;
        Storage.saveUInt("deep_port", _deepPort);
    }
}

void PortScannerModule::finishDeepCycle() {
    String found = deepFoundCsv();
    bool first   = (_deepCycles == 0);
    bool changed = (found != _deepLast);
    _deepCycles++;

    AlertLevel worst = LVL_OK;
    String lines;
    for (uint8_t i = 0; i < _deepFoundCount; i++) {
        const PortInfo& info = getPortInfo(_deepFound[i]);
        if (info.level > worst) worst = info.level;
        lines += String(levelIcon(info.level)) + " " + String(_deepFound[i]) + " " + info.name + ": " + info.note + "\n";
    }

    String summary = _deepFoundCount == 0 ? String("Deep scan complete: no extra open ports")
                                          : "Deep scan complete: " + String(_deepFoundCount) + " extra open port" +
                                            (_deepFoundCount == 1 ? "" : "s");
    ActivityLog.note("DEEP", worst, summary);

    if (first || changed) {
        if (_deepFoundCount > 0) ActivityLog.alert("DEEP", summary, worst);
        String msg = "🐢 *Deep port scan complete*\nAll 65,535 ports of your router were checked.\n\n";
        if (_deepFoundCount == 0) {
            msg += "✅ No other open ports found. Everything looks fine to me.";
        } else {
            msg += "Other open ports found:\n" + lines;
            msg += "\nIf you don't recognize them, check your router settings (port forwarding, UPnP, remote access).";
        }
        if (changed && !first) msg += "\n\n_The list changed since the previous full scan._";
        TelegramQueue.enqueue(msg, worst);
    }

    // Round over: it stops (manual); the next Start begins a new round
    _deepEnabled    = false;
    _deepLast       = found;
    _deepFoundCount = 0;
    _deepPort       = 1;
    _deepSinceSave  = 0;
    Storage.saveString("deep_last", _deepLast);
    Storage.saveString("deep_found", "");
    Storage.saveUInt("deep_cycles", _deepCycles);
    Storage.saveUInt("deep_port", _deepPort);
}
