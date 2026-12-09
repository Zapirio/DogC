#include "monitor/upnp_watch.h"
#include "core/timing.h"
#include "core/probe_gate.h"
#include <WiFi.h>
#include <WiFiUdp.h>
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"

SystemConfig* UpnpWatchModule::_cfg = nullptr;
UpnpMap* UpnpWatchModule::_maps = nullptr;
uint8_t  UpnpWatchModule::_count = 0;
uint8_t  UpnpWatchModule::_state = 0;
uint32_t UpnpWatchModule::_lastSec = 0;
bool     UpnpWatchModule::_dismissed = false;
String   UpnpWatchModule::_why;

static const uint32_t UPNP_FIRST_MS   = 600000UL;    // First check 10 minutes after start (see config.h)
static const uint32_t SSDP_WAIT_MS    = 3000UL;
static const uint32_t HTTP_TIMEOUT_MS = 3000UL;
static const uint16_t SSDP_LOCAL_PORT = 50312;
static const uint8_t  SEEN_MAX        = 48;          // Devices/ports remembered as "already reported"

// Ports that should never be open from the internet
static const uint16_t RISKY_PORTS[] = {21, 22, 23, 135, 137, 138, 139, 445, 554, 1433, 1883, 2323, 3306, 3389,
                                       5432, 5900, 5901, 8554};

// ---------------------------------------------------------------------------
// Step machine state (only while a check runs)
// ---------------------------------------------------------------------------
enum Phase : uint8_t { PH_IDLE, PH_SSDP, PH_DESC, PH_LIST };
static Phase    s_phase = PH_IDLE;
static WiFiUDP  s_udp;
static bool     s_udpOpen = false;
static uint32_t s_t0 = 0, s_lastRunMs = 0;
static bool     s_ranOnce = false;
static IPAddress s_host;                 // The router's UPnP web server
static uint16_t s_port = 80;
static String   s_descPath;
// Port services found in the description, best first: WANIPConnection:2, :1, WANPPPConnection:1
static String   s_svc[3], s_ctl[3];
static int8_t   s_try = -1;              // Candidate being used
static uint8_t  s_idx = 0;               // Next mapping index to ask for
static UpnpMap* s_scan = nullptr;        // Mappings found by this check (heap, only while it runs)
static String   s_why;                   // Why the list couldn't be read (state 3), in plain words
static int      s_lastCode = 0;          // HTTP status of the last question to the router
static uint8_t  s_scanN = 0;

static uint32_t nowSec() { return millis() / 1000; }

static void freeScan() {
    if (s_udpOpen) { s_udp.stop(); s_udpOpen = false; }
    delete[] s_scan;
    s_scan = nullptr;
    s_scanN = 0;
    for (int i = 0; i < 3; i++) { s_svc[i] = String(); s_ctl[i] = String(); }
    s_descPath = String();
    s_phase = PH_IDLE;
}

// ---------------------------------------------------------------------------
// Tiny XML reader: fed one byte at a time, reports each element's text when it
// closes. Ignores namespace prefixes ("u:NewExternalPort") and the order of
// elements, so the small differences between router brands don't matter.
// ---------------------------------------------------------------------------
struct TagScan {
    char tag[32];
    char text[96];
    uint8_t tl = 0, xl = 0;
    bool inTag = false;
    void (*onElement)(const char* name, const char* text) = nullptr;

    static void decode(char* s) {                 // &amp; &lt; &gt; &quot; &apos;
        static const char* const ent[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"};
        static const char rep[] = {'&', '<', '>', '"', '\''};
        char* w = s;
        for (char* r = s; *r;) {
            bool done = false;
            if (*r == '&') for (int i = 0; i < 5 && !done; i++) {
                size_t n = strlen(ent[i]);
                if (!strncmp(r, ent[i], n)) { *w++ = rep[i]; r += n; done = true; }
            }
            if (!done) *w++ = *r++;
        }
        *w = 0;
    }
    bool nameDone = false;
    void feed(char c) {
        if (inTag) {
            if (c == '>') {
                inTag = false;
                tag[tl] = 0;
                if (tag[0] == '/' && onElement) {         // "</name>": the element's text is complete
                    const char* name = strchr(tag, ':');
                    name = name ? name + 1 : tag + 1;
                    text[xl] = 0;
                    decode(text);
                    onElement(name, text);
                }
                xl = 0;                                    // Text after a tag belongs to the next element
                return;
            }
            if (nameDone) return;                          // Attributes: ignored
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || (c == '/' && tl > 0)) { nameDone = true; return; }
            if (tl < sizeof(tag) - 1) tag[tl++] = c;
        } else if (c == '<') {
            inTag = true;
            tl = 0;
            nameDone = false;
        } else if (xl < sizeof(text) - 1) {
            text[xl++] = c;
        }
    }
};

// One HTTP/1.0 exchange (no keep-alive, usually no chunking). The body goes to
// the scanner; chunked answers are decoded too. Returns the HTTP status, -1 on error.
static int httpExchange(const IPAddress& ip, uint16_t port, const String& req, TagScan& sc) {
    WiFiClient c;
    if (!c.connect(ip, port, 2000)) return -1;
    c.print(req);
    uint32_t t0 = millis();
    int status = -1;
    bool body = false, chunked = false;
    char line[80];
    uint8_t ll = 0;
    uint32_t chunkLeft = 0, total = 0;
    int32_t length = -1;                     // Content-Length: stop there (some routers keep the connection open)
    bool chunkSizeLine = true;
    while (millis() - t0 < HTTP_TIMEOUT_MS) {
        if (!c.available()) {
            if (!c.connected()) break;
            delay(2);
            continue;
        }
        int ch = c.read();
        if (ch < 0) break;
        if (!body) {
            if (ch == '\n') {
                line[ll] = 0;
                if (ll && line[ll - 1] == '\r') line[--ll] = 0;
                if (status < 0 && !strncmp(line, "HTTP/", 5)) {
                    const char* sp = strchr(line, ' ');
                    if (sp) status = atoi(sp + 1);
                } else if (!strncasecmp(line, "Transfer-Encoding:", 18) && strstr(line, "hunked")) {
                    chunked = true;
                } else if (!strncasecmp(line, "Content-Length:", 15)) {
                    length = atol(line + 15);
                } else if (ll == 0) {
                    body = true;
                }
                ll = 0;
            } else if (ll < sizeof(line) - 1) {
                line[ll++] = (char)ch;
            }
            continue;
        }
        if (++total > 262144) break;             // Descriptions are a few KB, some ISP modems far more
        if (!chunked) {
            sc.feed((char)ch);
            if (length >= 0 && (int32_t)total >= length) break;   // The whole answer arrived
            continue;
        }
        if (chunkSizeLine) {                     // "1f4\r\n"
            if (ch == '\n') {
                if (ll == 0) continue;               // The empty line after a chunk's data
                line[ll] = 0;
                chunkLeft = strtoul(line, nullptr, 16);
                ll = 0;
                chunkSizeLine = false;
                if (chunkLeft == 0) break;
            } else if (ch != '\r' && ll < sizeof(line) - 1) {
                line[ll++] = (char)ch;
            }
        } else if (chunkLeft) {
            sc.feed((char)ch);
            if (--chunkLeft == 0) chunkSizeLine = true;   // Then "\r\n" before the next size (skipped as empty)
        }
    }
    c.stop();
    return status;
}

// "http://192.168.1.1:5000/rootDesc.xml" -> host, port, path
static bool parseUrl(const String& url, IPAddress& host, uint16_t& port, String& path) {
    if (!url.startsWith("http://")) return false;
    int hs = 7, pe = url.indexOf('/', hs);
    String hp = pe < 0 ? url.substring(hs) : url.substring(hs, pe);
    path = pe < 0 ? String("/") : url.substring(pe);
    int colon = hp.indexOf(':');
    port = colon < 0 ? 80 : (uint16_t)hp.substring(colon + 1).toInt();
    return host.fromString(colon < 0 ? hp : hp.substring(0, colon)) && port;
}

// ---------------------------------------------------------------------------
// 1. SSDP
// ---------------------------------------------------------------------------
static bool ssdpStart() {
    if (!s_udp.begin(SSDP_LOCAL_PORT)) return false;
    s_udpOpen = true;
    static const char* const ST[] = {"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
                                     "urn:schemas-upnp-org:device:InternetGatewayDevice:1"};
    for (const char* st : ST) {
        String m = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ";
        m += st;
        m += "\r\n\r\n";
        s_udp.beginPacket(IPAddress(239, 255, 255, 250), 1900);
        s_udp.write((const uint8_t*)m.c_str(), m.length());
        s_udp.endPacket();
    }
    s_t0 = millis();
    return true;
}

// Reads the answers; true once the router's (or, if it never answers, any) description is known
static bool ssdpPoll(bool& done) {
    char buf[512];
    IPAddress gw = WiFi.gatewayIP();
    for (int n = 0; n < 8; n++) {
        int len = s_udp.parsePacket();
        if (len <= 0) break;
        int got = s_udp.read((uint8_t*)buf, sizeof(buf) - 1);
        if (got <= 0) continue;
        buf[got] = 0;
        // Only an Internet Gateway answers: some TVs, printers and speakers answer
        // every search with their own description (no ports in it)
        bool igd = false;
        for (char* p = buf; *p && !igd; p++)
            if ((p == buf || p[-1] == '\n') && (!strncasecmp(p, "ST:", 3) || !strncasecmp(p, "NT:", 3))) {
                char* e = p;
                while (*e && *e != '\r' && *e != '\n') e++;
                char c = *e; *e = 0;
                igd = strstr(p, "InternetGatewayDevice") || strstr(p, "WANIPConnection") || strstr(p, "WANPPPConnection");
                *e = c;
            }
        if (!igd) continue;
        // "LOCATION: http://..." (any case)
        for (char* p = buf; *p; p++) {
            if ((p == buf || p[-1] == '\n') && !strncasecmp(p, "LOCATION:", 9)) {
                char* v = p + 9;
                while (*v == ' ') v++;
                char* e = v;
                while (*e && *e != '\r' && *e != '\n') e++;
                String url(v);
                url = url.substring(0, e - v);
                IPAddress h;
                uint16_t port;
                String path;
                if (parseUrl(url, h, port, path) && (h == gw || !s_descPath.length())) {
                    s_host = h;
                    s_port = port;
                    s_descPath = path;
                    if (h == gw) { done = true; return true; }   // The router itself: no need to wait more
                }
                break;
            }
        }
    }
    if (millis() - s_t0 >= SSDP_WAIT_MS) { done = true; return s_descPath.length() > 0; }
    done = false;
    return false;
}

// ---------------------------------------------------------------------------
// 2. Description
// ---------------------------------------------------------------------------
static String s_curSvc, s_base;
static void onDescElement(const char* name, const char* text) {
    if (!strcasecmp(name, "serviceType")) s_curSvc = text;
    else if (!strcasecmp(name, "URLBase")) s_base = text;
    else if (!strcasecmp(name, "controlURL")) {
        int8_t rank = s_curSvc.indexOf("WANIPConnection:2") >= 0 ? 0 :
                      s_curSvc.indexOf("WANIPConnection:1") >= 0 ? 1 :
                      s_curSvc.indexOf("WANPPPConnection:1") >= 0 ? 2 : -1;
        if (rank >= 0 && !s_ctl[rank].length()) { s_svc[rank] = s_curSvc; s_ctl[rank] = text; }
    }
}

static bool readDescription() {
    TagScan sc;
    sc.onElement = onDescElement;
    s_curSvc = String();
    s_base = String();
    String req = "GET " + s_descPath + " HTTP/1.0\r\nHost: " + s_host.toString() + ":" + String(s_port) +
                 "\r\nConnection: close\r\n\r\n";
    int code = httpExchange(s_host, s_port, req, sc);
    s_curSvc = String();
    if (code != 200) {
        s_why = code < 0 ? "its UPnP description didn't arrive (no answer from " + s_host.toString() + ":" + String(s_port) + ")"
                         : "its UPnP description gave an error (HTTP " + String(code) + ")";
        return false;
    }
    // A control URL may be absolute, or relative to URLBase (rare) or to the description
    for (int i = 0; i < 3; i++) {
        if (!s_ctl[i].length()) continue;
        if (s_ctl[i].startsWith("http://")) {
            IPAddress h; uint16_t p; String path;
            if (parseUrl(s_ctl[i], h, p, path)) s_ctl[i] = path; else s_ctl[i] = String();
        } else if (s_base.length() && !s_ctl[i].startsWith("/")) {
            IPAddress h; uint16_t p; String path;
            if (parseUrl(s_base, h, p, path)) s_ctl[i] = (path.endsWith("/") ? path : path + "/") + s_ctl[i];
        } else if (!s_ctl[i].startsWith("/")) {
            s_ctl[i] = "/" + s_ctl[i];
        }
    }
    s_base = String();
    bool any = s_ctl[0].length() || s_ctl[1].length() || s_ctl[2].length();
    if (!any) s_why = "its UPnP description has no port service (WANIPConnection / WANPPPConnection)";
    return any;
}

// ---------------------------------------------------------------------------
// 3. The list, one entry per step
// ---------------------------------------------------------------------------
static UpnpMap s_entry;
static bool    s_entryOk = false;
static void onEntryElement(const char* name, const char* text) {
    if (!strcasecmp(name, "NewExternalPort"))      { s_entry.ext = (uint16_t)atoi(text); s_entryOk = s_entry.ext > 0; }
    else if (!strcasecmp(name, "NewInternalPort"))  s_entry.in = (uint16_t)atoi(text);
    else if (!strcasecmp(name, "NewProtocol"))      s_entry.proto = (text[0] == 'U' || text[0] == 'u') ? 'U' : 'T';
    else if (!strcasecmp(name, "NewInternalClient")) { IPAddress a; if (a.fromString(text)) s_entry.ip = (uint32_t)a; }
    else if (!strcasecmp(name, "NewEnabled"))       s_entry.enabled = text[0] != '0' && strcasecmp(text, "false") != 0;
    else if (!strcasecmp(name, "NewPortMappingDescription")) {
        size_t w = 0;
        for (const char* p = text; *p && w < sizeof(s_entry.desc) - 1; p++)
            if ((uint8_t)*p >= 0x20 && *p != '|') s_entry.desc[w++] = *p;
        s_entry.desc[w] = 0;
    }
}

// 1 = an entry, 0 = no more entries, -1 = this service can't answer
static int8_t readEntry(uint8_t idx) {
    memset(&s_entry, 0, sizeof(s_entry));
    s_entry.proto = 'T';
    s_entry.enabled = true;
    s_entryOk = false;
    const String& svc = s_svc[s_try];
    String body = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                  "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
                  "<u:GetGenericPortMappingEntry xmlns:u=\"" + svc + "\"><NewPortMappingIndex>" + String(idx) +
                  "</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>";
    String req = "POST " + s_ctl[s_try] + " HTTP/1.0\r\nHost: " + s_host.toString() + ":" + String(s_port) +
                 "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" + svc +
                 "#GetGenericPortMappingEntry\"\r\nConnection: close\r\nContent-Length: " + String(body.length()) +
                 "\r\n\r\n" + body;
    body = String();
    TagScan sc;
    sc.onElement = onEntryElement;
    int code = httpExchange(s_host, s_port, req, sc);
    s_lastCode = code;
    if (code == 200 && s_entryOk) return 1;
    if (code == 500) return 0;                    // 713 "no such entry" (or another SOAP fault): the list ends here
    return -1;
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
bool UpnpWatchModule::isRisky(const UpnpMap& m) {
    for (uint16_t p : RISKY_PORTS) if (m.ext == p || m.in == p) return true;
    for (uint8_t i = 0; i < ArpScannerModule::getDeviceCount(); i++) {   // An untrusted device opening ports
        const LanDevice& d = ArpScannerModule::getDevice(i);
        if (d.ip == m.ip) return !d.trusted;
    }
    return false;
}

uint8_t UpnpWatchModule::riskyCount() {
    uint8_t n = 0;
    for (uint8_t i = 0; i < _count; i++) n += isRisky(_maps[i]) ? 1 : 0;
    return n;
}

// "Xbox · Living room TV (192.168.1.30) · UDP 3074"
static String describe(const UpnpMap& m) {
    String mac;
    String who = ArpScannerModule::describeIp(m.ip, mac);
    String s = m.desc[0] ? String(m.desc) + " · " : String();
    s += who + " · " + (m.proto == 'U' ? "UDP " : "TCP ") + String(m.ext);
    if (m.in && m.in != m.ext) s += " → " + String(m.in);
    if (!m.enabled) s += " (disabled)";
    return s;
}

// The key of "already reported": device (its MAC if known, else its address) + port + protocol
struct SeenKey { uint8_t dev[6]; uint8_t port[2]; uint8_t proto; };
// "AA:BB:CC:DD:EE:FF" -> 6 bytes (by hand: sscanf alone would add ~15 KB of C library to the firmware)
static bool parseMac(const String& s, uint8_t* out) {
    if (s.length() != 17) return false;
    for (int i = 0; i < 6; i++) {
        uint8_t v = 0;
        for (int j = 0; j < 2; j++) {
            char c = s[i * 3 + j];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') v |= (c | 0x20) - 'a' + 10;
            else return false;
        }
        if (i < 5 && s[i * 3 + 2] != ':') return false;
        out[i] = v;
    }
    return true;
}

static void keyOf(const UpnpMap& m, SeenKey& k) {
    String mac;
    ArpScannerModule::describeIp(m.ip, mac);
    memset(&k, 0, sizeof(k));
    if (parseMac(mac, k.dev)) {
        // The device's MAC
    } else {
        k.dev[0] = k.dev[1] = 0xFF;            // No MAC known: its address
        memcpy(k.dev + 2, &m.ip, 4);
    }
    k.port[0] = m.ext >> 8;
    k.port[1] = m.ext & 0xFF;
    k.proto = m.proto;
}

static bool sameMap(const UpnpMap& a, const UpnpMap& b) {
    return a.ip == b.ip && a.ext == b.ext && a.proto == b.proto;
}

static void finish(uint8_t state) {
    bool firstEver = Storage.loadUInt("upnp_init", 0) == 0;
    bool firstBoot = UpnpWatchModule::getState() == 0;
    uint8_t prevState = UpnpWatchModule::getState();
    uint32_t wasOn = Storage.loadUInt("upnp_on", 0);   // Last definite answer: 1 off, 2 on

    // What opened / closed since the last check (activity log -> also the NAS log)
    UpnpMap* prev = nullptr;
    uint8_t prevN = UpnpWatchModule::getCount();
    if (prevN && state == 2) {
        prev = new (std::nothrow) UpnpMap[prevN];
        if (prev) for (uint8_t i = 0; i < prevN; i++) prev[i] = UpnpWatchModule::getMap(i);
    }
    if (state == 2 && !firstBoot && prev) {
        for (uint8_t i = 0; i < s_scanN; i++) {
            bool known = false;
            for (uint8_t j = 0; j < prevN && !known; j++) known = sameMap(s_scan[i], prev[j]);
            if (!known) ActivityLog.add("UPNP", !UpnpWatchModule::isRisky(s_scan[i]), "Opened to the internet: " + describe(s_scan[i]));
        }
        for (uint8_t j = 0; j < prevN; j++) {
            bool still = false;
            for (uint8_t i = 0; i < s_scanN && !still; i++) still = sameMap(s_scan[i], prev[j]);
            if (!still) ActivityLog.add("UPNP", true, "Closed: " + describe(prev[j]));
        }
    }
    delete[] prev;

    if (state == 3) {                           // Found, but couldn't read: keep the previous list
        ActivityLog.add("UPNP", false, "The router has UPnP but didn't give the list of open ports: " + s_why);
        UpnpWatchModule::_publish(3);           // The dashboard says so (the list stays as it was)
        return;
    }

    // Seen before? (flash)
    SeenKey* seen = new (std::nothrow) SeenKey[SEEN_MAX];
    uint8_t seenN = 0;
    if (seen) {
        File f = LittleFS.open(PATH_UPNP_SEEN, FILE_READ);
        if (f) { seenN = f.read((uint8_t*)seen, sizeof(SeenKey) * SEEN_MAX) / sizeof(SeenKey); f.close(); }
    }
    String lines;
    uint8_t newN = 0, riskyNew = 0, listed = 0;
    bool seenDirty = false;
    for (uint8_t i = 0; i < s_scanN; i++) {
        SeenKey k;
        keyOf(s_scan[i], k);
        bool known = false;
        for (uint8_t j = 0; j < seenN && !known; j++) known = !memcmp(&seen[j], &k, sizeof(k));
        bool risky = UpnpWatchModule::isRisky(s_scan[i]);
        if (!known && seen) {
            if (seenN >= SEEN_MAX) { memmove(seen, seen + 1, sizeof(SeenKey) * (SEEN_MAX - 1)); seenN--; }
            seen[seenN++] = k;
            seenDirty = true;
        }
        if (firstEver || !known) {
            if (!firstEver) newN++;
            if (risky) riskyNew++;
            if (listed < 10) {
                lines += String(risky ? "🔴 " : "⚠️ ") + TelegramQueueManager::escapeMarkdown(describe(s_scan[i])) + "\n";
                listed++;
            }
        }
    }
    if (seenDirty) {
        File f = LittleFS.open(PATH_UPNP_SEEN, FILE_WRITE);
        if (f) { f.write((const uint8_t*)seen, sizeof(SeenKey) * seenN); f.close(); }
    }
    delete[] seen;

    // Publish the list for the dashboard
    UpnpWatchModule::_publish(state);

    String tail = "\nApps and devices open these by themselves through UPnP. If you don't recognize one, "
                  "turn UPnP off in your router (some game consoles and video calls work better with it on).";
    if (firstEver) {
        Storage.saveUInt("upnp_init", 1);
        if (state == 1) {
            ActivityLog.note("UPNP", LVL_OK, "UPnP is off on your router: no app can open ports by itself");
            TelegramQueue.enqueue("✅ *Open ports to the internet*\n\nUPnP is off on your router (or not supported): "
                                  "no app or device can open a port from the internet by itself.", LVL_OK);
        } else {
            // Nothing open = nothing exposed: a good result (UPnP being on is the banner's job)
            AlertLevel lv = riskyNew ? LVL_DANGER : s_scanN ? LVL_WARN : LVL_OK;
            ActivityLog.note("UPNP", lv, s_scanN ? "UPnP is on: " + String(s_scanN) + " port(s) open to the internet"
                                                 : String("UPnP is on, nothing is open to the internet right now"));
            String msg = String(riskyNew ? "🔴" : s_scanN ? "⚠️" : "✅") + " *Open ports to the internet*\n\nUPnP is on in your router: "
                         "apps and devices can open ports from the internet by themselves.\n";
            msg += s_scanN ? "\nOpen right now:\n" + lines : String("\nNothing is open right now.\n");
            if (s_scanN > 10) msg += "...and " + String(s_scanN - 10) + " more (see the dashboard)\n";
            msg += s_scanN ? tail : String("\nNothing to do. If no game console or app at home needs UPnP, you can turn it off in your router.");
            TelegramQueue.enqueue(msg, lv);
        }
    } else {
        if (state == 2 && wasOn == 1) {
            ActivityLog.alert("UPNP", "UPnP was turned on in your router", LVL_WARN);
            TelegramQueue.enqueue("⚠️ *UPnP was turned on in your router*\n\nApps and devices can now open ports "
                                  "from the internet by themselves. A router reset or update often turns it on.", LVL_WARN);
        } else if (state == 1 && wasOn == 2) {
            ActivityLog.alert("UPNP", "UPnP is off now", LVL_OK);
            TelegramQueue.enqueue("✅ *UPnP is off now*\nNo app can open ports from the internet by itself any more.", LVL_OK);
        }
        if (newN) {
            AlertLevel lv = riskyNew ? LVL_DANGER : LVL_WARN;
            ActivityLog.alert("UPNP", String(newN) + " new port(s) opened to the internet", lv);
            String msg = String(riskyNew ? "🔴" : "⚠️") + " *New port" + (newN > 1 ? "s" : "") + " open to the internet*\n\n" + lines;
            if (riskyNew) msg += "\n🔴 = a risky service, or a device you haven't trusted. Check it now.\n";
            TelegramQueue.enqueue(msg + tail, lv);
        } else if (firstBoot && prevState == 0) {
            ActivityLog.note("UPNP", state == 2 && s_scanN ? LVL_WARN : LVL_OK,
                             state != 2 ? String("UPnP is off on your router")
                             : s_scanN ? "UPnP on: " + String(s_scanN) + " port(s) open to the internet"
                                       : String("UPnP is on, nothing is open to the internet right now"));
        }
    }
    if (state == 1 || state == 2) {
        if (wasOn != state) {
            Storage.saveUInt("upnp_on", state);
            if (state == 1) { Storage.saveUInt("upnp_dis", 0); UpnpWatchModule::_resetBanner(); }   // On again later: banner again
        }
    }
}

void UpnpWatchModule::_publish(uint8_t state) {
    _state = state;
    _why = state == 3 ? s_why : String();
    _lastSec = nowSec() | 1;
    if (state == 2 || state == 1) {
        uint8_t n = state == 2 ? s_scanN : 0;
        UpnpMap* m = n ? new (std::nothrow) UpnpMap[n] : nullptr;
        if (n && !m) return;                   // No RAM right now: keep the previous list
        for (uint8_t i = 0; i < n; i++) m[i] = s_scan[i];
        delete[] _maps;
        _maps  = m;
        _count = n;
    }
}

void UpnpWatchModule::_resetBanner() { _dismissed = false; }

// ---------------------------------------------------------------------------
// Scheduler
// ---------------------------------------------------------------------------
void UpnpWatchModule::begin(SystemConfig* cfg) {
    _cfg = cfg;
    _dismissed = Storage.loadUInt("upnp_dis", 0) == 1;
}

bool UpnpWatchModule::isDue() {
    if (!_cfg || !_cfg->upnpEnabled) return false;
    uint32_t now = millis();
    if (!s_ranOnce) return now >= UPNP_FIRST_MS;
    return now - s_lastRunMs >= Timing::ms(Timing::UPNP);
}

void UpnpWatchModule::abort() {
    freeScan();
    s_ranOnce = true;
    s_lastRunMs = millis();
}

bool UpnpWatchModule::runStep() {
    if (!NetManager.isUplinkConnected()) { abort(); return true; }
    switch (s_phase) {
        case PH_IDLE:
            if (!ProbeGate::take()) return false;    // Each question to the router goes through the gate
            s_ranOnce = true;
            s_lastRunMs = millis();
            s_why = String();
            s_lastCode = 0;
            if (!ssdpStart()) { ActivityLog.add("UPNP", false, "Can't look for UPnP right now, will retry"); freeScan(); return true; }
            s_phase = PH_SSDP;
            return false;

        case PH_SSDP: {
            bool done = false;
            bool found = ssdpPoll(done);
            if (!done) return false;
            s_udp.stop();
            s_udpOpen = false;
            if (!found) { finish(1); freeScan(); return true; }   // Nobody answered: UPnP off (or unsupported)
            s_phase = PH_DESC;
            return false;
        }

        case PH_DESC:
            if (!ProbeGate::take()) return false;
            if (!readDescription()) { finish(3); freeScan(); return true; }
            s_try = -1;
            for (int8_t i = 0; i < 3 && s_try < 0; i++) if (s_ctl[i].length()) s_try = i;
            s_scan = new (std::nothrow) UpnpMap[UPNP_MAX_MAPS];
            if (!s_scan) { freeScan(); return true; }
            s_scanN = 0;
            s_idx = 0;
            s_phase = PH_LIST;
            return false;

        case PH_LIST: {
            if (!ProbeGate::take()) return false;
            int8_t r = readEntry(s_idx);
            if (r < 0) {
                // This service can't answer: try the next one (e.g. PPP on a DSL modem), from the start
                int8_t next = -1;
                for (int8_t i = s_try + 1; i < 3 && next < 0; i++) if (s_ctl[i].length()) next = i;
                if (next >= 0 && s_idx == 0) { s_try = next; return false; }
                if (s_idx == 0) s_why = s_lastCode < 0 ? String("no answer when asking it for the list")
                                                     : "it refused the list (HTTP " + String(s_lastCode) + ")";
                finish(s_idx == 0 ? 3 : 2);
                freeScan();
                return true;
            }
            if (r == 1 && s_scanN < UPNP_MAX_MAPS) s_scan[s_scanN++] = s_entry;
            if (r == 0 || ++s_idx >= 64 || s_scanN >= UPNP_MAX_MAPS) {
                finish(2);
                freeScan();
                return true;
            }
            return false;
        }
    }
    return true;
}

bool UpnpWatchModule::bannerShown() { return _state == 2 && !_dismissed; }

void UpnpWatchModule::dismiss() {
    if (_dismissed) return;
    _dismissed = true;
    Storage.saveUInt("upnp_dis", 1);
}
