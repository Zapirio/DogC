// UPnP check against fake routers on the PC.
//
// The REAL src/monitor/upnp_watch.cpp talks to routers that answer the way the
// common families do (miniupnpd, FRITZ!Box-like, ISP modems with chunked answers,
// IGD v2 only, UPnP off, two UPnP devices on the network...).
//   ./build.sh && ./upnp_sim          ./upnp_sim -v NAME   (one, with details)
#include <Arduino.h>
#include <FS.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <map>
#include <vector>
#include <deque>
#include <unistd.h>
#include <sys/wait.h>
#include "monitor/upnp_watch.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/network_manager.h"
#include "security/arp_scanner.h"

bool simVerbose = false, simTg = true, simClock = true, simUp = true;
time_t simLocal = 1764370000;
SimSerial Serial;
SimEsp ESP;
fs::FS dogFS;
static uint32_t g_now = 1000;
uint32_t millis() { return g_now; }
void delay(uint32_t ms) { g_now += ms; }
StorageManager Storage;
TelegramQueueManager TelegramQueue;
ActivityLogManager ActivityLog;
SimNet NetManager;
SimWiFiGw WiFi;
static SystemConfig cfg;

// ---------- the home network ----------
static IPAddress g_gw(192, 168, 1, 1);
IPAddress SimWiFiGw::gatewayIP() { return g_gw; }
static std::vector<LanDevice> g_lan;
uint8_t ArpScannerModule::getDeviceCount() { return g_lan.size(); }
const LanDevice& ArpScannerModule::getDevice(uint8_t i) { return g_lan[i]; }
String ArpScannerModule::describeIp(uint32_t ip, String& macOut) {
    IPAddress a(ip);
    macOut = "";
    for (auto& d : g_lan) if (d.ip == ip) {
        char m[18]; snprintf(m, sizeof m, "AA:BB:CC:00:00:%02X", a[3]); macOut = m;
        return String("Device-") + String((unsigned)a[3]) + " (" + a.toString() + ")";
    }
    return a.toString();
}
static void lan(const char* ip, bool trusted) { IPAddress a; a.fromString(ip); LanDevice d{}; d.ip = a; d.trusted = trusted; g_lan.push_back(d); }

// ---------- fake routers ----------
struct Mapping { std::string desc, proto, client; int ext, in; int enabled; };
struct Service { std::string type; int failCode = 0; std::vector<Mapping> maps; bool prefixed = false; };
struct Router {
    IPAddress ip; uint16_t port = 5000;
    std::vector<std::string> st;           // Search targets it answers
    std::string location, descPath, desc;
    bool chunked = false, descMissing = false, keepAlive = false, anySearch = false;
    uint32_t ssdpDelay = 0;
    std::map<std::string, Service> svc;    // control path -> service
};
static std::vector<Router> g_routers;
static bool g_keepAlive = false;           // The server of the current connection doesn't close it

static std::string httpResp(int code, const std::string& body, bool chunked) {
    std::string r = "HTTP/1.1 " + std::to_string(code) + (code == 200 ? " OK" : code == 500 ? " Internal Server Error" : " Error") +
                    "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nServer: Sim/1.0 UPnP/1.0\r\n";
    if (!chunked) return r + "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    r += "Transfer-Encoding: chunked\r\n\r\n";
    for (size_t i = 0; i < body.size(); i += 37) {      // Small chunks: they cut tags in half
        std::string part = body.substr(i, 37);
        char h[16]; snprintf(h, sizeof h, "%zx\r\n", part.size());
        r += h + part + "\r\n";
    }
    return r + "0\r\n\r\n";
}

static std::string soapEntry(const Service& s, const Mapping& m) {
    std::string p = s.prefixed ? "m:" : "";
    auto el = [&](const char* n, const std::string& v) { return "<" + p + n + ">" + v + "</" + p + n + ">"; };
    return "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
           "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
           "<u:GetGenericPortMappingEntryResponse xmlns:u=\"" + s.type + "\">\r\n" +
           el("NewRemoteHost", "") + el("NewExternalPort", std::to_string(m.ext)) + el("NewProtocol", m.proto) +
           el("NewInternalPort", std::to_string(m.in)) + el("NewInternalClient", m.client) +
           el("NewEnabled", std::to_string(m.enabled)) + el("NewPortMappingDescription", m.desc) +
           el("NewLeaseDuration", "0") + "</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>\r\n";
}
static std::string soapFault(int code) {
    return "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>"
           "<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">"
           "<errorCode>" + std::to_string(code) + "</errorCode><errorDescription>SpecifiedArrayIndexInvalid</errorDescription>"
           "</UPnPError></detail></s:Fault></s:Body></s:Envelope>";
}

static int g_requests = 0;
static std::string serve(Router& r, const std::string& req) {
    g_requests++;
    size_t sp1 = req.find(' '), sp2 = req.find(' ', sp1 + 1);
    std::string method = req.substr(0, sp1), path = req.substr(sp1 + 1, sp2 - sp1 - 1);
    if (method == "GET" && path == r.descPath && !r.descMissing) return httpResp(200, r.desc, r.chunked);
    if (method == "POST" && r.svc.count(path)) {
        Service& s = r.svc[path];
        if (req.find("SOAPAction: \"" + s.type + "#GetGenericPortMappingEntry\"") == std::string::npos) return httpResp(500, soapFault(401), r.chunked);
        if (s.failCode) return httpResp(s.failCode, "", false);
        size_t a = req.find("<NewPortMappingIndex>");
        int idx = a == std::string::npos ? -1 : atoi(req.c_str() + a + 21);
        if (idx >= 0 && idx < (int)s.maps.size()) return httpResp(200, soapEntry(s, s.maps[idx]), r.chunked);
        return httpResp(500, soapFault(713), r.chunked);
    }
    return httpResp(404, "", false);
}

bool WiFiClient::connect(const IPAddress& ip, uint16_t port, int) {
    for (auto& r : g_routers) if ((uint32_t)r.ip == (uint32_t)ip && r.port == port) { _open = true; _ip = ip; _port = port; _req.clear(); _resp.clear(); _pos = 0; _answered = false; g_keepAlive = r.keepAlive; return true; }
    return false;
}
int WiFiClient::available() {
    if (!_open) return 0;
    if (!_answered) {
        _answered = true;
        for (auto& r : g_routers) if ((uint32_t)r.ip == _ip && r.port == _port) _resp = serve(r, _req);
    }
    return (int)(_resp.size() - _pos);
}
int WiFiClient::read() { if (!available()) return -1; return (uint8_t)_resp[_pos++]; }
// A keep-alive server: after its answer the connection stays open (no more data), until the timeout
bool WiFiClient::connected() { return _open && (_pos < _resp.size() || (_answered && g_keepAlive)); }

struct Udp { std::string data; uint32_t at; };
static std::deque<Udp> g_udpIn;
static bool g_udpOpen = false;
bool WiFiUDP::begin(uint16_t) { g_udpOpen = true; g_udpIn.clear(); return true; }
void WiFiUDP::stop() { g_udpOpen = false; g_udpIn.clear(); }
int WiFiUDP::endPacket() {
    if (!(_to == IPAddress(239, 255, 255, 250)) || _toPort != 1900) return 1;
    for (auto& r : g_routers) {
        if (r.anySearch) {                      // A TV answering every search with its own type
            g_udpIn.push_back({"HTTP/1.1 200 OK\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nlocation: " + r.location + "\r\n\r\n", g_now + r.ssdpDelay});
            continue;
        }
        for (auto& st : r.st)
            if (_out.find("ST: " + st + "\r\n") != std::string::npos)
                g_udpIn.push_back({"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: " + st + "\r\nUSN: uuid:sim::" + st +
                                   "\r\nEXT:\r\nSERVER: Sim UPnP/1.0\r\nlocation: " + r.location + "\r\n\r\n", g_now + r.ssdpDelay});
    }
    return 1;
}
int WiFiUDP::parsePacket() {
    for (auto it = g_udpIn.begin(); it != g_udpIn.end(); ++it)
        if ((int32_t)(g_now - it->at) >= 0) { _cur = it->data; g_udpIn.erase(it); return _cur.size(); }
    return 0;
}
int WiFiUDP::read(uint8_t* b, size_t n) { size_t k = std::min(n, _cur.size()); memcpy(b, _cur.data(), k); _cur.clear(); return k; }

// ---------- description templates ----------
static std::string svcXml(const std::string& type, const std::string& ctl) {
    return "<service><serviceType>" + type + "</serviceType><serviceId>urn:upnp-org:serviceId:X</serviceId>"
           "<controlURL>" + ctl + "</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL></service>";
}
static std::string descXml(int igdVer, const std::string& services, const std::string& urlBase = "") {
    return "<?xml version=\"1.0\"?>\r\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\r\n  <specVersion><major>1</major><minor>0</minor></specVersion>\r\n" +
           (urlBase.size() ? "  <URLBase>" + urlBase + "</URLBase>\r\n" : std::string()) +
           "  <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:" + std::to_string(igdVer) + "</deviceType>"
           "<friendlyName>Router &amp; Co</friendlyName><iconList/>\r\n"
           "    <serviceList>" + svcXml("urn:schemas-upnp-org:service:Layer3Forwarding:1", "/ctl/L3F") + "</serviceList>\r\n"
           "    <deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:" + std::to_string(igdVer) + "</deviceType>"
           "<serviceList>" + svcXml("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/ctl/CmnIfCfg") + "</serviceList>"
           "<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:" + std::to_string(igdVer) + "</deviceType>"
           "<serviceList>" + services + "</serviceList></device></deviceList></device></deviceList>\r\n  </device>\r\n</root>\r\n";
}

// ---------- running the check ----------
static bool runCheck() {
    for (int i = 0; i < 400; i++) {                     // Steps, as the scheduler would call them
        if (UpnpWatchModule::runStep()) return true;
        g_now += 20;
    }
    return false;
}
static int fails = 0;
#define CHECK(cond, ...) do { bool _c = (cond); printf("    %s ", _c ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) fails++; } while (0)
static bool logged(const char* what) { for (auto& l : ActivityLog.lines) if (l.find(what) != std::string::npos) return true; return false; }
static const UpnpMap* findMap(int ext) { for (uint8_t i = 0; i < UpnpWatchModule::getCount(); i++) if (UpnpWatchModule::getMap(i).ext == ext) return &UpnpWatchModule::getMap(i); return nullptr; }

static Router miniupnpd() {
    Router r;
    r.ip = g_gw; r.port = 5000;
    r.st = {"urn:schemas-upnp-org:device:InternetGatewayDevice:1"};
    r.location = "http://192.168.1.1:5000/rootDesc.xml"; r.descPath = "/rootDesc.xml";
    r.desc = descXml(1, svcXml("urn:schemas-upnp-org:service:WANIPConnection:1", "/ctl/IPConn"));
    Service s; s.type = "urn:schemas-upnp-org:service:WANIPConnection:1";
    s.maps = {{"Xbox", "UDP", "192.168.1.30", 3074, 3074, 1}, {"Plex Media Server", "TCP", "192.168.1.20", 32400, 32400, 1}};
    r.svc["/ctl/IPConn"] = s;
    return r;
}

static void sc_miniupnpd() {
    lan("192.168.1.30", true); lan("192.168.1.20", true); lan("192.168.1.40", false);
    g_routers = {miniupnpd()};
    CHECK(runCheck(), "the check ends");
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 2, "UPnP on, 2 ports found (state %u, %u)", UpnpWatchModule::getState(), UpnpWatchModule::getCount());
    const UpnpMap* x = findMap(3074);
    CHECK(x && !strcmp(x->desc, "Xbox") && x->proto == 'U' && IPAddress(x->ip) == IPAddress(192, 168, 1, 30), "Xbox, UDP 3074, 192.168.1.30");
    CHECK(TelegramQueue.sent.size() == 1 && TelegramQueue.sent[0].first == LVL_WARN, "first result: one ⚠️ summary on Telegram");
    CHECK(UpnpWatchModule::bannerShown(), "dashboard banner: UPnP is on");
    runCheck();
    CHECK(TelegramQueue.sent.size() == 1, "same ports again: no new message");
    g_routers[0].svc["/ctl/IPConn"].maps.push_back({"Remote desktop", "TCP", "192.168.1.40", 3389, 3389, 1});
    runCheck();
    CHECK(TelegramQueue.sent.size() == 2 && TelegramQueue.sent[1].first == LVL_DANGER, "a new risky port: 🔴 on Telegram");
    CHECK(TelegramQueue.sent.size() == 2 && TelegramQueue.sent[1].second.find("Remote desktop") != std::string::npos, "the message names it");
    CHECK(logged("Opened to the internet: Remote desktop"), "the opening is in the activity log (and the NAS log)");
    g_routers[0].svc["/ctl/IPConn"].maps.erase(g_routers[0].svc["/ctl/IPConn"].maps.begin());   // Xbox closes it
    runCheck();
    CHECK(logged("Closed: Xbox"), "a closed port is logged");
    CHECK(TelegramQueue.sent.size() == 2, "closing is not a Telegram message");
    UpnpWatchModule::dismiss();
    CHECK(!UpnpWatchModule::bannerShown(), "the banner closes with ✕");
    g_routers[0].svc["/ctl/IPConn"].maps.push_back({"Xbox", "UDP", "192.168.1.30", 3074, 3074, 1});
    runCheck();
    CHECK(TelegramQueue.sent.size() == 2, "the Xbox opening the same port again: already known, no message");
}

static void sc_fritz() {
    g_gw = IPAddress(192, 168, 178, 1);
    Router r;
    r.ip = g_gw; r.port = 49000;
    r.st = {"urn:schemas-upnp-org:device:InternetGatewayDevice:1"};
    r.location = "http://192.168.178.1:49000/igddesc.xml"; r.descPath = "/igddesc.xml";
    r.desc = descXml(1, svcXml("urn:schemas-upnp-org:service:WANIPConnection:1", "/igdupnp/control/WANIPConn1") +
                        svcXml("urn:schemas-upnp-org:service:WANPPPConnection:1", "/igdupnp/control/WANPPPConn1"));
    Service ip; ip.type = "urn:schemas-upnp-org:service:WANIPConnection:1"; ip.failCode = 401;   // Not the line in use
    Service ppp; ppp.type = "urn:schemas-upnp-org:service:WANPPPConnection:1";
    ppp.maps = {{"Plex &amp; Friends", "TCP", "192.168.178.20", 32400, 32400, 1}};
    r.svc["/igdupnp/control/WANIPConn1"] = ip;
    r.svc["/igdupnp/control/WANPPPConn1"] = ppp;
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 1, "falls back to WANPPPConnection (DSL modems)");
    CHECK(UpnpWatchModule::getCount() && !strcmp(UpnpWatchModule::getMap(0).desc, "Plex & Friends"), "description decoded: \"%s\"",
          UpnpWatchModule::getCount() ? UpnpWatchModule::getMap(0).desc : "-");
}

static void sc_isp() {
    g_gw = IPAddress(192, 168, 0, 1);
    Router r;
    r.ip = g_gw; r.port = 52869;
    r.st = {"urn:schemas-upnp-org:device:InternetGatewayDevice:1"};
    r.location = "http://192.168.0.1:52869/gatedesc.xml"; r.descPath = "/gatedesc.xml";
    r.chunked = true;
    r.desc = descXml(1, svcXml("urn:schemas-upnp-org:service:WANIPConnection:1", "upnp/control/WANIPConn1"), "http://192.168.0.1:52869/");
    Service s; s.type = "urn:schemas-upnp-org:service:WANIPConnection:1"; s.prefixed = true;
    s.maps = {{"Camera", "TCP", "192.168.0.50", 8554, 554, 1}, {"Game", "UDP", "192.168.0.60", 27015, 27015, 0}};
    r.svc["/upnp/control/WANIPConn1"] = s;
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 2, "chunked answers, URLBase + relative URL, prefixed tags (%u)", UpnpWatchModule::getCount());
    const UpnpMap* c = findMap(8554);
    CHECK(c && c->in == 554 && !strcmp(c->desc, "Camera"), "camera: 8554 -> 554");
    CHECK(c && UpnpWatchModule::isRisky(*c), "a camera stream (RTSP) open to the internet is risky");
    const UpnpMap* g = findMap(27015);
    CHECK(g && !g->enabled, "a disabled rule is read as disabled");
    CHECK(TelegramQueue.sent.size() == 1 && TelegramQueue.sent[0].first == LVL_DANGER, "first summary is 🔴 (risky port)");
}

static void sc_v2() {
    Router r = miniupnpd();
    r.st = {"urn:schemas-upnp-org:device:InternetGatewayDevice:2"};
    r.desc = descXml(2, svcXml("urn:schemas-upnp-org:service:WANIPConnection:2", "/ctl/IPConn2"));
    Service s; s.type = "urn:schemas-upnp-org:service:WANIPConnection:2";
    s.maps = {{"Teams", "UDP", "192.168.1.31", 50000, 50000, 1}};
    r.svc.clear(); r.svc["/ctl/IPConn2"] = s;
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 1, "IGD version 2 only");
}

static void sc_off() {
    g_routers.clear();
    runCheck();
    CHECK(UpnpWatchModule::getState() == 1 && UpnpWatchModule::getCount() == 0, "no answer: UPnP off");
    CHECK(TelegramQueue.sent.size() == 1 && TelegramQueue.sent[0].first == LVL_OK, "one silent ✅ message the first time");
    CHECK(!UpnpWatchModule::bannerShown(), "no banner");
    runCheck();
    CHECK(TelegramQueue.sent.size() == 1, "nothing more next time");
    g_routers = {miniupnpd()};                          // Someone turns UPnP on (or a router reset)
    runCheck();
    bool turnedOn = false;
    for (auto& m : TelegramQueue.sent) if (m.second.find("UPnP was turned on") != std::string::npos) turnedOn = true;
    CHECK(turnedOn, "UPnP turned on later: ⚠️ on Telegram");
    CHECK(UpnpWatchModule::bannerShown(), "and the banner shows");
}

static void sc_twoDevices() {
    Router mesh = miniupnpd();                          // A mesh node / second router that answers first
    mesh.ip = IPAddress(192, 168, 1, 50);
    mesh.location = "http://192.168.1.50:5000/rootDesc.xml";
    mesh.svc["/ctl/IPConn"].maps = {{"Not the router", "TCP", "192.168.1.9", 1234, 1234, 1}};
    Router gw = miniupnpd();
    gw.ssdpDelay = 600;
    g_routers = {mesh, gw};
    runCheck();
    CHECK(UpnpWatchModule::getCount() == 2 && findMap(3074), "the router's list is used, not the other device's");
}

static void sc_many() {
    Router r = miniupnpd();
    r.svc["/ctl/IPConn"].maps.clear();
    for (int i = 0; i < 25; i++) r.svc["/ctl/IPConn"].maps.push_back({"App " + std::to_string(i), "TCP", "192.168.1.30", 40000 + i, 40000 + i, 1});
    g_routers = {r};
    g_requests = 0;
    runCheck();
    CHECK(UpnpWatchModule::getCount() == UPNP_MAX_MAPS, "25 rules: the first %u kept", UPNP_MAX_MAPS);
    CHECK(g_requests <= UPNP_MAX_MAPS + 2, "and no more questions than needed (%d)", g_requests);
}

static void sc_broken() {
    Router r = miniupnpd();
    r.descMissing = true;
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 3, "the router answers but its description is missing: \"can't read the list\"");
    CHECK(logged("didn't give the list"), "logged");
}

static void sc_tvFirst() {
    Router tv = miniupnpd();                    // A smart TV: answers every search, first, with its own description
    tv.ip = IPAddress(192, 168, 1, 77); tv.port = 8008;
    tv.location = "http://192.168.1.77:8008/ssdp/device-desc.xml"; tv.descPath = "/ssdp/device-desc.xml";
    tv.desc = "<?xml version=\"1.0\"?><root><device><deviceType>urn:dial-multiscreen-org:device:dial:1</deviceType></device></root>";
    tv.svc.clear(); tv.anySearch = true;
    Router gw = miniupnpd(); gw.ssdpDelay = 1500;   // The router answers later
    g_routers = {tv, gw};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 2, "a TV answering first is ignored: the router's list is read (state %u)", UpnpWatchModule::getState());
}

static void sc_tvOnly() {
    Router tv = miniupnpd();                    // UPnP off on the router, but a TV answers every search
    tv.ip = IPAddress(192, 168, 1, 77); tv.port = 8008;
    tv.location = "http://192.168.1.77:8008/ssdp/device-desc.xml"; tv.descPath = "/ssdp/device-desc.xml";
    tv.desc = "<?xml version=\"1.0\"?><root><device><deviceType>urn:dial-multiscreen-org:device:dial:1</deviceType></device></root>";
    tv.svc.clear(); tv.anySearch = true;
    g_routers = {tv};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 1, "UPnP off on the router + a chatty TV: \"UPnP is off\", not \"can't read the list\" (state %u)", UpnpWatchModule::getState());
}

static void sc_keepAlive() {
    Router r = miniupnpd(); r.keepAlive = true;  // Doesn't close the connection after answering
    g_routers = {r};
    uint32_t t0 = millis();
    runCheck();
    uint32_t took = millis() - t0;
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 2, "a router that keeps the connection open: list read");
    CHECK(took < 9000, "without waiting for each answer to time out (%.1f s)", took / 1000.0);
}

static void sc_bigDesc() {
    Router r = miniupnpd();
    std::string pad;                             // An ISP modem with a very long description
    for (int i = 0; i < 300; i++) pad += svcXml("urn:example:service:Vendor" + std::to_string(i) + ":1", "/vendor/" + std::to_string(i));
    r.desc = descXml(1, pad + svcXml("urn:schemas-upnp-org:service:WANIPConnection:1", "/ctl/IPConn"));
    g_routers = {r};
    runCheck();
    CHECK(r.desc.size() > 40000, "description of %zu KB", r.desc.size() / 1024);
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 2, "the port service near the end is found");
}

static void sc_refused() {
    Router r = miniupnpd();
    r.svc["/ctl/IPConn"].failCode = 403;         // The router refuses to give the list
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 3, "refused: \"can't read the list\"");
    CHECK(UpnpWatchModule::getWhy().indexOf("HTTP 403") >= 0, "and says why: %s", UpnpWatchModule::getWhy().c_str());
    bool logged403 = false;
    for (auto& l : ActivityLog.lines) if (l.find("HTTP 403") != std::string::npos) logged403 = true;
    CHECK(logged403, "also in the log");
}

static void sc_empty() {
    Router r = miniupnpd();
    r.svc["/ctl/IPConn"].maps.clear();          // UPnP on, nothing open
    g_routers = {r};
    runCheck();
    CHECK(UpnpWatchModule::getState() == 2 && UpnpWatchModule::getCount() == 0, "UPnP on, 0 ports");
    bool okLine = false, warnLine = false;
    for (auto& l : ActivityLog.lines) { if (l.rfind("UPNP 0 ", 0) == 0) okLine = true; if (l.rfind("UPNP 1 ", 0) == 0) warnLine = true; }
    CHECK(okLine && !warnLine, "nothing open: ✅ in the activity log, not ⚠️");
    CHECK(TelegramQueue.sent.size() == 1 && TelegramQueue.sent[0].first == LVL_OK, "first summary: a silent ✅");
    CHECK(UpnpWatchModule::bannerShown(), "the banner still says UPnP is on");
}

struct Sc { const char* name; const char* what; void (*fn)(); };
static const Sc SCS[] = {
    {"miniupnpd", "OpenWrt / TP-Link / Asus style, then ports open and close", sc_miniupnpd},
    {"fritz",     "FRITZ!Box style: the IP service refuses, PPP answers",       sc_fritz},
    {"isp",       "ISP modem: chunked, URLBase, relative URL, prefixed tags",   sc_isp},
    {"v2",        "IGD version 2 only",                                         sc_v2},
    {"off",       "UPnP off, then turned on",                                   sc_off},
    {"two",       "two UPnP devices answer",                                    sc_twoDevices},
    {"many",      "more rules than DogC keeps",                             sc_many},
    {"tv",        "a TV answers every search first",                            sc_tvFirst},
    {"empty",     "UPnP on but nothing open: a good result",                     sc_empty},
    {"tvonly",    "UPnP off on the router, a TV answers every search",          sc_tvOnly},
    {"keepalive", "a router that keeps the connection open",                   sc_keepAlive},
    {"bigdesc",   "an ISP modem with a 60+ KB description",                     sc_bigDesc},
    {"refused",   "the router refuses the list: the reason is shown",           sc_refused},
    {"broken",    "a router with a broken description",                         sc_broken},
};

int main(int argc, char** argv) {
    const char* only = nullptr;
    for (int i = 1; i < argc; i++) { if (!strcmp(argv[i], "-v")) simVerbose = true; else only = argv[i]; }
    setvbuf(stdout, nullptr, _IONBF, 0);
    int bad = 0, n = 0;
    for (auto& s : SCS) {
        if (only && strcmp(only, s.name)) continue;
        n++;
        printf("\n== %s: %s\n", s.name, s.what);
        pid_t p = fork();
        if (p == 0) { UpnpWatchModule::begin(&cfg); s.fn(); _exit(fails ? 1 : 0); }
        int st = 0;
        waitpid(p, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) { bad++; if (!WIFEXITED(st)) printf("    CRASH (signal %d)\n", WTERMSIG(st)); }
    }
    printf("\n%d of %d scenarios passed\n", n - bad, n);
    return bad ? 1 : 0;
}
