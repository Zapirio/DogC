// Fake network settings check (another DHCP server, passive) on the PC: the REAL
// src/monitor/dhcp_watch.cpp with a fake lease, router and DNS.
//   ./build.sh && ./dhcp_sim        ./dhcp_sim -v
#include <Arduino.h>
#include <FS.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include "lwip/dhcp.h"
#include "monitor/dhcp_watch.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/network_manager.h"
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "security/arp_scanner.h"
#include <vector>

bool simVerbose = false, simTg = true, simClock = true, simUp = true;
time_t simLocal = 0;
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

// ---------- the lease DogC got ----------
static bool g_lease = true;
static struct netif g_nif;
static struct dhcp g_dhcp;
static IPAddress g_gw(192, 168, 1, 1), g_dns1(192, 168, 1, 1), g_dns2((uint32_t)0);
static esp_netif_t* g_handle = (esp_netif_t*)&g_nif;
esp_netif_t* esp_netif_get_handle_from_ifkey(const char*) { return g_handle; }
void* esp_netif_get_netif_impl(esp_netif_t*) { return &g_nif; }
int dhcp_supplied_address(const struct netif*) { return g_lease; }
struct dhcp* sim_dhcp_data(struct netif*) { return &g_dhcp; }
IPAddress SimWiFiGw::gatewayIP() { return g_gw; }
IPAddress SimWiFiGw::dnsIP(int i) { return i == 0 ? g_dns1 : g_dns2; }
static void server(IPAddress a) { g_dhcp.server_ip_addr.u_addr.addr = (uint32_t)a; }

// ---------- a tiny UDP stack with lwIP's rule for a shared port ----------
uint32_t esp_random() { static uint32_t x = 12345; x = x * 1103515245 + 12345; return x; }
void esp_fill_random(void* b, size_t n) { for (size_t i = 0; i < n; i++) ((uint8_t*)b)[i] = esp_random(); }
String ArpScannerModule::describeIp(uint32_t ip, String& macOut) { macOut = ""; return IPAddress(ip).toString(); }
const ip_addr_t sim_ip_any = {{0}}, sim_ip_bcast = {{0xFFFFFFFF}};
struct udp_pcb* udp_pcbs = nullptr;
static struct udp_pcb g_dhcpClient = {nullptr, 68, 0, nullptr};   // DogC's own DHCP client
static bool g_bindRefuses = false;
static std::vector<uint32_t> g_servers;                           // DHCP servers that answer
static std::vector<uint8_t> g_question;
static int g_alloc = 0;
extern "C" {
struct pbuf* pbuf_alloc(pbuf_layer, u16_t len, pbuf_type) { g_alloc++; auto* p = new pbuf; p->payload = new uint8_t[len]; p->len = len; return p; }
void pbuf_free(struct pbuf* p) { g_alloc--; delete[] (uint8_t*)p->payload; delete p; }
u16_t pbuf_copy_partial(const struct pbuf* p, void* buf, u16_t len, u16_t off) { u16_t n = p->len > off ? std::min<u16_t>(len, p->len - off) : 0; memcpy(buf, (uint8_t*)p->payload + off, n); return n; }
struct udp_pcb* udp_new(void) { auto* u = new udp_pcb{}; return u; }
err_t udp_bind(struct udp_pcb* pcb, const ip_addr_t*, u16_t port) {
    if (g_bindRefuses) return ERR_USE;
    for (auto* u = udp_pcbs; u; u = u->next)          // lwIP: both must allow sharing the port
        if (u != pcb && u->local_port == port && (!(pcb->so_options & SOF_REUSEADDR) || !(u->so_options & SOF_REUSEADDR))) return ERR_USE;
    pcb->local_port = port;
    pcb->next = udp_pcbs; udp_pcbs = pcb;             // lwIP puts it first
    return ERR_OK;
}
void udp_recv(struct udp_pcb* pcb, udp_recv_fn fn, void*) { pcb->recv = fn; }
void udp_remove(struct udp_pcb* pcb) {
    for (auto** u = &udp_pcbs; *u; u = &(*u)->next) if (*u == pcb) { *u = pcb->next; break; }
    delete pcb;
}
err_t udp_sendto_if(struct udp_pcb* pcb, struct pbuf* p, const ip_addr_t* dst, u16_t port, struct netif*) {
    g_question.assign((uint8_t*)p->payload, (uint8_t*)p->payload + p->len);
    if (port != 67 || dst->u_addr.addr != 0xFFFFFFFF) return ERR_OK;
    for (uint32_t srv : g_servers) {                  // Each server offers an address, by broadcast
        uint8_t o[300] = {0};
        o[0] = 2; o[1] = 1; o[2] = 6;
        memcpy(o + 4, g_question.data() + 4, 4);      // Same transaction id
        uint32_t offered = (uint32_t)IPAddress(192, 168, 1, 77);
        memcpy(o + 16, &offered, 4);
        memcpy(o + 28, g_question.data() + 28, 6);
        o[236] = 99; o[237] = 130; o[238] = 83; o[239] = 99;
        uint8_t* x = o + 240;
        *x++ = 53; *x++ = 1; *x++ = 2;
        *x++ = 54; *x++ = 4; memcpy(x, &srv, 4); x += 4;
        *x++ = 255;
        ip_addr_t from = {{srv}};
        for (auto* u = udp_pcbs; u; u = u->next)
            if (u->local_port == 68 && u->recv) { struct pbuf* q = pbuf_alloc(PBUF_TRANSPORT, sizeof(o), PBUF_RAM); memcpy(q->payload, o, sizeof(o)); u->recv(nullptr, u, q, &from, 67); }
    }
    return ERR_OK;
}
}

static int fails = 0;
#define CHECK(cond, ...) do { bool _c = (cond); printf("    %s ", _c ? "ok  " : "FAIL"); printf(__VA_ARGS__); printf("\n"); if (!_c) fails++; } while (0)
static size_t tg() { return TelegramQueue.sent.size(); }
static int lastLv() { return TelegramQueue.sent.empty() ? -1 : TelegramQueue.sent.back().first; }
static void run(uint32_t ms) { uint32_t end = g_now + ms; while ((int32_t)(g_now - end) < 0) { DhcpWatchModule::loop(); g_now += 100; } }
static void reconnect() { simUp = false; run(1000); simUp = true; run(7000); }

int main(int argc, char** argv) {
    for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "-v")) simVerbose = true;
    setvbuf(stdout, nullptr, _IONBF, 0);
    DhcpWatchModule::begin(&cfg);
    printf("\n== dhcp: fake network settings, passive\n");
    server(IPAddress(192, 168, 1, 1));
    run(3000);
    CHECK(DhcpWatchModule::state() == 0 && tg() == 0, "waits a few seconds after connecting");
    run(4000);
    CHECK(DhcpWatchModule::state() == 1, "learns the settings");
    CHECK(tg() == 1 && lastLv() == LVL_OK, "first time: one silent ✅ with what it learned");
    CHECK(DhcpWatchModule::info() == "DHCP 192.168.1.1 · router 192.168.1.1 · DNS 192.168.1.1", "info: %s", DhcpWatchModule::info().c_str());
    run(3 * 3600000UL);
    CHECK(tg() == 1, "nothing changes for hours: silence");

    // A fake DHCP server answers first at a reconnection: it says it is the router and the DNS
    server(IPAddress(192, 168, 1, 66)); g_gw = IPAddress(192, 168, 1, 66); g_dns1 = IPAddress(192, 168, 1, 66);
    reconnect();
    CHECK(DhcpWatchModule::state() == 2 && tg() == 2 && lastLv() == LVL_DANGER, "fake DHCP server at a reconnection: 🔴");
    CHECK(TelegramQueue.sent.back().second.find("192.168.1.66 (normally 192.168.1.1)") != std::string::npos, "the message says what changed");
    run(3600000UL);
    CHECK(tg() == 2, "the same situation every 10 min: not repeated");
    server(IPAddress(192, 168, 1, 1)); g_gw = IPAddress(192, 168, 1, 1); g_dns1 = IPAddress(192, 168, 1, 1);
    reconnect();
    CHECK(DhcpWatchModule::state() == 1 && tg() == 3 && lastLv() == LVL_OK, "back to normal: ✅");

    // Only the DNS changes, found by the 10-minute look (a renewed address)
    g_dns1 = IPAddress(8, 8, 8, 8);
    run(11 * 60000UL);
    CHECK(DhcpWatchModule::state() == 2 && tg() == 4 && lastLv() == LVL_WARN, "only the DNS changed (seen by the 10-min look): ⚠️");
    g_dns1 = IPAddress(192, 168, 1, 1);
    run(11 * 60000UL);
    CHECK(tg() == 5 && DhcpWatchModule::state() == 1, "DNS back: ✅");

    // Two DNS servers, given in the other order: the same thing
    g_dns2 = IPAddress(1, 1, 1, 1);
    DhcpWatchModule::resetBaseline();
    run(7000);
    CHECK(DhcpWatchModule::state() == 1 && tg() == 5, "learned again after the switch (no second ✅ message)");
    g_dns1 = IPAddress(1, 1, 1, 1); g_dns2 = IPAddress(192, 168, 1, 1);
    reconnect();
    CHECK(DhcpWatchModule::state() == 1 && tg() == 5, "same two DNS in the other order: no alert");

    // No lease (static address, or not bound yet): nothing to compare, no alert
    g_lease = false;
    server(IPAddress(10, 0, 0, 9));
    reconnect();
    run(30 * 60000UL);
    CHECK(tg() == 5, "no DHCP lease: nothing to compare, no alert");
    g_lease = true;

    // A new router: the user switches the check off and on
    server(IPAddress(192, 168, 0, 1)); g_gw = IPAddress(192, 168, 0, 1); g_dns1 = IPAddress(192, 168, 0, 1); g_dns2 = IPAddress((uint32_t)0);
    reconnect();
    CHECK(DhcpWatchModule::state() == 2 && lastLv() == LVL_DANGER, "a new router looks like a change (the message says what to do)");
    DhcpWatchModule::resetBaseline();
    run(7000);
    CHECK(DhcpWatchModule::state() == 1, "off and on: the new router is learned");

    // ---------- 🧪 the active check, on request ----------
    udp_pcbs = &g_dhcpClient;                         // DogC's DHCP client holds port 68 (no sharing allowed)
    String err;
    g_servers = {(uint32_t)IPAddress(192, 168, 0, 1)};
    CHECK(DhcpWatchModule::startProbe(err), "the check starts (%s)", err.c_str());
    CHECK(g_question.size() == 300 && g_question[0] == 1 && g_question[10] == 0x80 && g_question[240] == 53 && g_question[242] == 1 &&
          g_question[28] == 0x24 && g_question[33] == 3, "it sends a standard DHCPDISCOVER (broadcast answer, DogC's MAC)");
    CHECK(DhcpWatchModule::probeState() == 1, "it listens");
    run(4500);
    CHECK(DhcpWatchModule::probeState() == 2 && DhcpWatchModule::probeResult().startsWith("✅"), "only the router answered: %s", DhcpWatchModule::probeResult().c_str());
    CHECK(!(g_dhcpClient.so_options & SOF_REUSEADDR) && udp_pcbs == &g_dhcpClient && !g_dhcpClient.next, "port 68 given back to DogC's DHCP client, as it was");
    CHECK(g_alloc == 0, "no memory left behind");

    size_t t0 = tg();
    g_servers = {(uint32_t)IPAddress(192, 168, 0, 1), (uint32_t)IPAddress(192, 168, 0, 66)};
    DhcpWatchModule::startProbe(err);
    run(4500);
    CHECK(DhcpWatchModule::probeResult().startsWith("🔴") && tg() == t0 + 1 && lastLv() == LVL_DANGER, "a second device hands out addresses: 🔴 + Telegram");
    CHECK(TelegramQueue.sent.back().second.find("192.168.0.66") != std::string::npos, "the message names it");

    g_servers.clear();
    t0 = tg();
    DhcpWatchModule::startProbe(err);
    run(4500);
    CHECK(DhcpWatchModule::probeResult().startsWith("⚠️ Nobody") && tg() == t0, "nobody answers: a note, no alarm");

    DhcpWatchModule::startProbe(err);
    CHECK(!DhcpWatchModule::startProbe(err), "pressing again while it listens: refused (%s)", err.c_str());
    run(4500);

    g_bindRefuses = true;                             // A network stack that doesn't share the port
    CHECK(!DhcpWatchModule::startProbe(err) && DhcpWatchModule::probeResult().indexOf("isn't possible") >= 0, "a board that can't share the port: says so");
    CHECK(!(g_dhcpClient.so_options & SOF_REUSEADDR), "and gives the port back as it was");
    g_bindRefuses = false;

    cfg.dhcpWatchEnabled = false;
    server(IPAddress(192, 168, 0, 99));
    size_t before = tg();
    reconnect();
    run(30 * 60000UL);
    CHECK(tg() == before, "switched off: nothing");
    printf("\n%s\n", fails ? "FAILED" : "1 of 1 scenarios passed");
    return fails ? 1 : 0;
}
