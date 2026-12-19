#include "security/lan_listen.h"
#include <WiFi.h>
#include "core/lwip_lock.h"

extern "C" {
  #include "lwip/netif.h"
  #include "lwip/pbuf.h"
}

namespace LanListen {

struct Heard { uint8_t mac[6]; uint8_t host; uint32_t lastMs; };
static const uint8_t MAX_HEARD = 48;
static Heard s_heard[MAX_HEARD];
static uint8_t s_count = 0;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;   // The hook runs in the network task

static netif_input_fn s_orig = nullptr;
static struct netif*  s_nif = nullptr;
static uint32_t s_net = 0, s_mask = 0;     // Home network (network byte order)
static uint8_t  s_myMac[6];

// Network task: only quick work here
static void note(const uint8_t* mac, uint32_t ipNet) {
    if (!ipNet || (ipNet & s_mask) != s_net || (ipNet | s_mask) == 0xFFFFFFFFUL) return;
    if (mac[0] & 1) return;                                     // Not a device address
    if (!memcmp(mac, s_myMac, 6)) return;                       // DogC itself
    uint8_t host = (uint8_t)(ntohl(ipNet) & 0xFF);
    uint32_t now = millis();
    portENTER_CRITICAL(&s_mux);
    int8_t slot = -1, oldest = 0;
    for (uint8_t i = 0; i < s_count; i++) {
        if (s_heard[i].host == host && !memcmp(s_heard[i].mac, mac, 6)) { slot = i; break; }
        if ((int32_t)(s_heard[i].lastMs - s_heard[oldest].lastMs) < 0) oldest = i;
    }
    if (slot < 0) {
        slot = s_count < MAX_HEARD ? s_count++ : oldest;        // Full: forget the oldest
        memcpy(s_heard[slot].mac, mac, 6);
        s_heard[slot].host = host;
    }
    s_heard[slot].lastMs = now;
    portEXIT_CRITICAL(&s_mux);
}

static err_t hook(struct pbuf* p, struct netif* inp) {
    if (p && p->len >= 42) {
        const uint8_t* f = (const uint8_t*)p->payload;
        uint16_t type = (f[12] << 8) | f[13];
        if (type == 0x0806) {                                   // ARP: the sender's MAC and address
            uint32_t ip; memcpy(&ip, f + 28, 4);
            note(f + 22, ip);
        } else if (type == 0x0800 && (f[0] & 1)) {              // IPv4 sent to everyone (broadcast/multicast)
            const uint8_t* ip = f + 14;
            uint8_t ihl = (ip[0] & 0x0F) * 4;
            uint32_t sip; memcpy(&sip, ip + 12, 4);
            bool dhcp = false;
            if (ip[9] == 17 && p->len >= 14 + ihl + 8 + 34) {
                const uint8_t* u = ip + ihl;
                if (((u[2] << 8) | u[3]) == 67) {               // A device renewing its address: MAC inside
                    dhcp = true;
                    uint32_t ci; memcpy(&ci, u + 8 + 12, 4);
                    if (ci) note(u + 8 + 28, ci);
                }
            }
            if (!dhcp) note(f + 6, sip);                        // On Wi-Fi the frame's sender is the device
        }
    }
    return s_orig(p, inp);
}

void loop() {
    if (WiFi.status() != WL_CONNECTED) return;
    struct netif* nif = netif_default;
    if (!nif || (nif == s_nif && nif->input == hook)) return;
    TcpipCoreLock lock;
    if (nif->input == hook) { s_nif = nif; return; }
    s_net  = (uint32_t)WiFi.localIP() & (uint32_t)WiFi.subnetMask();
    s_mask = (uint32_t)WiFi.subnetMask();
    WiFi.macAddress(s_myMac);
    s_orig = nif->input;
    nif->input = hook;
    s_nif = nif;
    Serial.println(F("[LAN] Listening to the home network"));
}

bool heard(uint8_t host, uint32_t maxAgeMs, uint8_t* macOut) {
    uint32_t now = millis(), best = UINT32_MAX;
    bool found = false;
    portENTER_CRITICAL(&s_mux);
    for (uint8_t i = 0; i < s_count; i++) {
        uint32_t age = now - s_heard[i].lastMs;
        if (s_heard[i].host != host || age > maxAgeMs || age >= best) continue;
        best = age;
        memcpy(macOut, s_heard[i].mac, 6);
        found = true;
    }
    portEXIT_CRITICAL(&s_mux);
    return found;
}

bool otherMac(uint8_t host, const uint8_t* mac, uint32_t sinceMs) {
    uint32_t now = millis();
    bool other = false;
    portENTER_CRITICAL(&s_mux);
    for (uint8_t i = 0; i < s_count && !other; i++)
        other = s_heard[i].host == host && now - s_heard[i].lastMs <= sinceMs && memcmp(s_heard[i].mac, mac, 6);
    portEXIT_CRITICAL(&s_mux);
    return other;
}

void hosts(uint32_t maxAgeMs, uint8_t bits[32]) {
    uint32_t now = millis();
    portENTER_CRITICAL(&s_mux);
    for (uint8_t i = 0; i < s_count; i++)
        if (now - s_heard[i].lastMs <= maxAgeMs) bits[s_heard[i].host >> 3] |= 1 << (s_heard[i].host & 7);
    portEXIT_CRITICAL(&s_mux);
}

}
