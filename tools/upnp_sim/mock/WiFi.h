// Host stand-ins for the network calls of upnp_watch.cpp: IPAddress, a TCP client
// that talks to the fake routers of sim.cpp, and the Wi-Fi's gateway address.
#pragma once
#include "Arduino.h"
#include "esp_random.h"
#include <string>

struct IPAddress {
    uint32_t a = 0;                                   // lwIP order: first byte in the low bits
    IPAddress() {}
    IPAddress(uint32_t v) : a(v) {}
    IPAddress(uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3) : a(b0 | b1 << 8 | b2 << 16 | (uint32_t)b3 << 24) {}
    operator uint32_t() const { return a; }
    bool operator==(const IPAddress& o) const { return a == o.a; }
    uint8_t operator[](int i) const { return (a >> (8 * i)) & 0xFF; }
    bool fromString(const char* s) {
        unsigned b[4]; char extra;
        if (sscanf(s, "%u.%u.%u.%u%c", &b[0], &b[1], &b[2], &b[3], &extra) != 4) return false;
        for (unsigned v : b) if (v > 255) return false;
        a = b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24;
        return true;
    }
    bool fromString(const String& s) { return fromString(s.c_str()); }
    String toString() const { char t[16]; snprintf(t, sizeof t, "%u.%u.%u.%u", (*this)[0], (*this)[1], (*this)[2], (*this)[3]); return String(t); }
};

class WiFiClient {
public:
    bool connect(const IPAddress& ip, uint16_t port, int timeoutMs = 0);
    size_t print(const String& s) { _req += s.s; return s.length(); }
    int available();
    int read();
    bool connected();
    void stop() { _open = false; }
private:
    bool _open = false, _answered = false;
    uint32_t _ip = 0; uint16_t _port = 0;
    std::string _req, _resp;
    size_t _pos = 0;
};

struct SimWiFiGw { IPAddress gatewayIP(); IPAddress dnsIP(int i = 0); void macAddress(uint8_t* m) { static const uint8_t me[6] = {0x24, 0x0A, 0xC4, 1, 2, 3}; memcpy(m, me, 6); } };
extern SimWiFiGw WiFi;
