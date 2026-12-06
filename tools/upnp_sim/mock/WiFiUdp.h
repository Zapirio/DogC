#pragma once
#include "WiFi.h"
// UDP: what upnp_watch.cpp sends to 239.255.255.250:1900 reaches the fake routers' SSDP
class WiFiUDP {
public:
    bool begin(uint16_t port);
    void stop();
    int  beginPacket(const IPAddress& ip, uint16_t port) { _to = ip; _toPort = port; _out.clear(); return 1; }
    size_t write(const uint8_t* b, size_t n) { _out.append((const char*)b, n); return n; }
    int  endPacket();
    int  parsePacket();
    int  read(uint8_t* b, size_t n);
private:
    IPAddress _to; uint16_t _toPort = 0;
    std::string _out, _cur;
};
