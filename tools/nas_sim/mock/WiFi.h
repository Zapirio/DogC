#pragma once
#include "side.h"
#include "Arduino.h"
// The Wi-Fi of one board: connected or not, and its channel (sim.cpp)
struct SimWiFi {
    int side;                       // 0 = DogC, 1 = NAS
    bool isConnected();
    uint8_t channel();
    void setAutoReconnect(bool) {}
    bool disconnect(bool = false, bool = false);
    void begin(const char* ssid, const char* pass);
    bool softAP(const char* ssid, const char* pass, int ch);
};
#define WiFi SIM_SIDE(WiFi)
extern SimWiFi WiFi;
