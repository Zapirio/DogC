#pragma once
#include <Arduino.h>
#include <WiFi.h>
// The last network scan: which devices exist, and which ones the user trusts
#define MAX_LAN_DEVICES 32
struct LanDevice { uint32_t ip; uint8_t mac[6]; bool trusted; };
struct ArpScannerModule {
    static uint32_t getLastScanSec();
    static String formatMac(const uint8_t* mac);
    static const char* getDeviceName(const uint8_t* mac);
    static const char* lookupVendor(const uint8_t* mac);
    static uint8_t getDeviceCount();
    static const LanDevice& getDevice(uint8_t i);
    static String describeIp(uint32_t ip, String& macOut);
};
