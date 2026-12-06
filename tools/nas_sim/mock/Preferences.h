#pragma once
#include "Arduino.h"
#include <map>
struct Preferences {           // Only what the NAS's ESP-NOW code calls
    std::map<std::string, uint32_t> v;
    bool begin(const char*, bool = false) { return true; }
    void putUChar(const char* k, uint8_t x) { v[k] = x; }
    void end() {}
};
