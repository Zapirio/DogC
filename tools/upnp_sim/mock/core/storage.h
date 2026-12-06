#pragma once
#include <Arduino.h>
#include <LittleFS.h>
#include <map>
#include "config.h"
struct SystemConfig { bool isConfigured = true; bool upnpEnabled = true; bool lanPortsEnabled = true; bool nightWatchEnabled = true; bool dhcpWatchEnabled = true; };
struct StorageManager {
    std::map<std::string, uint32_t> u;
    uint32_t loadUInt(const char* k, uint32_t d) { auto it = u.find(k); return it == u.end() ? d : it->second; }
    void saveUInt(const char* k, uint32_t v) { u[k] = v; }
};
extern StorageManager Storage;
