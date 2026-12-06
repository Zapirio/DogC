// DogC's settings (NVS) and configuration, in RAM for the simulation
#pragma once
#include <Arduino.h>
#include <LittleFS.h>
#include <map>
#include "config.h"

struct SystemConfig {
    bool   isConfigured = true;
    String dogName  = "Cyber Dog Home";
    String wifiSsid = "home";
    String wifiPass = "secret";
};

class StorageManager {
public:
    std::map<std::string, uint32_t> u;
    std::map<std::string, std::string> s;
    uint32_t loadUInt(const char* k, uint32_t d) { auto it = u.find(k); return it == u.end() ? d : it->second; }
    void     saveUInt(const char* k, uint32_t v) { u[k] = v; }
    String   loadString(const char* k, const String& d) { auto it = s.find(k); return it == s.end() ? d : String(it->second); }
    void     saveString(const char* k, const String& v) { s[k] = v.s; }
    // Settings: the portable ones live in `set` here (the real list is in storage.cpp)
    std::map<std::string, std::string> set;
    String exportSettings() { std::string o; for (auto& e : set) o += e.first + "=" + e.second + "\n"; return String(o); }
    uint8_t importSettings(const String& t) {
        uint8_t n = 0; size_t a = 0;
        while (a < t.s.size()) {
            size_t e = t.s.find('\n', a); if (e == std::string::npos) e = t.s.size();
            std::string l = t.s.substr(a, e - a); a = e + 1;
            size_t q = l.find('='); if (q == std::string::npos || !q) continue;
            set[l.substr(0, q)] = l.substr(q + 1); n++;
        }
        return n;
    }
    String readFileChunk(const char* path) { return String(LittleFS.text(path)); }
    bool erased = false;                     // The files were erased while NVS stayed (set by a scenario)
    bool filesWereErased() const { return erased; }
};
extern StorageManager Storage;
