#include "core/timing.h"
#include "core/storage.h"

namespace Timing {

struct Def { const char* web; const char* nvs; uint16_t def, min, max; uint32_t unitMs; };

// Defaults: the timing DogC had before it could be chosen
static const Def DEFS[COUNT] = {
    {"arp",   "t_arp",    30,  5,  1440, 60000UL},    // min
    {"ports", "t_ports",  24,  1,  168,  3600000UL},  // h
    {"pspd",  "t_pspd",    5,  1,  15,   0},          // ports/min (the probe gate allows one every 4 s: 15)
    {"dspd",  "t_dspd",    5,  1,  15,   0},          // ports/min
    {"upnp",  "t_upnp",   60,  15, 1440, 60000UL},    // min
    {"lanp",  "t_lanp",   24,  1,  168,  3600000UL},  // h
    {"links", "t_links", 360,  15, 1440, 60000UL},    // min
    {"btc",   "t_btc",    10,  10, 1440, 60000UL},    // min (never more than once every 10 min)
    {"evil",  "t_evil",   10,  5,  1440, 60000UL},    // min
    {"mitm",  "t_mitm",   30,  30, 3600, 1000UL},     // s
    {"dns",   "t_dns",    30,  10, 1440, 60000UL},    // min
    {"net",   "t_net",     5,  0,  60,   60000UL},    // min, 0 = off (core/network_manager.cpp)
};

static uint16_t s_val[COUNT];

void begin() {
    for (uint8_t i = 0; i < COUNT; i++) {
        uint32_t v = Storage.loadUInt(DEFS[i].nvs, DEFS[i].def);
        s_val[i] = (v < DEFS[i].min || v > DEFS[i].max) ? DEFS[i].def : (uint16_t)v;
    }
}

uint16_t get(Id id) { return s_val[id]; }

bool set(const String& key, long value) {
    for (uint8_t i = 0; i < COUNT; i++) {
        if (key != DEFS[i].web) continue;
        if (value < DEFS[i].min || value > DEFS[i].max) return false;
        s_val[i] = (uint16_t)value;
        Storage.saveUInt(DEFS[i].nvs, (uint32_t)value);
        return true;
    }
    return false;
}

String json() {
    String j = "{";
    for (uint8_t i = 0; i < COUNT; i++) {
        if (i) j += ',';
        j += '"'; j += DEFS[i].web; j += "\":"; j += s_val[i];
    }
    return j + '}';
}

uint32_t ms(Id id) { return (uint32_t)s_val[id] * DEFS[id].unitMs; }

uint32_t gapMs(Id id) { return 60000UL / (s_val[id] ? s_val[id] : 1); }

}
