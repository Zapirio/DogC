#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"
#include "core/activity_log.h"

#define CHECKIN_HOUR 9   // Local hour of the daily check-in (needs the clock; else every 24 h of uptime)

// "Is it still alive?" messages, so that silence never looks like "all fine":
//  - Daily check-in (silent): still guarding + a short summary
//  - After a restart (silent): DogC was off or restarted (power cut,
//    update... or someone unplugged it)
// Opt-out from the dashboard. Needs Telegram.
class CheckinModule {
public:
    static void begin(SystemConfig* cfg) { _cfg = cfg; }
    static void loop();

    // Why DogC last started (from the chip), shown in the dashboard and the restart message
    static void setBootReason(const char* text, AlertLevel level) { _bootReason = text; _bootLevel = level; }

    // Just before a factory reset: tells the NAS (ESP-NOW, a fraction of a second)
    // and Telegram (a few seconds) that everything is about to be erased.
    // byButton = the BOOT button (someone at the device); else the dashboard.
    static void announceFactoryReset(bool byButton, const String& from);
    static const char* getBootReason() { return _bootReason; }
    static AlertLevel getBootLevel() { return _bootLevel; }

private:
    static SystemConfig* _cfg;
    static unsigned long _lastCheckMs;
    static bool     _bootSent;
    static uint32_t _lastSentUptime;
    static uint32_t _alertsAtLast;
    static const char* _bootReason;
    static AlertLevel  _bootLevel;

    static void sendDaily();
};
