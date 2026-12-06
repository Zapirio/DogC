#include "monitor/checkin.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"
#include "core/nas_link.h"

SystemConfig* CheckinModule::_cfg = nullptr;
unsigned long CheckinModule::_lastCheckMs = 0;
bool     CheckinModule::_bootSent = false;
uint32_t CheckinModule::_lastSentUptime = 0;
uint32_t CheckinModule::_alertsAtLast = 0;
const char* CheckinModule::_bootReason = "unknown";
AlertLevel  CheckinModule::_bootLevel  = LVL_OK;

void CheckinModule::loop() {
    if (millis() - _lastCheckMs < 60000UL) return;   // Once a minute is plenty
    _lastCheckMs = millis();
    if (!_cfg || !_cfg->checkinEnabled || !TelegramQueue.isConfigured() || !NetManager.isUplinkConnected()) return;

    uint32_t up = millis() / 1000;

    // 1. After a restart (wait a little so the clock is synced and the first scans ran)
    if (!_bootSent && up > 90) {
        _bootSent = true;
        // Silent for normal restarts; rings if it froze, crashed or the power supply is weak
        TelegramQueue.enqueue(String(_bootLevel == LVL_OK ? "🔄" : "⚠️") + " *DogC restarted*\n"
                              "Reason: " + _bootReason + ".\nGuarding again now.", _bootLevel);
    }

    // 2. Daily check-in at CHECKIN_HOUR local time, at most once per day (remembered across reboots)
    if (TelegramQueue.clockSynced()) {
        time_t local = TelegramQueue.localNow();
        struct tm tm;
        gmtime_r(&local, &tm);
        uint32_t today = (tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
        if (tm.tm_hour >= CHECKIN_HOUR && Storage.loadUInt("hb_day", 0) != today) {
            Storage.saveUInt("hb_day", today);
            sendDaily();
        }
    } else if (up - _lastSentUptime >= 86400UL) {   // No clock: every 24 h of uptime
        _lastSentUptime = up;
        sendDaily();
    }
}

void CheckinModule::announceFactoryReset(bool byButton, const String& from) {
    AlertLevel lv = byButton ? LVL_DANGER : LVL_WARN;
    String how = byButton ? String("the BOOT button was held for 5 seconds") : "from the dashboard (" + from + ")";
    ActivityLog.alert("SYS", "Factory reset: " + how, lv);

    // The NAS first: ESP-NOW is fast and needs no internet. This line goes ahead
    // of the ones waiting in the queue (those are erased with everything else).
    NasLink::sendNow("Factory reset: " + how + ". Everything on DogC is being erased.", 4000);

    // Then Telegram, right away (the queue in flash is erased by the reset)
    if (TelegramQueue.isConfigured() && NetManager.isUplinkConnected()) {
        String msg = String(byButton ? "🔴" : "⚠️") + " *DogC is being reset to factory settings*\n"
                     "How: " + how + ".\n\n"
                     "All its settings and lists are erased now: it stops guarding until it is set up again.";
        msg += byButton ? "\n\nIf it wasn't you, someone has physical access to DogC."
                        : "\n\nIf it wasn't you, someone knows the dashboard password.";
        msg += "\nWith NAS Backup on, the lists and settings can be brought back after the setup.";
        TelegramQueue.enqueue(msg, lv);
        TelegramQueue.processNext();          // A few seconds at most (TLS)
    }
}

void CheckinModule::sendDaily() {
    uint32_t total  = ActivityLog.alertTotal();
    uint32_t alerts = total - _alertsAtLast;
    _alertsAtLast = total;

    String msg = "✅ *Daily check-in: still guarding*\n";
    if (ArpScannerModule::getLastScanSec() > 0) {
        uint8_t n = ArpScannerModule::getDeviceCount(), unknown = 0;
        for (uint8_t i = 0; i < n; i++) {
            if (!ArpScannerModule::getDevice(i).trusted) unknown++;
        }
        msg += "• Network: " + String(n) + " devices online" +
               (unknown ? ", " + String(unknown) + " not trusted yet" : String(", all trusted")) + "\n";
    }
    msg += "• Alerts since the last check-in: " + String(alerts) + "\n\n";
    msg += alerts ? "⚠️ Open the dashboard to review them: http://" + String(MDNS_HOSTNAME) + ".local"
                  : String("Everything looks fine to me.");
    msg += "\n\nIf this message ever stops arriving, DogC may be off or disconnected.";
    TelegramQueue.enqueue(msg, LVL_OK);
}
