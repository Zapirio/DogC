// What DogC does when QuasiPC's Q Automate sends a command or asks a question
// (NAS Backup > "Commands from QuasiPC", off by default). nas_link.cpp fetches them
// and calls runCommand() from the main loop; the answer goes back to QuasiPC.
// Safe on purpose: commands only start checks DogC already does by itself, or
// write a note in the activity log. Nothing here changes the Wi-Fi, passwords,
// lists or Telegram, whatever QuasiPC sends.
#include "core/nas_link.h"

#if FEATURE_NAS_LINK
#include "core/nas_link_proto.h"
#include "core/scheduler.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"
#include "monitor/ble_radar.h"
#include "monitor/router_health.h"

namespace NasLink {

static SystemConfig* _c = nullptr;
void commandsBegin(SystemConfig* cfg) { _c = cfg; }

uint8_t runCommand(uint8_t kind, const String& name, const String& text, String& reply) {
    if (kind == nlp::K_CMD) {
        if (name == "backup") { backupNow(); reply = "copying the lists to QuasiPC"; return nlp::RES_OK; }
        if (name == "check-links") {
            if (!_c || !_c->linksEnabled) { reply = "the link monitor is off"; return nlp::RES_FAIL; }
            Scheduler.requestLinksCheckSoon(); reply = "checking the links"; return nlp::RES_OK;
        }
        if (name == "check-ports") {
            if (!_c || !_c->portsEnabled) { reply = "the router port check is off"; return nlp::RES_FAIL; }
            Scheduler.requestPortScanSoon(); reply = "checking the router ports"; return nlp::RES_OK;
        }
        if (name == "check-bitcoin") {
            if (!_c || !_c->cryptoEnabled) { reply = "Bitcoin watch is off"; return nlp::RES_FAIL; }
            Scheduler.requestBitcoinCheckSoon(); reply = "checking the Bitcoin addresses"; return nlp::RES_OK;
        }
        if (name == "note") {
            if (!text.length()) { reply = "nothing to write"; return nlp::RES_FAIL; }
            ActivityLog.add("QuasiPC", true, text);
            reply = "written in the activity log";
            return nlp::RES_OK;
        }
    } else if (kind == nlp::K_ASK) {
        if (name == "status") {
            reply = Scheduler.getStateName() + ", " + ActivityLog.alertTotal() + " alerts since start";
            return nlp::RES_OK;
        }
        if (name == "alerts")  { reply = String(ActivityLog.alertTotal()); return nlp::RES_OK; }
        if (name == "devices") {
            if (!ArpScannerModule::getLastScanSec()) { reply = "no network scan yet"; return nlp::RES_FAIL; }
            reply = String(ArpScannerModule::getDeviceCount());
            return nlp::RES_OK;
        }
        if (name == "bluetooth") {
            if (!_c || !_c->bleEnabled) { reply = "the Bluetooth radar is off"; return nlp::RES_FAIL; }
            reply = String(BleRadarModule::getNearbyCount());
            return nlp::RES_OK;
        }
        if (name == "router") {
            int16_t ms = RouterHealthModule::getLatencyMs();
            if (ms < 0) { reply = "no data yet"; return nlp::RES_FAIL; }
            reply = String(ms);   // milliseconds
            return nlp::RES_OK;
        }
        if (name == "memory") { reply = String(ESP.getFreeHeap() / 1024); return nlp::RES_OK; }   // KB free
        if (name == "uptime") { reply = String(millis() / 60000); return nlp::RES_OK; }          // minutes
    }
    reply = "DogC doesn't know \"" + name + "\"";
    return nlp::RES_UNKNOWN;
}

}  // namespace NasLink
#endif
