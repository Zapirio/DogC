#include "core/fw_update.h"
#include <Arduino.h>
#include <esp_task_wdt.h>
#include <esp_system.h>
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/scheduler.h"
#include "core/web_ui.h"
#include "core/activity_log.h"
#include "security/arp_scanner.h"
#include "security/lan_listen.h"
#include "security/port_scanner.h"
#include "monitor/link_checker.h"
#include "monitor/bitcoin_watch.h"
#include "monitor/decoy_services.h"
#include "monitor/decoy_login.h"
#include "monitor/checkin.h"
#include "monitor/router_health.h"
#include "monitor/net_guard.h"
#include "monitor/ble_radar.h"
#include "core/cpu_load.h"
#include "core/nas_link.h"
#include "core/timing.h"
#include "monitor/wifi_sec.h"
#include "monitor/upnp_watch.h"
#include "monitor/lan_watch.h"
#include "monitor/dhcp_watch.h"

// Pin del pulsante fisico BOOT per Factory Reset d'emergenza
// (GPIO 9 su ESP32-C3, GPIO 0 su ESP32-S3)
#ifdef BOARD_S3_SUPERMINI
  #define FACTORY_RESET_PIN 0
#else
  #define FACTORY_RESET_PIN 9
#endif

#define FACTORY_RESET_HOLD_MS 5000UL

// Configurazione globale caricata da NVS al boot
SystemConfig sysConfig;

// Factory reset button (BOOT held 5 s). Watched by its own little task, every 50 ms: the
// main loop can be busy for many seconds (scans), or stuck at startup, and the button must
// work anyway. The loop does the reset (it tells the NAS and Telegram first); if the loop
// doesn't get to it within 20 s, the task erases everything by itself.
static volatile bool resetWanted = false;

static void resetButtonTask(void*) {
    uint32_t pressedAt = 0, wantedAt = 0;
    for (;;) {
        bool down = digitalRead(FACTORY_RESET_PIN) == LOW;   // BOOT: to GND when pressed
        uint32_t now = millis();
        if (down && !pressedAt) {
            pressedAt = now | 1;
            Serial.println(F("[SYS] Reset button pressed. Hold for 5s to factory reset..."));
        } else if (!down && pressedAt && !resetWanted) {
            pressedAt = 0;
            Serial.println(F("[SYS] Reset button released."));
        } else if (down && pressedAt && !resetWanted && now - pressedAt >= FACTORY_RESET_HOLD_MS) {
            Serial.println(F("[SYS] Factory reset triggered by hardware button!"));
            resetWanted = true;
            wantedAt = now;
        }
        if (resetWanted && now - wantedAt >= 20000UL) StorageManager::eraseAllRaw();   // The loop is stuck
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void checkFactoryResetButton() {
    if (!resetWanted) return;
    CheckinModule::announceFactoryReset(true, "");   // NAS + Telegram first: a reset can hide that the board was taken
    Storage.factoryReset();                            // Erases everything and restarts
}

// The chip remembers why it last restarted: tell the user in plain words
static const char* describeResetReason(esp_reset_reason_t r, AlertLevel& level) {
    level = LVL_OK;
    switch (r) {
        case ESP_RST_POWERON:  return "it was switched on or the power came back (unplugged or power cut?)";
        case ESP_RST_SW:       return "a planned restart (settings saved or update)";
        case ESP_RST_PANIC:    level = LVL_WARN; return "a software error, it recovered by itself";
        case ESP_RST_INT_WDT:
        case ESP_RST_TASK_WDT:
        case ESP_RST_WDT:      level = LVL_WARN; return "it got stuck and the watchdog restarted it automatically";
        case ESP_RST_BROWNOUT: level = LVL_WARN; return "the power supply was too weak: use a better USB charger or cable";
        case ESP_RST_EXT:      return "the reset button was pressed";
        default:               return "an unknown reason";
    }
}

// Hardware watchdog on the main loop: if anything ever hangs for a minute, the
// chip restarts by itself (and the user is told why). 60 s is far above the
// longest legit blocking operation (a slow TLS request ~15 s).
static void startLoopWatchdog() {
    uint32_t idleMask = 0;
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU0
    idleMask |= 1 << 0;
#endif
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1
    idleMask |= 1 << 1;
#endif
    esp_task_wdt_config_t wdt = { .timeout_ms = 60000, .idle_core_mask = idleMask, .trigger_panic = true };
    if (esp_task_wdt_reconfigure(&wdt) != ESP_OK) esp_task_wdt_init(&wdt);
    esp_task_wdt_add(NULL);   // Subscribe the loop task
}

void setup() {
    Serial.begin(115200);
    delay(1000); // Attesa stabilizzazione USB CDC al boot

    Serial.println(F("\n========================================"));
    Serial.printf("   %s - Booting...\n", FACTORY_DOG_NAME);
    Serial.println(F("========================================"));

    pinMode(FACTORY_RESET_PIN, INPUT_PULLUP);
    xTaskCreate(resetButtonTask, "resetBtn", 2560, nullptr, 2, nullptr);   // Before anything that could hang

    // 1. Inizializza memoria Flash (LittleFS + NVS)
    if (!Storage.begin()) {
        Serial.println(F("[FATAL] Storage initialization failed!"));
        while (true) { delay(1000); }
    }

    // 2. Carica configurazione salvata
    sysConfig = Storage.loadConfig();
    Timing::begin();                     // How often each check runs (chosen in the dashboard)

    // NAS Backup first, so it also keeps the boot messages (does nothing if off)
    NasLink::begin(&sysConfig);

    // Why did we (re)start? Count automatic recoveries for the dashboard
    AlertLevel bootLevel;
    const char* bootReason = describeResetReason(esp_reset_reason(), bootLevel);
    CheckinModule::setBootReason(bootReason, bootLevel);
    if (bootLevel != LVL_OK) Storage.saveUInt("crash_cnt", Storage.loadUInt("crash_cnt", 0) + 1);
    Serial.printf("[SYS] Restart reason: %s\n", bootReason);

    // 3. Avvia Wi-Fi (AP DogC se vergine, oppure AP custom + Uplink casa) e mDNS
    NetManager.begin(sysConfig);

    // 4. Real time (NTP) for alert timestamps, then the Telegram queue (kept in flash)
    if (sysConfig.isConfigured) configTime(0, 0, "pool.ntp.org", "time.google.com");
    TelegramQueue.begin(sysConfig);

    // 5. Inizializza Scheduler cooperativo (Macchina a Stati)
    Scheduler.begin(&sysConfig);

    // 6. Avvia Web Server & Dashboard UI
    WebUI.begin(&sysConfig);

    // 7. Registra i moduli della Parte 1 (Sicurezza LAN)
    Scheduler.registerArpTask(ArpScannerModule::runScanStep, ArpScannerModule::abort);            // LAN devices
    Scheduler.registerPortTask(PortScannerModule::runFastScanStep, PortScannerModule::abortFastScan); // Router ports
    Scheduler.registerIdleStepTask(PortScannerModule::stepIdleScan);   // Deep port scan (idle time only)

    // 8. Monitoring modules
    Scheduler.registerLinksTask(LinkCheckerModule::runStep, LinkCheckerModule::abort);
    Scheduler.registerCryptoTask(BitcoinWatchModule::runStep, BitcoinWatchModule::abort);
    BitcoinWatchModule::begin(&sysConfig);
    LinkCheckerModule::begin();          // Also reads what was already reported (no repeats after a restart)
    BitcoinWatchModule::onListChanged();

    // 9. Opt-in features remembered across reboots. Decoys and router health re-arm
    //    themselves in their loop() once Wi-Fi is up (and only if Telegram is set up).
    DecoyServicesModule::begin(&sysConfig);
    DecoyLoginModule::begin(&sysConfig);
    CheckinModule::begin(&sysConfig);
    RouterHealthModule::begin(&sysConfig);
    NetGuardModule::begin(&sysConfig);
    WifiSecModule::begin(&sysConfig);   // Wi-Fi encryption + WPS: after each connection and once a day
    UpnpWatchModule::begin(&sysConfig);
    Scheduler.registerUpnpTask(UpnpWatchModule::runStep, UpnpWatchModule::isDue, UpnpWatchModule::abort);
    DhcpWatchModule::begin(&sysConfig);  // Unexpected network settings: after each connection + every 10 min (reads only)
    LanWatchModule::begin(&sysConfig);   // Risky services on devices (daily) + untrusted device at night
    Scheduler.registerLanPortsTask(LanWatchModule::runStep, LanWatchModule::isDue, LanWatchModule::abort);
    Scheduler.registerAdvancedTask(NetGuardModule::runStep, NetGuardModule::isDue, NetGuardModule::abort);
#if FEATURE_BLE_RADAR
    BleRadarModule::begin(&sysConfig);
    Scheduler.registerBleTask(BleRadarModule::runStep, BleRadarModule::isDue, BleRadarModule::abort);
#endif
    if (sysConfig.isConfigured) PortScannerModule::setDeepEnabled(sysConfig.deepScanEnabled);

    ActivityLog.note("SYS", bootLevel, String("Started: ") + bootReason);
    if (!sysConfig.isConfigured) ActivityLog.add("SYS", true, "Waiting for initial setup");
    startLoopWatchdog();
    Serial.printf("[SYS] Boot complete! Free Heap: %u bytes\n", (unsigned)ESP.getFreeHeap());
}

void loop() {
    esp_task_wdt_reset();   // "I'm alive": if this stops for 60 s the chip restarts itself

    // The deep scan stops by itself at the end of its round: remembered as stopped
    if (sysConfig.deepScanEnabled && !PortScannerModule::isDeepEnabled()) {
        sysConfig.deepScanEnabled = false;
        Storage.saveModuleFlags(sysConfig);
    }

    // 1. Controlla pressione prolungata tasto fisico BOOT per reset di fabbrica
    checkFactoryResetButton();

    // 2. Gestisce Captive Portal DNS e riconnessione Wi-Fi casa
    NetManager.loop();
#ifndef NO_LISTEN
    LanListen::loop();      // Listens to the devices announcing themselves (network scan asks fewer)
#endif

    // 3. Gestisce richieste HTTP della Web UI
    WebUI.loop();

    // 4. Esegue un singolo task alla volta secondo priorità e memoria disponibile
    Scheduler.loop();

    // 5. Event-driven monitors (non-blocking)
    DecoyServicesModule::loop();
    DecoyLoginModule::loop();
    CheckinModule::loop();
    RouterHealthModule::loop();
    WifiSecModule::loop();
    DhcpWatchModule::loop();
    CpuLoad::sample();   // Cheap: reads two counters every 2 s
    NasLink::loop();     // NAS Backup: idle unless on, paired and something to send
    if (sysConfig.isConfigured) FwUpdate::loop();   // New versions: a check a day
#if FEATURE_BLE_RADAR
    BleRadarModule::loop();
#endif

    // Piccola pausa per lasciare respirare i task interni Wi-Fi/FreeRTOS
    delay(5);
}
