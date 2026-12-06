#pragma once
#include <Arduino.h>

// ============================================================================
// IDENTITÀ DI FABBRICA & PRIMO SETUP
// ============================================================================
#define FACTORY_DOG_NAME    "DogC"
#define FACTORY_AP_SSID     "DogC-Setup"
#define FACTORY_AP_PASS     "Fido123456"
#define MDNS_HOSTNAME       "dogc"

// The version, and where new ones are published (System › Update, tools/release.py).
// BOARD_ID (set in platformio.ini) names this board's files in a release.
#define DOGC_VERSION        "1.0.2"
#ifndef UPDATE_REPO
#define UPDATE_REPO         "Zapirio/DogC"
#endif
#ifndef BOARD_ID
#define BOARD_ID            "esp32-c3-standard"
#endif
// Wi-Fi transmit power. Full power on boards with a proper antenna: at 8.5 dBm a
// DevKitM-1 two rooms away is heard by the router no more (it joins nothing, "reason 2").
// The C3 SuperMini sets 8.5 dBm in platformio.ini: its tiny antenna fails at full power.
#ifndef WIFI_TX_POWER_LEVEL
#define WIFI_TX_POWER_LEVEL WIFI_POWER_19_5dBm
#endif


// ============================================================================
// HARDWARE & PINOUT
// ============================================================================
#ifndef LED_BUILTIN_PIN
  #define LED_BUILTIN_PIN 8
#endif

#ifndef LED_ACTIVE_LOW
  #define LED_ACTIVE_LOW 1
#endif

// Blue LED lit while the Bluetooth radar listens.
// C3 SuperMini: plain blue LED on GPIO8 (on = LOW). Boards with an RGB LED
// (S3 SuperMini on GPIO48, genuine C3-DevKitM-1 on GPIO8) set LED_IS_RGB=1.
#ifndef LED_IS_RGB
  #define LED_IS_RGB 0
#endif

// ============================================================================
// MEMORY GUARD (Soglie critiche di protezione RAM su ESP32-C3)
// ============================================================================
#define MIN_HEAP_FOR_SCAN       45000   // ~45 KB per ARP / BLE
#define MIN_HEAP_FOR_TLS        65000   // ~65 KB per HTTPS Telegram / Crypto / Link
// Telegram queue (kept in flash: survives reboots, uses no RAM while waiting)
#define TG_QUEUE_MAX            12      // Max queued messages
#define TG_QUEUE_MAX_BYTES      8192    // Max size of the queue file
#define TG_MSG_MAX              3000    // Longer messages are shortened
#define TG_BATCH_MAX            3500    // Several queued messages are sent as one (Telegram limit: 4096)
#define TG_RETRY_MIN_MS         30000UL // First retry after a failed send...
#define TG_RETRY_MAX_MS         300000UL// ...doubling up to 5 minutes during long outages

// ============================================================================
// INTERVALLI DI SCANSIONE DEFAULT (in millisecondi)
// ============================================================================
// Checks that talk to the router or to the whole home network are rare and slow on
// purpose: routers guard against devices that knock on many doors or ask for every
// address in a burst (that is what an attack looks like) and stop answering them, even
// on the Wi-Fi itself: DogC then can't join its own network. None runs in the first
// minutes after DogC joins the Wi-Fi.
#define INTERVAL_ARP_SCAN_MS    900000UL  // Network devices: every 15 minutes
#define FIRST_ARP_SCAN_MS       180000UL  // First one 3 minutes after the start
#define INTERVAL_CRYPTO_MS      60000UL   // Bitcoin watch via public API: every minute
#define INTERVAL_BTC_LOCAL_MS   30000UL   // Bitcoin watch via your own node: every 30 seconds
#define INTERVAL_LINKS_MS       21600000UL // Link checking: 4 times a day (every 6 h)
// Bluetooth radar timing: chosen by the user (1-15 min), see monitor/ble_radar.h
#define INTERVAL_PORT_SCAN_MS   86400000UL // Router port check: once a day
#define FIRST_PORT_SCAN_MS      1200000UL  // First one 20 minutes after the start
#define DEEP_SCAN_STEP_MS       5000UL    // Deep port scan: 1 port every 5 s in idle time (~4 days per cycle)
#define DEEP_SCAN_SAVE_EVERY    60        // Save deep scan progress to NVS every N ports
#define HEALTH_PING_INTERVAL_MS 15000UL   // DoS attack detection: one ping every 15 seconds
#define INTERVAL_EVILTWIN_MS    600000UL  // Evil Twin scan: every 10 min (a Wi-Fi scan briefly disturbs the radio)
#define INTERVAL_MITM_MS        30000UL   // MITM watchout: every 30 s (reads the ARP table, very light)
#define INTERVAL_DNS_MS         1800000UL // DNS hijack check: every 30 min (a DNS lookup can block briefly)
#define RETRY_LOW_HEAP_MS       15000UL   // Retry delay when a task is postponed for low RAM
#define COOLDOWN_TLS_MS         2000UL    // Pause after a TLS task (Telegram, HTTPS) so the heap settles
#define COOLDOWN_LIGHT_MS       300UL     // Pause after a light task

// ============================================================================
// FEATURE FLAGS (modules not ready yet are compiled out to save flash/RAM)
// ============================================================================
#define FEATURE_CRYPTO_WATCH    1     // Bitcoin only
#define FEATURE_LINK_MONITOR    1
#define FEATURE_BLE_RADAR       1     // Bluetooth radar (live view + Telegram watch)
#define FEATURE_NET_GUARD       1     // Evil Twin, MITM watchdog, DNS hijack check
#define FEATURE_NAS_LINK        1     // NAS Backup: logs and lists saved on the micro NAS over ESP-NOW (opt-in)

// ============================================================================
// DASHBOARD ACTIVITY FEED (fixed-size RAM buffers)
// ============================================================================
#define ACTIVITY_LOG_SIZE       5     // Last N completed tasks
#define ALERT_LOG_SIZE          5     // Last N alerts
#define ACTIVITY_MSG_LEN        80    // Max chars per entry

// ============================================================================
// LIST LIMITS (keep RAM/flash usage predictable)
// ============================================================================
#define MAX_LINKS               10    // Link checking: max monitored URLs
#define MAX_LINK_URL_LEN        200
#define MAX_BTC_WALLETS         5     // Bitcoin watch: max watched addresses

// ============================================================================
// PERCORSI FILE SU LITTLEFS (Flash 1 MB)
// ============================================================================
#define PATH_WHITELIST      "/whitelist.txt"  // Formato: MAC|NomeDispositivo
#define PATH_CRYPTO         "/btc.txt"        // Format: Address|Label|LastBalanceSats (-1 = not checked yet)
#define PATH_LINKS          "/links.txt"      // Format: Name|URL
#define PATH_BLE_TAGS       "/ble_tags.txt"   // Trusted Bluetooth devices: "AA:BB:..|Label" or "name:Device|Label"
// What was already reported (so a restart doesn't repeat the same alerts). Saved
// here first, then copied to the NAS with the daily backup (NAS Backup on).
#define PATH_ARP_SEEN       "/arp_seen.bin"   // Unknown network devices already reported (MACs)
#define PATH_PORT_SEEN      "/port_seen.txt"  // Risky router ports already reported
#define PATH_LINK_SEEN      "/link_seen.bin"  // Link problems already reported (one byte per link)
#define PATH_UPNP_SEEN      "/upnp_seen.bin"  // Ports opened to the internet already reported (device + port)
#define PATH_LANP_SEEN      "/lanp_seen.bin"  // Risky services on home devices already reported (device + port)
#define PATH_SETTINGS       "/settings.txt"   // Copy of the portable settings, for the NAS Backup (Storage::exportSettings)
#define PATH_EVENT_LOG      "/events.log"     // Recent events (newest half)
#define PATH_EVENT_LOG_OLD  "/events.old"     // Older half: dropped when the current file fills up again
#define MAX_LOG_SIZE_BYTES  32768             // Both files together: at most ~32 KB
