#pragma once
#include <Arduino.h>
#include <Preferences.h>
#include <LittleFS.h>
#include "config.h"

struct SystemConfig {
    bool   isConfigured; // true dopo Passo 1+2 (AP + Wi-Fi casa salvati)
    bool   tgPaired;     // true dopo Passo 3 (Bot abbinato tramite codice)
    String dogName;
    String apPass;
    String wifiSsid;
    String wifiPass;
    String tgBotToken;
    String tgChatId;
    bool   arpEnabled;   // Network devices: listening to who talks on the network (asks nobody)
    bool   portsEnabled; // Unused: the router port check runs only when the user starts it
    bool   cryptoEnabled;
    bool   linksEnabled;
    bool   bleEnabled;       // Bluetooth radar watch + Telegram alerts
    bool   bleRadarEnabled;  // Bluetooth radar master switch (off = Bluetooth never started)
    bool   repeaterMode;
    bool   deepScanEnabled;  // Slow scan of all 65,535 router ports in idle time (opt-in)
    bool   decoyEnabled;      // Decoy services: pretend Telnet/FTP (opt-in, needs Telegram)
    bool   decoyLoginEnabled;    // Decoy login page on port 8080 (opt-in, needs Telegram)
    bool   checkinEnabled;   // Daily "still guarding" + restart messages (silent, default on)
    bool   healthEnabled;    // Router overload checker (opt-in, needs Telegram)
    bool   wifiCopyEnabled;  // Wi-Fi lookalike checker (opt-in, needs Telegram)
    bool   routerIdEnabled;      // Router identity guardian (gateway MAC) (opt-in, needs Telegram)
    bool   dnsCheckEnabled;  // website address (DNS) check (opt-in, needs Telegram)
    bool   upnpEnabled;      // Open ports to the internet (UPnP), read only (default on, works without Telegram)
    bool   lanPortsEnabled;  // Risky services on the home devices, once a day (default on, works without Telegram)
    bool   nightWatchEnabled;// Untrusted device arriving at night (default on, needs Telegram)
    bool   dhcpWatchEnabled; // Network settings from another DHCP server, passive (default on, works without Telegram)
    bool   btcPublicApi;     // Bitcoin source: false = own node (recommended), true = mempool.space
    String btcNodeUrl;       // Base URL of the user's own mempool instance
};

class StorageManager {
public:
    bool begin();

    // Were the files erased while the settings (NVS) stayed? It happens with a new
    // partition table, or when LittleFS had to be formatted. A random id is kept
    // both in a file and in NVS: they don't match = the files are new.
    // Then NAS Backup must not copy the (empty) lists over the good copy on the NAS.
    bool filesWereErased() const { return _filesErased; }

    // --- Configurazione NVS ---
    SystemConfig loadConfig();
    bool saveNetworkStep(const String& dogName, const String& apPass,
                         const String& wifiSsid, const String& wifiPass);
    bool saveTelegramStep(const String& token, const String& chatId);
    bool saveModuleFlags(const SystemConfig& cfg);
    void saveIdentity(const String& dogName, const String& password);
    void saveWifi(const String& ssid, const String& pass);   // The home Wi-Fi, changed from the dashboard
    void factoryReset();                 // Erases ALL of NVS and the files, then restarts
    static void eraseAllRaw();           // The same, straight on the flash (any task, any state)

    // "First report" sent to Telegram once after pairing, even when everything is fine
    bool isFirstReportPending();
    void setFirstReportPending(bool pending);

    // --- Whitelist LAN & Liste LittleFS ---
    bool isMacWhitelisted(const String& mac);
    bool addMacToWhitelist(const String& mac, const String& label);   // false if the MAC is invalid

    // Accepts AA:BB:CC:DD:EE:FF, aa-bb-cc-dd-ee-ff or aabbccddeeff; outputs AA:BB:CC:DD:EE:FF
    static bool canonicalMac(const String& in, String& out);
    bool removeMacFromWhitelist(const String& mac);
    String readFileChunk(const char* path);
    bool appendLine(const char* path, const String& line);
    bool overwriteFile(const char* path, const String& content);

    // --- Line-based list files (links, bitcoin wallets) ---
    uint8_t countLines(const char* path);
    bool readLine(const char* path, uint8_t index, String& out);
    bool replaceLine(const char* path, uint8_t index, const String& line);
    bool removeLine(const char* path, uint8_t index);

    // --- Small persistent values (NVS) ---
    uint32_t loadUInt(const char* key, uint32_t def);
    void     saveUInt(const char* key, uint32_t value);
    String   loadString(const char* key, const String& def);
    void     saveString(const char* key, const String& value);
    void     saveBtcSource(bool publicApi, const String& nodeUrl);

    // --- Settings copied to the NAS (NAS Backup) ---
    // Only the keys listed in storage.cpp (PORTABLE): module switches, Bluetooth
    // radar settings, Bitcoin source, time zone. Never passwords, tokens, the
    // Wi-Fi name, the Telegram chat, the Bitcoin node address or the dog's name.
    String  exportSettings();                     // "key=value" lines
    uint8_t importSettings(const String& text);   // Applies the known keys, returns how many

    // --- Log Eventi ---
    void logEvent(const String& source, const String& message);
    void clearLogs();

private:
    Preferences _prefs;
    bool _filesErased = false;
    void checkFilesId();
    void ensureFileExists(const char* path);
    bool fileHasMac(const char* path, const String& normalizedMac);
    String normalizeMac(String mac);
};

extern StorageManager Storage;
