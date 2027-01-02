#pragma once
#include <Arduino.h>
#include <WebServer.h>
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/scheduler.h"

class WebUIManager {
public:
    void begin(SystemConfig* cfg);
    void loop();

private:
    unsigned long _rebootAtMs = 0;
    String _sessionToken = "";

    WebServer _server{80};
    SystemConfig* _cfg = nullptr;

    // Login protection against guessing, per address: someone guessing from one device
    // can't lock the owner out of the dashboard on another one
    struct LoginGuard { uint32_t ip; uint8_t fails; uint32_t lockedAt, lastAt, alertAt; };
    static const uint8_t LOGIN_GUARDS = 6;
    LoginGuard _guards[LOGIN_GUARDS] = {};
    LoginGuard& guardFor(uint32_t ip);
    String newSessionToken();
    void   sendSessionCookie();

    String _pendingTgToken = "";
    String _pairingCode    = "";
    String _pendingBotName = "";

    // Access control
    bool isAuthenticated();
    bool requireAuth();          // Sends 401 and returns false if not logged in
    bool requireSetupMode();     // Sends 403 and returns false once the device is configured
    void handleLogin();

    void handleRoot();
    void sendPage(const uint8_t* gz, size_t len);
    void handleCaptiveRedirect();

    // Setup wizard
    void handleSaveNetworkStep();
    void handleWifiScan();

    // Telegram pairing
    void handleStartTgPairing();
    void handlePollTgPairing();

    // Dashboard
    void handleApiStatus();
    void handleGetReport();
    void handleSaveModules();
    void handleAddWhitelist();
    void handleDelWhitelist();
    void handleTrustAll();
    void handleFactoryReset();

    // Link checking
    void handleAddLink();
    void handleDelLink();

    // Bitcoin watch
    void handleAddBtc();
    void handleDelBtc();
    void handleBtcSource();
    void handleBtcTest();

    // Bluetooth radar
    void sendBleLive();
    void sendBleSaved();
    void handleBleTrust();
    void handleBleUntrust();
    void handleBleForget();
    void handleBleSettings();
    void handleTiming();

    // System
    void handleIdentity();
    void handleWifiSet();
    void handleSetupTest();
    void setupTestStep();
    void finishSetup(const String& dogName, const String& apPass, const String& wifiSsid,
                     const String& wifiPass, bool tested);

    // Storage usage is cached (walking the filesystem on every poll is wasteful)
    uint32_t _fsUsed = 0, _fsTotal = 0;
    unsigned long _fsCheckedMs = 0;
};

extern WebUIManager WebUI;
