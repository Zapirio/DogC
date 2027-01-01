#pragma once
#include <Arduino.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <time.h>
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/activity_log.h"

// Telegram alerts, built to be reliable when it matters most (outages, attacks):
//  - Queue in flash: survives reboots/power cuts and uses no RAM while waiting
//  - Priority: when full, the least important (and oldest) message goes first;
//    a 🔴 is never thrown away to make room for a ✅
//  - Batching: queued messages are sent together in one TLS connection
//  - Verified TLS: Telegram's certificate is checked, so a man-in-the-middle
//    can't steal the bot token
//  - Robust: formatting errors fall back to plain text, long texts are shortened,
//    retries back off during outages and respect Telegram's rate limits
//  - Timestamps: real local time (NTP + the browser's time zone), and a
//    "sent late" note for alerts delivered after an outage
//  - Sound: LVL_OK messages are silent, LVL_WARN/LVL_DANGER ring the phone
class TelegramQueueManager {
public:
    void begin(const SystemConfig& cfg);

    // Queue a message. Returns false if Telegram isn't set up or the message was
    // less important than everything already waiting in a full queue.
    bool enqueue(const String& text, AlertLevel level);
    void enqueueWelcomeRecovery(const SystemConfig& cfg);

    // Scheduler interface
    bool readyToSend() const;            // Something to send and no retry delay running
    void postpone(unsigned long ms);     // e.g. not enough RAM right now
    void processNext();                  // Sends one batch (blocking, TLS)

    // Commands from the chat (/ip, /hotspot, /help): DogC asks Telegram every 30 s for new
    // messages. It goes out to the internet, so it works even when the router hides DogC
    // from the home network. Only the paired chat is answered.
    bool pollDue() const;
    void pollLater(unsigned long ms) { _nextPollMs = millis() + ms; }
    void pollCommands();                 // Blocking (TLS, a few seconds)

    bool hasPending() const { return _count > 0; }
    uint8_t pendingCount() const { return _count; }
    bool isConfigured() const { return _botToken.length() > 0 && _chatId.length() > 0; }
    bool certProblem() const { return _certFail; }

    void setCredentials(const String& token, const String& chatId);

    // Escapes user-provided text (device names, passwords) for Telegram's legacy Markdown
    static String escapeMarkdown(const String& in);

    // Pairing helpers (blocking, a few seconds)
    // checkBot: 200 = valid token (botName filled), 401/404 = wrong token, <0 = network error
    int checkBot(const String& token, String& botName);
    // checkPairingMessage: 1 = code received (chat id filled), 0 = not yet,
    // -409 = bot connected to another service (webhook), -401 = wrong token, -1 = network error
    int checkPairingMessage(const String& token, const String& expectedCode, String& outChatId);

    // Clock
    static bool clockSynced();                          // NTP time available
    String formatLocalTime(time_t t, bool withDate) const;
    void setTimezoneOffset(int minutesEast);            // From the dashboard (browser time zone)
    int getTimezoneOffset() const { return _tzMin; }
    time_t localNow() const;                            // Local time (UTC + offset), 0 if not synced

private:
    String _botToken;
    String _chatId;

    uint8_t  _count = 0;          // Messages in the flash queue
    uint16_t _bytes = 0;          // Size of the flash queue
    uint8_t  _boot = 0;           // Boot counter (to know if a message is from before a restart)
    uint16_t _dropped = 0;        // Messages skipped because the queue was full
    uint8_t  _failCount = 0;
    bool     _waiting = false;    // A retry delay is running
    unsigned long _nextAttemptMs = 0;
    int      _tzMin = 0;
    bool     _certFail = false;
    unsigned long _nextPollMs = 60000UL;   // First look a minute after the start
    uint32_t _offset = 0;                  // Next update_id to read (Telegram forgets the ones before)
    bool     _offsetLoaded = false;
    String   commandReply(const String& cmd);

    void scanQueue();
    bool makeRoom(AlertLevel newLevel, uint16_t needed);
    bool buildBatch(String& out, uint8_t& n, AlertLevel& maxLevel);
    void removeRecords(uint8_t firstN, int16_t singleIndex);
    String stampFor(uint32_t epoch, uint32_t uptime, uint8_t boot) const;
    int  sendText(const String& text, bool silent, bool markdown, String* errBody);
    void retryLater(unsigned long ms);
};

extern TelegramQueueManager TelegramQueue;
