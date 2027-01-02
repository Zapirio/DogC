#pragma once
#include <Arduino.h>
#include "core/timing.h"
#include "config.h"
#include "core/storage.h"
#include "core/network_manager.h"
#include "core/telegram_queue.h"

enum class SystemState : uint8_t {
    UNCONFIGURED_SETUP,
    IDLE,
    TASK_TELEGRAM,
    TASK_ARP_SCAN,
    TASK_PORT_SCAN,
    TASK_CRYPTO_CHECK,
    TASK_LINK_CHECK,
    TASK_BLE_SCAN,
    TASK_ADVANCED_SCAN,
    TASK_UPNP_CHECK,
    TASK_LAN_PORTS,
    TASK_TG_POLL,
    COOLDOWN
};

typedef void (*TaskCallback)();
// Periodic tasks run in small steps so the web server stays responsive:
// the scheduler calls the step repeatedly until it returns true (task finished).
typedef bool (*StepTask)();
typedef bool (*DueCheck)();   // Returns true when an advanced check wants to run
typedef void (*AbortFn)();    // Stops a task cleanly (resets its internal state)

// Cooperative scheduler: ONE task at a time, chosen by priority.
//  - Each task runs in short steps; between steps the web server and the
//    event-driven monitors (decoys, router overload) keep running.
//  - Waiting Telegram alerts go first, and are also delivered between the steps
//    of a long task (they never wait for a whole link check to finish).
//  - Bitcoin watch is time-critical: it can pause a long task (network scan, ports,
//    links), run its quick check, and the paused task resumes where it was.
//  - Radio tasks (Wi-Fi scan, Bluetooth radar) are short and never interrupted:
//    the antenna is shared, so nothing else uses it meanwhile.
//  - Memory guard: a task starts only if there is enough RAM (for TLS also one
//    big contiguous block); otherwise it is retried a bit later.
//  - Time budget: a task that runs far longer than normal is stopped cleanly
//    and retried at its next turn, so one stuck check can't freeze the others.
//  - A hardware watchdog (main.cpp) restarts DogC if the loop ever hangs.
class TaskScheduler {
public:
    void begin(SystemConfig* cfg);
    void loop();

    void registerArpTask(StepTask cb, AbortFn ab = nullptr)    { _cbArp = cb;    _abArp = ab; }
    void registerPortTask(StepTask cb, AbortFn ab = nullptr)   { _cbPorts = cb;  _abPorts = ab; }
    void registerCryptoTask(StepTask cb, AbortFn ab = nullptr) { _cbCrypto = cb; _abCrypto = ab; }
    void registerLinksTask(StepTask cb, AbortFn ab = nullptr)  { _cbLinks = cb;  _abLinks = ab; }
    void registerBleTask(StepTask cb, DueCheck due, AbortFn ab = nullptr) { _cbBle = cb; _bleDue = due; _abBle = ab; }
    void registerAdvancedTask(StepTask cb, DueCheck due, AbortFn ab = nullptr) {
        _cbAdvanced = cb; _advancedDue = due; _abAdvanced = ab;
    }
    void registerIdleStepTask(TaskCallback cb) { _cbIdleStep = cb; }
    void registerUpnpTask(StepTask cb, DueCheck due, AbortFn ab = nullptr) { _cbUpnp = cb; _upnpDue = due; _abUpnp = ab; }
    void registerLanPortsTask(StepTask cb, DueCheck due, AbortFn ab = nullptr) { _cbLanp = cb; _lanpDue = due; _abLanp = ab; }

    SystemState getState() const { return _state; }
    String getStateName() const;
    uint32_t getMinFreeHeapEver() const { return _minHeapRecorded; }

    // Health statistics for the dashboard
    uint32_t getLongestStepMs() const { return _longestStepMs; }
    uint16_t getStoppedTasks() const  { return _stoppedTasks; }
    uint32_t getTasksRun() const      { return _tasksRun; }

    // "Start" in the dashboard: network devices (all 254 addresses) or router ports; "Stop"
    void stop(SystemState task);
    void requestArpNow()   { _arpNow = true; }
    void requestPortsNow() { _portsNow = true; }
    bool arpNowPending() const   { return _arpNow; }
    bool portsNowPending() const { return _portsNow; }

    // The very first time DogC is on the home Wi-Fi it asks all the addresses once, to show
    // what is on the network; then it only listens, unless the user starts a check
    static const uint8_t FIRST_ARP = 1;
    void firstScanDone(uint8_t bit);
    bool firstPending(uint8_t bit) const { return !(_first & bit); }

    // Run a check a few seconds from now (after list edits)
    void requestLinksCheckSoon()   { if (_state != SystemState::TASK_LINK_CHECK) _lastLinksMs = millis() - Timing::ms(Timing::LINKS) + 3000UL; }
    void requestBitcoinCheckSoon() { if (_state != SystemState::TASK_CRYPTO_CHECK) _lastCryptoMs = millis() - Timing::ms(Timing::BTC) - 60000UL; }

private:
    SystemConfig* _cfg = nullptr;
    SystemState _state = SystemState::IDLE;

    unsigned long _lastArpMs      = 0;
    unsigned long _lastPortsMs    = 0;
    bool          _arpNow         = false;
    bool          _portsNow       = false;
    uint8_t       _first          = 0;       // FIRST_* bits done (NVS "first_scan")
    unsigned long _lastCryptoMs   = 0;
    unsigned long _lastLinksMs    = 0;
    unsigned long _lastBleMs      = 0;
    unsigned long _lastAdvancedMs = 0;
    bool          _advBlocked     = false;   // Network checks postponed for low RAM
    bool          _bleBlocked     = false;   // Bluetooth radar postponed for low RAM

    unsigned long _cooldownStart  = 0;
    unsigned long _cooldownMs     = COOLDOWN_LIGHT_MS;
    unsigned long _taskStartMs    = 0;
    SystemState   _pausedState    = SystemState::IDLE;   // Long task paused by Bitcoin, the Bluetooth radar or the Wi-Fi checks
    unsigned long _pausedTaskStart = 0;
    unsigned long _pausedAt       = 0;

    StepTask _cbArp = nullptr, _cbPorts = nullptr, _cbCrypto = nullptr,
             _cbLinks = nullptr, _cbBle = nullptr, _cbAdvanced = nullptr;
    AbortFn  _abArp = nullptr, _abPorts = nullptr, _abCrypto = nullptr,
             _abLinks = nullptr, _abBle = nullptr, _abAdvanced = nullptr;
    DueCheck _advancedDue = nullptr, _bleDue = nullptr;
    StepTask _cbUpnp = nullptr;
    AbortFn  _abUpnp = nullptr;
    DueCheck _upnpDue = nullptr;
    StepTask _cbLanp = nullptr;
    AbortFn  _abLanp = nullptr;
    DueCheck _lanpDue = nullptr;
    TaskCallback _cbIdleStep = nullptr;

    uint32_t _minHeapRecorded = 0xFFFFFFFF;
    uint32_t _longestStepMs   = 0;
    uint16_t _stoppedTasks    = 0;
    uint32_t _tasksRun        = 0;

    static bool due(unsigned long lastMs, unsigned long interval, unsigned long now) { return now - lastMs >= interval; }
    void startTask(SystemState task, unsigned long& lastMs);
    bool bitcoinDue(unsigned long now) const;
    void runStep(StepTask cb, AbortFn abort, unsigned long budgetMs, const char* tag);
    void enterCooldown(unsigned long ms);
    bool hasEnoughHeap(uint32_t requiredBytes, const char* src);
    void postpone(unsigned long& lastMs, unsigned long interval);
};

extern TaskScheduler Scheduler;
