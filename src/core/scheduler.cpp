#include "core/scheduler.h"
#include "core/activity_log.h"
#include "core/mem_guard.h"
#include "monitor/bitcoin_watch.h"

TaskScheduler Scheduler;

// Maximum run time per task. Normal runs are far shorter; past this the task is
// stopped cleanly and retried at its next turn.
static const unsigned long BUDGET_ARP_MS   = 240000UL;  // Normal: ~1-2 min (slow on purpose, config.h)
static const unsigned long BUDGET_PORTS_MS = 120000UL;  // Normal: ~30-40 s (slow on purpose, config.h)
static const unsigned long BUDGET_BTC_MS   = 120000UL;  // Normal: 1-10 s
static const unsigned long BUDGET_LINKS_MS = 300000UL;  // Normal: a few s per link
static const unsigned long BUDGET_NET_MS   = 45000UL;   // Normal: ~3-5 s (Wi-Fi scan)
static const unsigned long BUDGET_BLE_MS   = 30000UL;   // Normal: ~5 s (short radio bursts)
static const unsigned long BUDGET_UPNP_MS  = 90000UL;   // Normal: a few s (one question to the router per step)
static const unsigned long BUDGET_LANP_MS  = 180000UL;  // Normal: under a minute (one port per step, 250 ms max)

void TaskScheduler::begin(SystemConfig* cfg) {
    _cfg = cfg;
    _minHeapRecorded = ESP.getFreeHeap();

    if (!_cfg->isConfigured) {
        _state = SystemState::UNCONFIGURED_SETUP;
        Serial.println(F("[SCHED] Device unconfigured. Waiting for initial setup..."));
        return;
    }

    // First runs are staggered and none is right after the start: a router that sees a new
    // device knock on its doors at once may take it for an attack (see config.h)
    _state = SystemState::IDLE;
    unsigned long now = millis();
    _lastArpMs    = now - (INTERVAL_ARP_SCAN_MS - FIRST_ARP_SCAN_MS);
    _lastPortsMs  = now - (INTERVAL_PORT_SCAN_MS - FIRST_PORT_SCAN_MS);
    _lastCryptoMs = now - (INTERVAL_CRYPTO_MS - 30000UL);
    _lastLinksMs  = now - (INTERVAL_LINKS_MS - 50000UL);
    Serial.printf("[SCHED] Started in IDLE mode (Free Heap: %lu B)\n", (unsigned long)_minHeapRecorded);
}

void TaskScheduler::loop() {
    uint32_t freeHeap = ESP.getFreeHeap();
    if (freeHeap < _minHeapRecorded) _minHeapRecorded = freeHeap;

    if (_state == SystemState::UNCONFIGURED_SETUP || _cfg->repeaterMode) return;

    unsigned long now = millis();
    bool uplink = NetManager.isUplinkConnected();

    switch (_state) {
        case SystemState::COOLDOWN:
            // Short pause between tasks (longer after TLS) so the TCP/IP stack and heap settle
            if (now - _cooldownStart >= _cooldownMs) _state = SystemState::IDLE;
            break;

        case SystemState::IDLE:
            // 1. Waiting Telegram alerts (the queue handles its own retry delays)
            if (TelegramQueue.readyToSend() && uplink) {
                if (hasEnoughHeap(MIN_HEAP_FOR_TLS, "TG")) {
                    _taskStartMs = now;
                    _state = SystemState::TASK_TELEGRAM;
                    return;
                }
                TelegramQueue.postpone(RETRY_LOW_HEAP_MS);
            }

#if FEATURE_CRYPTO_WATCH
            // 2. Bitcoin watch: time-critical, only useful with Telegram alerts.
            //    Own node over HTTP is light; HTTPS (public API) needs TLS memory.
            if (bitcoinDue(now)) {
                if (hasEnoughHeap(BitcoinWatchModule::needsTls() ? MIN_HEAP_FOR_TLS : MIN_HEAP_FOR_SCAN, "BTC")) {
                    startTask(SystemState::TASK_CRYPTO_CHECK, _lastCryptoMs);
                    return;
                }
                postpone(_lastCryptoMs, BitcoinWatchModule::getIntervalMs());
            }
#endif

            // 3. Network devices (ARP)
            if (_cfg->arpEnabled && _cbArp && uplink && due(_lastArpMs, INTERVAL_ARP_SCAN_MS, now)) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "ARP")) {
                    startTask(SystemState::TASK_ARP_SCAN, _lastArpMs);
                    return;
                }
                postpone(_lastArpMs, INTERVAL_ARP_SCAN_MS);
            }

            // 4. Router port vulnerability (quick check)
            if (_cfg->portsEnabled && _cbPorts && uplink && due(_lastPortsMs, INTERVAL_PORT_SCAN_MS, now)) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "PORTS")) {
                    startTask(SystemState::TASK_PORT_SCAN, _lastPortsMs);
                    return;
                }
                postpone(_lastPortsMs, INTERVAL_PORT_SCAN_MS);
            }

#if FEATURE_BLE_RADAR
            // 5. Bluetooth radar: live while the radar page is open, plus the watch
            //    rounds chosen by the user (the module keeps its own timers)
            if (_cbBle && _bleDue && (!_bleBlocked || now - _lastBleMs >= RETRY_LOW_HEAP_MS) && _bleDue()) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "BLE")) {
                    _bleBlocked  = false;
                    _taskStartMs = now;
                    _state = SystemState::TASK_BLE_SCAN;
                    return;
                }
                _bleBlocked = true;
                _lastBleMs  = now;
            }
#endif

#if FEATURE_LINK_MONITOR
            // 6. Link checking (one link per step, HTTPS needs TLS memory)
            if (_cfg->linksEnabled && _cbLinks && uplink && due(_lastLinksMs, INTERVAL_LINKS_MS, now)) {
                if (hasEnoughHeap(MIN_HEAP_FOR_TLS, "LINKS")) {
                    startTask(SystemState::TASK_LINK_CHECK, _lastLinksMs);
                    return;
                }
                postpone(_lastLinksMs, INTERVAL_LINKS_MS);
            }
#endif

            // 7. Open ports to the internet (UPnP): read only, a few seconds, its own timer
            if (_cbUpnp && _upnpDue && uplink && _upnpDue()) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "UPNP")) {
                    _taskStartMs = now;
                    _state = SystemState::TASK_UPNP_CHECK;
                    return;
                }
                if (_abUpnp) _abUpnp();           // Counts as a try: next one at its next turn
            }

            // 8. Risky services on the home devices: once a day, one port per step
            if (_cbLanp && _lanpDue && uplink && _lanpDue()) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "LANP")) {
                    _taskStartMs = now;
                    _state = SystemState::TASK_LAN_PORTS;
                    return;
                }
                if (_abLanp) _abLanp();
            }

            // 9. Network integrity checks (Evil Twin, MITM, DNS): each has its own timer
            if (_cbAdvanced && _advancedDue && uplink &&
                (!_advBlocked || now - _lastAdvancedMs >= RETRY_LOW_HEAP_MS) && _advancedDue()) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "NET")) {
                    _advBlocked  = false;
                    _taskStartMs = now;
                    _state = SystemState::TASK_ADVANCED_SCAN;
                    return;
                }
                _advBlocked     = true;   // Retry later instead of on every loop
                _lastAdvancedMs = now;
            }

            // 10. Light idle work (one step of the deep port scan)
            if (_cbIdleStep) _cbIdleStep();
            break;

        case SystemState::TASK_TELEGRAM:
            TelegramQueue.processNext();
            _tasksRun++;
            enterCooldown(COOLDOWN_TLS_MS);
            break;

        case SystemState::TASK_ARP_SCAN:      runStep(_cbArp,      _abArp,      BUDGET_ARP_MS,   "ARP");   break;
        case SystemState::TASK_PORT_SCAN:     runStep(_cbPorts,    _abPorts,    BUDGET_PORTS_MS, "PORTS"); break;
        case SystemState::TASK_CRYPTO_CHECK:  runStep(_cbCrypto,   _abCrypto,   BUDGET_BTC_MS,   "BTC");   break;
        case SystemState::TASK_LINK_CHECK:    runStep(_cbLinks,    _abLinks,    BUDGET_LINKS_MS, "LINKS"); break;
        case SystemState::TASK_BLE_SCAN:      runStep(_cbBle,      _abBle,      BUDGET_BLE_MS,   "BLE");   break;
        case SystemState::TASK_ADVANCED_SCAN: runStep(_cbAdvanced, _abAdvanced, BUDGET_NET_MS,   "NET");   break;
        case SystemState::TASK_UPNP_CHECK:    runStep(_cbUpnp,     _abUpnp,     BUDGET_UPNP_MS,  "UPNP");  break;
        case SystemState::TASK_LAN_PORTS:     runStep(_cbLanp,     _abLanp,     BUDGET_LANP_MS,  "LANP");  break;

        default:
            _state = SystemState::IDLE;
            break;
    }
}

bool TaskScheduler::bitcoinDue(unsigned long now) const {
#if FEATURE_CRYPTO_WATCH
    return _cfg->cryptoEnabled && _cbCrypto && NetManager.isUplinkConnected() && TelegramQueue.isConfigured() &&
           due(_lastCryptoMs, BitcoinWatchModule::getIntervalMs(), now);
#else
    return false;
#endif
}

// The interval is measured from the start of a task, so a long scan doesn't shift the schedule
void TaskScheduler::startTask(SystemState task, unsigned long& lastMs) {
    lastMs       = millis();
    _taskStartMs = lastMs;
    _state       = task;
}

void TaskScheduler::runStep(StepTask cb, AbortFn abort, unsigned long budgetMs, const char* tag) {
    unsigned long start = millis();

    // Bitcoin can't wait for a long task: pause it (one level), check, then resume it.
    // Not during the radio tasks (Wi-Fi scan, Bluetooth radar): they are short and
    // the shared antenna is busy.
    bool radio    = _state == SystemState::TASK_ADVANCED_SCAN || _state == SystemState::TASK_BLE_SCAN;
    bool pausable = _state == SystemState::TASK_ARP_SCAN || _state == SystemState::TASK_PORT_SCAN ||
                    _state == SystemState::TASK_LINK_CHECK || _state == SystemState::TASK_UPNP_CHECK ||
                    _state == SystemState::TASK_LAN_PORTS;
    if (pausable && _pausedState == SystemState::IDLE && bitcoinDue(start) &&
        (BitcoinWatchModule::needsTls() ? tlsMemoryOk() : ESP.getFreeHeap() >= MIN_HEAP_FOR_SCAN)) {
        _pausedState     = _state;
        _pausedTaskStart = _taskStartMs;
        _pausedAt        = start;
        startTask(SystemState::TASK_CRYPTO_CHECK, _lastCryptoMs);
        return;
    }

    // Deliver waiting alerts between the steps of a long task: steps release their
    // sockets and buffers, so the TLS send has the RAM. Skipped during the radio
    // tasks (they end within seconds anyway).
    if (!radio && start - _taskStartMs > 2000UL &&
        TelegramQueue.readyToSend() && NetManager.isUplinkConnected() && tlsMemoryOk()) {
        TelegramQueue.processNext();
        return;
    }

    bool done = (cb == nullptr) || cb();

    unsigned long stepMs = millis() - start;
    if (stepMs > _longestStepMs) _longestStepMs = stepMs;

    if (!done && millis() - _taskStartMs > budgetMs) {
        if (abort) abort();
        _stoppedTasks++;
        ActivityLog.add(tag, false, "Took too long and was stopped, will retry later");
        Serial.printf("[SCHED] %s exceeded its time budget (%lu s), stopped\n", tag, budgetMs / 1000);
        done = true;
    }

    if (done && _pausedState != SystemState::IDLE) {
        // Back to the paused task; the pause doesn't count against its time budget
        _tasksRun++;
        _state          = _pausedState;
        _taskStartMs    = _pausedTaskStart + (millis() - _pausedAt);
        _pausedState    = SystemState::IDLE;
        return;
    }

    if (done) {
        _tasksRun++;
        // HTTPS tasks get a longer pause so TLS buffers are fully released
        bool tls = _state == SystemState::TASK_LINK_CHECK ||
                   (_state == SystemState::TASK_CRYPTO_CHECK && BitcoinWatchModule::needsTls());
        enterCooldown(tls ? COOLDOWN_TLS_MS : COOLDOWN_LIGHT_MS);
    }
}

void TaskScheduler::enterCooldown(unsigned long ms) {
    _cooldownStart = millis();
    _cooldownMs    = ms;
    _state = SystemState::COOLDOWN;
}

bool TaskScheduler::hasEnoughHeap(uint32_t requiredBytes, const char* src) {
    bool tls = requiredBytes >= MIN_HEAP_FOR_TLS;
    if (tls ? tlsMemoryOk() : ESP.getFreeHeap() >= requiredBytes) return true;

    Serial.printf("[SCHED] Memory guard postponed %s (free %lu B, largest block %lu B)\n",
                  src, (unsigned long)ESP.getFreeHeap(), (unsigned long)largestFreeBlock());
    ActivityLog.add(src, false, "Postponed: low RAM, retrying soon");
    return false;
}

// Re-arms a periodic task so it is retried after RETRY_LOW_HEAP_MS instead of every loop
void TaskScheduler::postpone(unsigned long& lastMs, unsigned long interval) {
    lastMs = millis() - interval + RETRY_LOW_HEAP_MS;
}

String TaskScheduler::getStateName() const {
    switch (_state) {
        case SystemState::UNCONFIGURED_SETUP: return "Initial Setup";
        case SystemState::IDLE:               return "Guarding";
        case SystemState::TASK_TELEGRAM:      return "Sending Telegram Alert";
        case SystemState::TASK_ARP_SCAN:      return "Scanning Network Devices";
        case SystemState::TASK_PORT_SCAN:     return "Checking Router Ports";
        case SystemState::TASK_CRYPTO_CHECK:  return "Checking Bitcoin Wallets";
        case SystemState::TASK_LINK_CHECK:    return "Checking Links";
        case SystemState::TASK_BLE_SCAN:      return "Scanning Bluetooth";
        case SystemState::TASK_ADVANCED_SCAN: return "Checking Network Integrity";
        case SystemState::TASK_UPNP_CHECK:    return "Checking Open Ports to the Internet";
        case SystemState::TASK_LAN_PORTS:     return "Checking Your Devices";
        case SystemState::COOLDOWN:           return "Guarding";   // Short pause between tasks: nothing to show
        default:                              return "Unknown";
    }
}
