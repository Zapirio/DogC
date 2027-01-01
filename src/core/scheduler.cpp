#include "core/scheduler.h"
#include "core/timing.h"
#include "core/activity_log.h"
#include "core/mem_guard.h"
#include "core/storage.h"
#include "security/arp_scanner.h"
#include "monitor/bitcoin_watch.h"

TaskScheduler Scheduler;

// Maximum run time per task. Normal runs are far shorter; past this the task is
// stopped cleanly and retried at its next turn.
// The checks that ask the home network go one probe every PROBE_GAP_MS (core/probe_gate.h):
// they take minutes, and the radio tasks and Bitcoin may pause them meanwhile (runStep).
static const unsigned long BUDGET_ARP_MS   = 1800000UL; // Normal: under a minute; the daily full round ~4 min (254 addresses, one a second)
// Router ports: 60 ports at the speed chosen by the user (1-15 a minute), plus 10 minutes of margin
static unsigned long budgetPortsMs() { return 60UL * Timing::gapMs(Timing::PORT_SPEED) + 600000UL; }
static const unsigned long BUDGET_BTC_MS   = 120000UL;  // Normal: 1-10 s
static const unsigned long BUDGET_LINKS_MS = 300000UL;  // Normal: a few s per link
static const unsigned long BUDGET_NET_MS   = 45000UL;   // Normal: ~3-5 s (Wi-Fi scan)
static const unsigned long BUDGET_BLE_MS   = 30000UL;   // Normal: ~5 s (short radio bursts)
static const unsigned long BUDGET_UPNP_MS  = 300000UL;  // Normal: under a minute (one question to the router every 4 s)
static const unsigned long BUDGET_LANP_MS  = 1800000UL; // Normal: devices x 7 ports, one every 4 s (~10 min with 20 devices)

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
    _first = (uint8_t)Storage.loadUInt("first_scan", 0);
    unsigned long now = millis();
    _lastArpMs    = now;     // Listening rounds every ARP_LISTEN_EVERY_MS; the very first check FIRST_ARP_SCAN_MS after the start
    _lastCryptoMs = now - (Timing::ms(Timing::BTC) - 30000UL);
    _lastLinksMs  = now - (Timing::ms(Timing::LINKS) - 50000UL);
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
            // 1b. Commands from the Telegram chat (/ip, /hotspot): a short look every 30 s
            if (uplink && TelegramQueue.pollDue()) {
                if (tlsMemoryOk()) {
                    _taskStartMs = now;
                    _state = SystemState::TASK_TG_POLL;
                    return;
                }
                TelegramQueue.pollLater(RETRY_LOW_HEAP_MS);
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

            // 3. Network devices: listening (asks nobody) while the user leaves it on; asking the
            //    devices (all 254 addresses) only the very first time, or with "Start"
            {
                bool first = firstPending(FIRST_ARP);
                bool want  = _arpNow || first || _cfg->arpEnabled;
                unsigned long every = first ? FIRST_ARP_SCAN_MS : ARP_LISTEN_EVERY_MS;
                if (_cbArp && uplink && want && (_arpNow || due(_lastArpMs, every, now))) {
                    if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "ARP")) {
                        ArpScannerModule::setNextRound(_arpNow || first ? ArpScannerModule::ROUND_FULL
                                                                        : ArpScannerModule::ROUND_LISTEN);
                        _arpNow = false;
                        startTask(SystemState::TASK_ARP_SCAN, _lastArpMs);
                        return;
                    }
                    postpone(_lastArpMs, every);
                }
            }

            // 4. Router port vulnerability (quick check): only when the user starts it
            if (_portsNow && _cbPorts && uplink) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "PORTS")) {
                    _portsNow = false;
                    startTask(SystemState::TASK_PORT_SCAN, _lastPortsMs);
                    return;
                }
            }

#if FEATURE_BLE_RADAR
            // 5. Bluetooth radar: live while the radar page is open, plus the watch
            //    rounds chosen by the user (the module keeps its own timers)
            if (_cbBle && _bleDue && (!_bleBlocked || now - _lastBleMs >= RETRY_LOW_HEAP_MS) && _bleDue()) {
                if (hasEnoughHeap(MIN_HEAP_FOR_SCAN, "BT")) {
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
            if (_cfg->linksEnabled && _cbLinks && uplink && due(_lastLinksMs, Timing::ms(Timing::LINKS), now)) {
                if (hasEnoughHeap(MIN_HEAP_FOR_TLS, "LINKS")) {
                    startTask(SystemState::TASK_LINK_CHECK, _lastLinksMs);
                    return;
                }
                postpone(_lastLinksMs, Timing::ms(Timing::LINKS));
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

        case SystemState::TASK_TG_POLL:
            TelegramQueue.pollCommands();
            _tasksRun++;
            enterCooldown(COOLDOWN_TLS_MS);
            break;

        case SystemState::TASK_TELEGRAM:
            TelegramQueue.processNext();
            _tasksRun++;
            enterCooldown(COOLDOWN_TLS_MS);
            break;

        case SystemState::TASK_ARP_SCAN:      runStep(_cbArp,      _abArp,      BUDGET_ARP_MS,   "ARP");   break;
        case SystemState::TASK_PORT_SCAN:     runStep(_cbPorts,    _abPorts,    budgetPortsMs(),  "PORTS"); break;
        case SystemState::TASK_CRYPTO_CHECK:  runStep(_cbCrypto,   _abCrypto,   BUDGET_BTC_MS,   "BTC");   break;
        case SystemState::TASK_LINK_CHECK:    runStep(_cbLinks,    _abLinks,    BUDGET_LINKS_MS, "LINKS"); break;
        case SystemState::TASK_BLE_SCAN:      runStep(_cbBle,      _abBle,      BUDGET_BLE_MS,   "BT");   break;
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
// "Stop" in the dashboard: a check that asks the router, running, paused or waiting
void TaskScheduler::stop(SystemState task) {
    AbortFn ab = task == SystemState::TASK_ARP_SCAN   ? _abArp
               : task == SystemState::TASK_PORT_SCAN  ? _abPorts
               : task == SystemState::TASK_UPNP_CHECK ? _abUpnp : nullptr;
    if (task == SystemState::TASK_ARP_SCAN)  _arpNow = false;
    if (task == SystemState::TASK_PORT_SCAN) _portsNow = false;
    if (_state == task) {
        if (ab) ab();
        enterCooldown(COOLDOWN_LIGHT_MS);
    } else if (_pausedState == task) {       // Paused for Bitcoin/Bluetooth: it won't come back
        if (ab) ab();
        _pausedState = SystemState::IDLE;
    }
}

void TaskScheduler::firstScanDone(uint8_t bit) {
    if (_first & bit) return;
    _first |= bit;
    Storage.saveUInt("first_scan", _first);
}

void TaskScheduler::startTask(SystemState task, unsigned long& lastMs) {
    lastMs       = millis();
    _taskStartMs = lastMs;
    _state       = task;
}

void TaskScheduler::runStep(StepTask cb, AbortFn abort, unsigned long budgetMs, const char* tag) {
    unsigned long start = millis();

    // The long tasks wait for the probe gate most of the time: Bitcoin, the Bluetooth radar
    // and the Wi-Fi checks can't wait minutes. Pause it (one level), run the other one,
    // then resume it. Not during the radio tasks themselves (short, and the antenna is busy).
    bool radio    = _state == SystemState::TASK_ADVANCED_SCAN || _state == SystemState::TASK_BLE_SCAN;
    bool pausable = _state == SystemState::TASK_ARP_SCAN || _state == SystemState::TASK_PORT_SCAN ||
                    _state == SystemState::TASK_LINK_CHECK || _state == SystemState::TASK_UPNP_CHECK ||
                    _state == SystemState::TASK_LAN_PORTS;
    if (pausable && _pausedState == SystemState::IDLE) {
        SystemState other = SystemState::IDLE;
        if (bitcoinDue(start) &&
            (BitcoinWatchModule::needsTls() ? tlsMemoryOk() : ESP.getFreeHeap() >= MIN_HEAP_FOR_SCAN))
            other = SystemState::TASK_CRYPTO_CHECK;
#if FEATURE_BLE_RADAR
        else if (_cbBle && _bleDue && !_bleBlocked && ESP.getFreeHeap() >= MIN_HEAP_FOR_SCAN && _bleDue())
            other = SystemState::TASK_BLE_SCAN;
#endif
        else if (_cbAdvanced && _advancedDue && !_advBlocked && NetManager.isUplinkConnected() &&
                 ESP.getFreeHeap() >= MIN_HEAP_FOR_SCAN && _advancedDue())
            other = SystemState::TASK_ADVANCED_SCAN;
        if (other != SystemState::IDLE) {
            _pausedState     = _state;
            _pausedTaskStart = _taskStartMs;
            _pausedAt        = start;
            if (other == SystemState::TASK_CRYPTO_CHECK) startTask(other, _lastCryptoMs);
            else { _taskStartMs = start; _state = other; }
            return;
        }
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
        case SystemState::TASK_TG_POLL:       return "Guarding";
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
