#include "monitor/router_health.h"
#include <WiFi.h>
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "monitor/ble_radar.h"

extern "C" {
  #include "ping/ping_sock.h"
  #include "lwip/ip_addr.h"
}

SystemConfig* RouterHealthModule::_cfg = nullptr;
void*    RouterHealthModule::_session = nullptr;
unsigned long RouterHealthModule::_lastEvalMs = 0;
uint8_t  RouterHealthModule::_lossPct = 0;
int16_t  RouterHealthModule::_medianMs = -1;
int16_t  RouterHealthModule::_baselineMs = -1;
bool     RouterHealthModule::_trouble = false;
uint8_t  RouterHealthModule::_badEvals = 0;
uint8_t  RouterHealthModule::_goodEvals = 0;
unsigned long RouterHealthModule::_troubleSince = 0;
uint8_t  RouterHealthModule::_worstLoss = 0;
int16_t  RouterHealthModule::_worstMs = 0;
unsigned long RouterHealthModule::_downSince = 0;

// Ring of the last ping results, written by the ping task (-1 = lost)
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static int16_t s_samples[HEALTH_WINDOW];
static uint8_t s_head = 0;
static uint8_t s_filled = 0;
static volatile bool s_hold = false;   // A Bluetooth round is using the radio: pings don't count

static void pushSample(int16_t ms) {
    portENTER_CRITICAL(&s_mux);
    s_samples[s_head] = ms;
    s_head = (s_head + 1) % HEALTH_WINDOW;
    if (s_filled < HEALTH_WINDOW) s_filled++;
    portEXIT_CRITICAL(&s_mux);
}

static void onPingSuccess(esp_ping_handle_t hdl, void* args) {
    if (s_hold) return;
    uint32_t elapsed = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed, sizeof(elapsed));
    pushSample((int16_t)min(elapsed, (uint32_t)30000));
}

static void onPingTimeout(esp_ping_handle_t hdl, void* args) {
    if (s_hold) return;                // Lost while Bluetooth had the antenna: not the router's fault
    pushSample(-1);
}

// ============================================================================
// LIFECYCLE: active only when enabled, Telegram is set up and Wi-Fi is up
// ============================================================================
void RouterHealthModule::loop() {
#if FEATURE_BLE_RADAR
    s_hold = BleRadarModule::isScanning();   // On hold while the radar listens
#endif
    bool enabled = _cfg && _cfg->healthEnabled && TelegramQueue.isConfigured();
    bool uplink  = NetManager.isUplinkConnected();

    // Full outage (Wi-Fi/router gone): pings can't run, so measure how long it lasted
    if (enabled && !uplink && _downSince == 0) {
        _downSince = millis();
    } else if (uplink && _downSince != 0) {
        unsigned long downMs = millis() - _downSince;
        _downSince = 0;
        if (enabled && downMs >= 60000UL) {
            String msg = "Router/Wi-Fi was unreachable for " + String(downMs / 60000UL) + " min";
            ActivityLog.alert("LOAD", msg, LVL_WARN);
            TelegramQueue.enqueue("⚠️ *" + msg + "*\n\nIt's back now. If nobody restarted the router, "
                                  "this can be an outage or someone disturbing your network.", LVL_WARN);
        }
    }

    bool want = enabled && uplink;
    if (want && !_session) start();
    else if (!want && _session) stop();
    if (!_session) return;

    if (millis() - _lastEvalMs < HEALTH_PING_INTERVAL_MS) return;
    _lastEvalMs = millis();
    evaluate();
}

void RouterHealthModule::start() {
    IPAddress gw = WiFi.gatewayIP();
    esp_ping_config_t config = ESP_PING_DEFAULT_CONFIG();
    IP_ADDR4(&config.target_addr, gw[0], gw[1], gw[2], gw[3]);
    config.count       = ESP_PING_COUNT_INFINITE;
    config.interval_ms = HEALTH_PING_INTERVAL_MS;
    config.timeout_ms  = 2000;
    config.data_size   = 32;

    esp_ping_callbacks_t cbs = {};
    cbs.on_ping_success = onPingSuccess;
    cbs.on_ping_timeout = onPingTimeout;

    esp_ping_handle_t hdl = nullptr;
    if (esp_ping_new_session(&config, &cbs, &hdl) != ESP_OK || esp_ping_start(hdl) != ESP_OK) {
        if (hdl) esp_ping_delete_session(hdl);
        ActivityLog.add("LOAD", false, "Could not start the router overload checker");
        return;
    }
    _session = hdl;

    portENTER_CRITICAL(&s_mux);
    s_head = 0;
    s_filled = 0;
    portEXIT_CRITICAL(&s_mux);
    _badEvals = _goodEvals = 0;
    _lastEvalMs = millis();
    ActivityLog.add("LOAD", true, "Router overload checker on: watching your router " + gw.toString());
}

void RouterHealthModule::stop() {
    esp_ping_handle_t hdl = (esp_ping_handle_t)_session;
    esp_ping_stop(hdl);
    esp_ping_delete_session(hdl);
    _session  = nullptr;
    _medianMs = -1;
    _lossPct  = 0;
    if (_cfg && !_cfg->healthEnabled) {
        _trouble = false;
        ActivityLog.add("LOAD", true, "Router overload checker off");
    }
}

// ============================================================================
// EVALUATION (every 5 s on the last minute of pings)
// Trouble = more than half of the pings lost, or latency 6x higher than normal
// (and above 150 ms), for about 15 seconds in a row.
// ============================================================================
void RouterHealthModule::evaluate() {
    int16_t buf[HEALTH_WINDOW];
    uint8_t n;
    portENTER_CRITICAL(&s_mux);
    n = s_filled;
    memcpy(buf, s_samples, sizeof(buf));
    portEXIT_CRITICAL(&s_mux);
    if (n < HEALTH_WINDOW / 2) return;   // Not enough data yet

    // Loss and median latency
    int16_t ok[HEALTH_WINDOW];
    uint8_t okCount = 0, lost = 0;
    for (uint8_t i = 0; i < n; i++) {
        if (buf[i] < 0) lost++;
        else ok[okCount++] = buf[i];
    }
    for (uint8_t i = 1; i < okCount; i++) {          // Tiny insertion sort
        int16_t v = ok[i];
        int8_t j = i - 1;
        while (j >= 0 && ok[j] > v) { ok[j + 1] = ok[j]; j--; }
        ok[j + 1] = v;
    }
    _lossPct  = (uint8_t)((lost * 100U) / n);
    _medianMs = okCount ? ok[okCount / 2] : -1;

    // Learn the normal latency only while things are healthy
    if (!_trouble && _lossPct < 20 && _medianMs >= 0) {
        _baselineMs = (_baselineMs < 0) ? _medianMs : (int16_t)((_baselineMs * 7 + _medianMs) / 8);
    }
    int16_t base = _baselineMs < 0 ? 20 : max<int16_t>(_baselineMs, 5);

    bool bad  = _lossPct >= 50 || (_medianMs > 150 && _medianMs > base * 6);
    bool good = _lossPct < 20 && _medianMs >= 0 && _medianMs < max<int16_t>(100, base * 3);

    if (!_trouble) {
        _badEvals = bad ? _badEvals + 1 : 0;
        if (_badEvals >= 3) {
            _trouble      = true;
            _troubleSince = millis();
            _worstLoss    = _lossPct;
            _worstMs      = _medianMs;
            _goodEvals    = 0;

            String detail = String(_lossPct) + "% of pings lost" +
                            (_medianMs >= 0 ? ", response " + String(_medianMs) + " ms (normally " + String(base) + " ms)" : "");
            ActivityLog.alert("LOAD", "Router overloaded: " + detail, LVL_DANGER);
            TelegramQueue.enqueue("🔴 *Your router is struggling*\n\n" + detail +
                                  ".\n\nThis can be far too much traffic (by mistake or on purpose), an overloaded network or an outage. "
                                  "I'll tell you when it's back to normal.", LVL_DANGER);
        }
    } else {
        if (_lossPct > _worstLoss) _worstLoss = _lossPct;
        if (_medianMs > _worstMs) _worstMs = _medianMs;
        _goodEvals = good ? _goodEvals + 1 : 0;
        if (_goodEvals >= 6) {   // ~30 s of normal behavior
            _trouble = false;
            _badEvals = 0;
            uint32_t mins = (millis() - _troubleSince) / 60000UL;
            String msg = "Router back to normal after " + (mins ? String(mins) + " min" : String("less than a minute")) +
                         " (worst: " + String(_worstLoss) + "% lost" +
                         (_worstMs > 0 ? ", " + String(_worstMs) + " ms" : "") + ")";
            ActivityLog.alert("LOAD", msg, LVL_OK);
            TelegramQueue.enqueue("✅ *" + msg + "*", LVL_OK);
        }
    }
}
