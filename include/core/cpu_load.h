#pragma once
#include <Arduino.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

// CPU load from the FreeRTOS idle-task run time (the core keeps these counters
// anyway): busy % = 100 - time spent idle. Sampled every 2 s, averaged on all cores.
class CpuLoad {
public:
    static void sample() {
        uint64_t now = esp_timer_get_time();
        if (_lastUs && now - _lastUs < 2000000ULL) return;
        uint32_t idle = 0;
        for (BaseType_t c = 0; c < portNUM_PROCESSORS; c++) idle += (uint32_t)ulTaskGetIdleRunTimeCounterForCore(c);
        if (_lastUs) {
            uint32_t span = (uint32_t)(now - _lastUs) * portNUM_PROCESSORS;
            uint32_t idleD = idle - _lastIdle;            // Counters wrap: unsigned difference
            int pct = span ? 100 - (int)((uint64_t)idleD * 100 / span) : -1;
            _pct = pct < 0 ? 0 : pct > 100 ? 100 : pct;
        }
        _lastUs = now;
        _lastIdle = idle;
    }
    static int percent() { return _pct; }   // -1 until the first two samples

private:
    static inline uint64_t _lastUs = 0;
    static inline uint32_t _lastIdle = 0;
    static inline int _pct = -1;
};
