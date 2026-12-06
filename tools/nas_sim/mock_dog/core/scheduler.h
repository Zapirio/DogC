// Only the task state: the scenarios set it by hand
#pragma once
#include <Arduino.h>

enum class SystemState : uint8_t {
    UNCONFIGURED_SETUP, IDLE, TASK_TELEGRAM, TASK_ARP_SCAN, TASK_PORT_SCAN, TASK_CRYPTO_CHECK,
    TASK_LINK_CHECK, TASK_BLE_SCAN, TASK_ADVANCED_SCAN, COOLDOWN
};

class TaskScheduler {
public:
    SystemState state = SystemState::IDLE;
    SystemState getState() const { return state; }
    String getStateName() const {
        switch (state) {
            case SystemState::TASK_ARP_SCAN:      return "Scanning Network Devices";
            case SystemState::TASK_PORT_SCAN:     return "Checking Router Ports";
            case SystemState::TASK_LINK_CHECK:    return "Checking Links";
            case SystemState::TASK_BLE_SCAN:      return "Scanning Bluetooth";
            case SystemState::TASK_ADVANCED_SCAN: return "Checking Network Integrity";
            default:                              return "Guarding";
        }
    }
};
extern TaskScheduler Scheduler;
