#pragma once
#include <Arduino.h>
// The radar, for the NAS link: Bluetooth on (simBleListening) only during a round
extern bool simBleListening;
struct BleRadarModule {
    static bool isListening() { return simBleListening; }
    static bool isScanning() { return simBleListening; }
};
