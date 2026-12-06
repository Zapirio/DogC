#pragma once
#include <Arduino.h>
extern bool simDogClock;            // DogC has the time from the internet
class TelegramQueueManager {
public:
    static bool clockSynced() { return simDogClock; }
    time_t localNow() const { return simDogClock ? time(nullptr) : 0; }
};
extern TelegramQueueManager TelegramQueue;
