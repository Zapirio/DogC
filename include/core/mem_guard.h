#pragma once
#include <Arduino.h>
#include <esp_heap_caps.h>
#include "config.h"

// A TLS connection allocates two ~16 KB record buffers in one piece each.
// Enough *total* free heap isn't enough: after hours of uptime the heap can be
// fragmented, so we also need one big enough contiguous block, or the handshake fails.
#define MIN_TLS_LARGEST_BLOCK 20000

inline uint32_t largestFreeBlock() {
    return heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
}

inline bool tlsMemoryOk() {
    return ESP.getFreeHeap() >= MIN_HEAP_FOR_TLS && largestFreeBlock() >= MIN_TLS_LARGEST_BLOCK;
}
