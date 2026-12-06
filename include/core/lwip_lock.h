#pragma once
#include <Arduino.h>

// RAII lock for the lwIP core. With CONFIG_LWIP_TCPIP_CORE_LOCKING +
// CHECK_THREAD_SAFETY (Arduino-ESP32 3.x), calling raw lwIP APIs (etharp_*, ...)
// from the Arduino task without this lock triggers an assert and reboots.
extern "C" {
  #include "lwip/tcpip.h"
#ifdef CONFIG_LWIP_TCPIP_CORE_LOCKING
  #include "lwip/priv/tcpip_priv.h"
#endif
}

struct TcpipCoreLock {
    bool locked = false;
    TcpipCoreLock() {
#ifdef CONFIG_LWIP_TCPIP_CORE_LOCKING
        if (!sys_thread_tcpip(LWIP_CORE_LOCK_QUERY_HOLDER)) {
            LOCK_TCPIP_CORE();
            locked = true;
        }
#endif
    }
    ~TcpipCoreLock() {
#ifdef CONFIG_LWIP_TCPIP_CORE_LOCKING
        if (locked) UNLOCK_TCPIP_CORE();
#endif
    }
};
