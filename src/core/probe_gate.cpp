#include "core/probe_gate.h"
#include "core/nas_link.h"

namespace ProbeGate {

static uint32_t s_next = 0;
static bool     s_used = false;

bool ready() {
#if FEATURE_NAS_LINK
    if (NasLink::radioBusy()) return false;
#endif
    return !s_used || (int32_t)(millis() - s_next) >= 0;
}

void touch() {
    s_next = millis() + PROBE_GAP_MS;
    s_used = true;
}

bool take() {
    if (!ready()) return false;
    s_next = millis() + PROBE_GAP_MS;
    s_used = true;
    return true;
}

}
