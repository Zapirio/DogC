// The simulations test what the checks find, not their pace: the gate always lets a probe go,
// and the timing is the default one (upnp every hour, risky services once a day).
#include "core/probe_gate.h"
#include "core/timing.h"
namespace ProbeGate { bool ready() { return true; } bool take() { return true; } void touch() {} }
namespace Timing {
uint32_t ms(Id id) { return id == UPNP ? 3600000UL : id == LANP ? 86400000UL : 60000UL; }
uint32_t gapMs(Id) { return 12000UL; }
}
