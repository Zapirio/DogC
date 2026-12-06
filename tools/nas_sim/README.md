# DogC <-> NAS simulation (on the PC)

Runs the **real** NAS Backup code of both boards against each other, without hardware:

- DogC: `src/core/nas_link.cpp`
- QuasiPC (QuasiOS): `nas_espnow.h` (plus the pieces of `nas_devices.h` it uses, extracted at build time: the devices and the mailbox of Q Automate's commands)

Real crypto (X25519, AES-128-GCM, HMAC, SHA-256 from the system's OpenSSL
libcrypto), one virtual clock, Wi-Fi channels, lost and damaged frames, NAS
restarts. Each scenario runs in its own process, so it starts from a clean board.

```
./build.sh                       # Linux, g++, libcrypto (no OpenSSL headers needed)
./nas_sim                        # all scenarios
./nas_sim -v hotspot             # one scenario, with every log line
./nas_sim -s 42 lossy            # another random seed
SIM_LOSS=0.5 SIM_CORRUPT=0.1 SIM_BIG=1 ./nas_sim lossy   # harder radio, 20 KB list
SIM_CMD=1 ./nas_sim              # every scenario with Commands from QuasiPC on
NAS_SRC=/path/to/QuasiOS/src ./build.sh                  # QuasiOS elsewhere
```

The air also acknowledges frames the way a Wi-Fi chip does (even when the
receiver's ESP-NOW is off), so the NAS's presence watcher (ESP-NOW ping, HTTP
backup) is tested too: scenarios `presence` and `presencehttp`.

What it can't tell: real radio range and timing, channel behaviour of the ESP32
Wi-Fi driver, RAM use on the chip. Those still need the two boards.

Files: `mock/` stands in for Arduino/ESP-IDF (String, FS, ESP-NOW, Wi-Fi, mbedTLS
calls), `mock_dog/` for the DogC modules nas_link.cpp talks to, `nas_side.cpp`
for the NAS kernel, `sim.cpp` for the air, the clock and the scenarios.
