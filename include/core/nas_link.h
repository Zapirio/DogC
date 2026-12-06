#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

// NAS Backup (optional, off by default): saves DogC's logs and lists on a
// QuasiPC (the micro NAS running QuasiOS, its ESP Server) over ESP-NOW.
// No router setup, no IP addresses, no TLS. "NAS" below means QuasiPC.
//
//  - Pairing: once, with the 6-digit PIN shown by the NAS. If the NAS isn't on
//    DogC's Wi-Fi channel (NAS on its own hotspot) DogC leaves the
//    Wi-Fi for ~3 s and looks for it on every channel; the NAS then moves its
//    hotspot to DogC's channel, so later transfers need no searching.
//  - Logs: every activity entry, alert and Telegram message becomes one line of
//    the daily log on the NAS. Lines are collected in a 1 KB RAM buffer, then
//    moved to a small queue in flash (/nas_q.txt, oldest dropped past ~24 KB),
//    so they survive NAS outages and reboots.
//  - Lists: whitelist, links, Bitcoin addresses and Bluetooth devices are copied
//    once a day (or on request), only the files that changed. They can be read
//    back from the NAS (restore). Right after pairing, if the NAS already keeps
//    lists for this name, nothing is overwritten until the user chooses.
//  - Permissions: the NAS owner decides if DogC may save ("Send"). Without
//    it DogC keeps everything here and asks again every 30 min.
//  - RAM: nothing while off. While on: the 1 KB buffer; ESP-NOW is started only
//    while something is being sent and stopped right after.
//  - Removed on the NAS: the NAS answers UNPAIRED, DogC shows "pair it again"
//    (not "not reachable") and asks again every 30 min. The key is kept.
//  - Presence: the NAS pings DogC now and then (PING frame) to show it online;
//    DogC's Wi-Fi chip acknowledges it by itself, DogC does nothing.
//  - Commands from QuasiPC (a second switch, off by default): QuasiPC's Q Automate
//    can send DogC a command (start a check, write a note) or ask it a value (status,
//    devices, router...): nas_commands.cpp. DogC fetches them itself (POLL): every
//    5 min when nothing else went to the NAS, and at once when an answer of the NAS
//    says something waits (or its MAIL nudge arrives while ESP-NOW is up). Needs the
//    Commands permission on QuasiPC too. Off: nothing changes, no extra radio time.
//  - Protocol and encryption: core/nas_link_proto.h (shared with QuasiOS).
namespace NasLink {
    void begin(SystemConfig* cfg);
    void loop();

    // Adds one log line. kind: 'A' activity/alert, 'T' Telegram message, 'E' event.
    // Safe from any task; does nothing when the feature is off or not paired.
    void capture(char kind, uint8_t level, const char* src, const char* msg);

    // Dashboard
    void setEnabled(bool on);
    bool startPairing(const String& pin, String& err);   // Runs in the background
    void unpair();
    void backupNow();
    // Reads the lists back from the NAS (after a factory reset, or on a new
    // board), then restarts DogC so every module loads them.
    bool restoreNow(String& err);
    // Right after pairing, when the NAS already keeps lists for this name: keep
    // this DogC's lists instead (they replace the NAS copy).
    void keepLocal();
    void appendJson(String& out);    // ,"nasOn":...  for /api/status

    // Commands and questions from QuasiPC (off by default)
    void setCommands(bool on);
    // DogC's CPU / RAM / flash on QuasiPC's screen (Remote Stats), every 15 s (off by default)
    void setStats(bool on);
    // nas_commands.cpp: does what QuasiPC asks. kind nlp::K_CMD / K_ASK; returns
    // nlp::RES_OK / RES_FAIL / RES_UNKNOWN, `reply` = what to tell QuasiPC.
    void commandsBegin(SystemConfig* cfg);
    uint8_t runCommand(uint8_t kind, const String& name, const String& text, String& reply);

    // True while DogC has left the Wi-Fi to look for the NAS (and while it
    // reconnects afterwards): the network manager must leave the Wi-Fi alone.
    bool radioBusy();

    // Sends one 🔴 line to the NAS right now, before the lines waiting in the queue,
    // trying for at most `ms` (blocking): used just before a factory reset erases
    // everything. True once the NAS wrote it; false when off, unpaired or no answer.
    bool sendNow(const String& msg, uint32_t ms);
}
