#pragma once
// System › Update: tells when a new DogC is out. DogC asks
// https://github.com/<UPDATE_REPO>/releases/latest/download/version.txt once a day
// (and on "Check now") and says so on the dashboard and on Telegram. Installing it is
// done with the USB cable, from the web installer (installer/, zapirio.github.io/DogC):
// DogC keeps no second program slot, so the files get the room.
#include <Arduino.h>

namespace FwUpdate {
    void loop();                    // the check runs here (blocking, a few seconds)
    void checkSoon();               // "Check now"
    String stateJson();
    String newVersion();            // the newer version on GitHub ("" = none known)
}
