#pragma once
// Firmware Update (dashboard › System › Update): a new DogC from GitHub, no cable.
// DogC asks https://github.com/<UPDATE_REPO>/releases/latest/download/version.txt
// once a day (and when asked) and says when a newer version is out. "Install":
// it downloads the DogC Updater of the same release into the second program slot
// and restarts into it; the updater installs the new DogC and restarts into it
// (updater/src/main.cpp). About 2 minutes; settings, lists and logs stay.
#include <Arduino.h>

namespace FwUpdate {
    void begin();
    void loop();                    // the check and the download run here (blocking, a few seconds)
    void checkSoon();               // "Check now"
    bool installSoon(String& err);  // "Install": false + why, if it can't start
    String stateJson();
    String newVersion();            // the newer version on GitHub ("" = none known)
}
