// DogC: the REAL src/core/nas_link.cpp, compiled with the stand-ins of mock/ and mock_dog/.
// Built with -DSIM_DOG, so its radio and Wi-Fi are dog_esp_now_send, dog_WiFi...
#include "../../src/core/nas_link.cpp"

StorageManager Storage;
TaskScheduler Scheduler;
TelegramQueueManager TelegramQueue;
ActivityLogManager ActivityLog;

// nas_commands.cpp is not built here: what DogC "does" is recorded for the scenarios.
#include <vector>
#include <string>
std::vector<std::string> simDogRan;
namespace NasLink {
void commandsBegin(SystemConfig*) {}
uint8_t runCommand(uint8_t kind, const String& name, const String& text, String& reply) {
    simDogRan.push_back(std::string(kind == nlp::K_ASK ? "ask " : "cmd ") + name.s + (text.s.size() ? " " + text.s : ""));
    if (kind == nlp::K_CMD && name == "ping") { reply = "pong"; return nlp::RES_OK; }
    if (kind == nlp::K_CMD && name == "fail") { reply = "the check is off"; return nlp::RES_FAIL; }
    if (kind == nlp::K_ASK && name == "temp") { reply = "21"; return nlp::RES_OK; }
    reply = "DogC doesn't know \"" + name + "\"";
    return nlp::RES_UNKNOWN;
}
}
