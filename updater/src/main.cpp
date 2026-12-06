// DogC Updater: a small program in the second program slot (ota_1) that installs a new
// DogC from GitHub. DogC itself is too big to keep two copies of it on a 4 MB board, so
// an update goes like this:
//   1. DogC (slot ota_0) downloads this updater into ota_1 (always the latest one),
//      writes "job" in the NVS namespace "dogupd" and restarts into it;
//   2. the updater joins the home Wi-Fi saved by DogC, downloads
//      https://github.com/<UPDATE_REPO>/releases/latest/download/dogc-<BOARD_ID>.bin
//      into ota_0 (the image is checked by ESP-IDF: whole, signed by its hash, right chip)
//      and restarts into the new DogC;
//   3. DogC reads "msg" in "dogupd" and shows how it went.
// If something fails before the old DogC is touched (no Wi-Fi, GitHub not reachable),
// it goes back to the old DogC. Once writing started there is no old DogC any more: it
// tries again every minute, for ever. The web installer can always rescue the board.
// The LED blinks fast while it works. It talks to GitHub only (HTTPS, server checked).
// Copyright 2026 Zapirio. Licensed under the Apache License, Version 2.0.

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include <esp_ota_ops.h>
#include <esp_https_ota.h>
#include <esp_crt_bundle.h>

#ifndef UPDATE_REPO
#define UPDATE_REPO "Zapirio/DogC"
#endif
#ifndef BOARD_ID
#error "BOARD_ID is set in platformio.ini"
#endif
#ifndef WIFI_TX_POWER_LEVEL
#define WIFI_TX_POWER_LEVEL WIFI_POWER_19_5dBm
#endif
#ifndef LED_BUILTIN_PIN
#define LED_BUILTIN_PIN 8
#endif

static const esp_partition_t *mainPart() {
    return esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_OTA_0, nullptr);
}
static bool mainValid() {                      // the old DogC is still whole
    esp_app_desc_t d;
    return esp_ota_get_partition_description(mainPart(), &d) == ESP_OK;
}
static void say(const String &m) {             // what DogC shows after the restart
    Preferences p;
    p.begin("dogupd", false);
    p.putString("msg", m);
    p.remove("job");
    p.end();
    Serial.println("updater: " + m);
}
static void backToDogC(const String &why) {
    say("err:" + why);
    esp_ota_set_boot_partition(mainPart());
    delay(200);
    ESP.restart();
}

static uint32_t ledAt = 0;
static bool ledOn = false;
static void blink() {
    if (millis() - ledAt < 120) return;
    ledAt = millis();
    ledOn = !ledOn;
    digitalWrite(LED_BUILTIN_PIN, ledOn);
}
static void waitBlink(uint32_t ms) {
    for (uint32_t t0 = millis(); millis() - t0 < ms;) { blink(); delay(20); }
}

static bool joinWifi(const String &ssid, const String &pass) {
    if (WiFi.isConnected()) return true;
    WiFi.mode(WIFI_STA);
    WiFi.setTxPower(WIFI_TX_POWER_LEVEL);
    WiFi.begin(ssid.c_str(), pass.c_str());
    for (uint32_t t0 = millis(); millis() - t0 < 45000;) {
        if (WiFi.isConnected()) return true;
        blink(); delay(50);
    }
    WiFi.disconnect();
    return false;
}

// One try. 0 = done, 1 = failed and the old DogC is untouched, 2 = failed after writing.
// ESP-IDF's own HTTPS updater (smaller than Arduino's): it follows GitHub's redirect to
// the file's server, checks both certificates with the framework's bundle, writes the
// image as it arrives and checks it whole (and for this chip) at the end.
static int tryOnce(String &err) {
    String url = String("https://github.com/") + UPDATE_REPO + "/releases/latest/download/dogc-" + BOARD_ID + ".bin";
    esp_http_client_config_t h = {};
    h.url = url.c_str();
    h.crt_bundle_attach = esp_crt_bundle_attach;
    h.timeout_ms = 20000;
    h.buffer_size = 4096;                      // GitHub's answers have long headers (the redirect)
    h.buffer_size_tx = 2048;
    h.keep_alive_enable = true;
    h.user_agent = "DogC-Updater";
    esp_https_ota_config_t o = {};
    o.http_config = &h;
    esp_https_ota_handle_t ota = nullptr;
    esp_err_t e = esp_https_ota_begin(&o, &ota);   // connects and reads the answer: nothing written yet
    if (e != ESP_OK) {
        err = String("GitHub can't be reached or has no DogC for this board (") + esp_err_to_name(e) + ")";
        return 1;
    }
    int size = esp_https_ota_get_image_size(ota);
    if (size < 65536 || size > (int)mainPart()->size) {
        esp_https_ota_abort(ota);
        err = "the file is not a DogC firmware";
        return 1;
    }
    Serial.printf("updater: writing %d bytes\n", size);
    while ((e = esp_https_ota_perform(ota)) == ESP_ERR_HTTPS_OTA_IN_PROGRESS) blink();
    if (e != ESP_OK || !esp_https_ota_is_complete_data_received(ota)) {
        esp_https_ota_abort(ota);
        err = String("the download stopped (") + esp_err_to_name(e) + ")";
        return 2;
    }
    e = esp_https_ota_finish(ota);             // checks the whole image, then boots into it
    if (e != ESP_OK) {
        err = String("the new firmware is not valid (") + esp_err_to_name(e) + ")";
        return 2;
    }
    return 0;
}

void setup() {
    Serial.begin(115200);
    pinMode(LED_BUILTIN_PIN, OUTPUT);
    delay(300);
    Serial.println("\nDogC Updater for " BOARD_ID);

    Preferences p;
    p.begin("dogupd", true);
    bool job = p.getBool("job", false);
    p.end();
    p.begin("watchdog", true);
    String ssid = p.getString("ssid", ""), pass = p.getString("pass", "");
    p.end();

    bool whole = mainValid();
    if (!job && whole) {                       // nothing to do here: back to DogC
        esp_ota_set_boot_partition(mainPart());
        ESP.restart();
    }
    if (!ssid.length()) {
        if (whole) backToDogC("no home Wi-Fi saved");
        for (;;) waitBlink(60000);             // nothing to do without a Wi-Fi: the web installer can help
    }

    for (int tries = 0;; tries++) {
        String err;
        int r;
        if (!joinWifi(ssid, pass)) { err = "the home Wi-Fi \"" + ssid + "\" can't be joined"; r = 1; }
        else r = tryOnce(err);
        if (r == 0) {
            say("ok");
            delay(300);
            ESP.restart();
        }
        Serial.println("updater: " + err);
        if (r == 2) whole = false;
        if (whole && tries >= 2) backToDogC(err);     // three tries, then the old DogC again
        WiFi.disconnect();
        waitBlink(whole ? 10000 : 60000);
    }
}

void loop() {}
