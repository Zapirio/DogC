#include "core/network_manager.h"
#include "core/timing.h"
#include "core/probe_gate.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"
#include "core/nas_link.h"
#include <mdns.h>

DogNetworkManager NetManager;

#define RESCUE_AFTER_MS   120000UL   // No home Wi-Fi this long: the DogC-Setup hotspot comes back
#define RESCUE_OFF_MS      30000UL   // Home Wi-Fi back this long: the hotspot goes away
#define RESCUE_HOME_SSID   "DogC-Rescue"

void DogNetworkManager::begin(const SystemConfig& cfg) {
    _cfg = &cfg;
    // What the Wi-Fi does, on the serial log (once per change: the retries repeat the same reason)
    WiFi.onEvent([this](WiFiEvent_t e, WiFiEventInfo_t info) {
        switch (e) {
            case ARDUINO_EVENT_WIFI_STA_DISCONNECTED: {
                uint8_t r = info.wifi_sta_disconnected.reason;
                if (r != _reason) Serial.printf("[NET] Wi-Fi: not connected, reason %u (RSSI %d)\n", r, info.wifi_sta_disconnected.rssi);
                _reason = r;
                _assocAt = 0;
                _lastFailAt = millis() | 1;
                break;
            }
            case ARDUINO_EVENT_WIFI_STA_CONNECTED:
                _assocAt = millis() | 1;
                Serial.printf("[NET] Wi-Fi: joined (channel %u), waiting for an address...\n", info.wifi_sta_connected.channel);
                break;
            case ARDUINO_EVENT_WIFI_STA_GOT_IP:
                _reason = 0;
                Serial.printf("[NET] Wi-Fi: address %s, mask %s, gateway %s\n", IPAddress(info.got_ip.ip_info.ip.addr).toString().c_str(),
                              IPAddress(info.got_ip.ip_info.netmask.addr).toString().c_str(), IPAddress(info.got_ip.ip_info.gw.addr).toString().c_str());
                break;
            case ARDUINO_EVENT_WIFI_AP_STACONNECTED:
                Serial.println(F("[NET] Hotspot: a phone joined"));
                break;
            case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
                Serial.println(F("[NET] Hotspot: a phone left"));
                break;
            case ARDUINO_EVENT_WIFI_STA_LOST_IP:
                Serial.println(F("[NET] Wi-Fi: address lost"));
                break;
            default: break;
        }
    });
    WiFi.persistent(false);
    WiFi.setSleep(false);
    // The name the router shows for DogC (DHCP): read by the Wi-Fi library only when the
    // Wi-Fi is switched on, so before WiFi.mode() (after it, the router saw "esp32c3-8EB4C8")
    WiFi.setHostname(dhcpNameFor(cfg.dogName).c_str());

    if (!cfg.isConfigured) {
        // Primo avvio: AP temporaneo puro con Captive Portal
        WiFi.mode(WIFI_AP);
        WiFi.setTxPower(WIFI_TX_POWER_LEVEL);
        startAccessPoint(FACTORY_AP_SSID, FACTORY_AP_PASS, true);
        _hasUplink = false;
    } else {
        // Modalità operativa: SOLO Client Wi-Fi (STA) nella rete locale, zero hotspot!
        WiFi.softAPdisconnect(true);
        WiFi.mode(WIFI_STA);
        WiFi.setTxPower(WIFI_TX_POWER_LEVEL);
        _captiveActive = false;

        _mdnsName = hostNameFor(cfg.dogName);

        if (cfg.wifiSsid.length() > 0) {
            _targetSsid = cfg.wifiSsid;
            _targetPass = cfg.wifiPass;
            _hasUplink = true;
            _downSince = millis() | 1;
            _wifiOk = Storage.loadUInt("wifi_ok", 0) == 1;
            // DogC paces the tries itself (loop): the driver's own retry starts again at once
            // after every failure, every 1-3 s for ever, and routers that guard against that
            // stop answering the device for a while, even from one metre away
            WiFi.setAutoReconnect(false);
            connectUplink(_targetSsid, _targetPass);
        }

        setupMDNS();
    }
}

void DogNetworkManager::startAccessPoint(const String& ssid, const String& pass, bool enableCaptive) {
    WiFi.softAP(ssid.c_str(), pass.c_str(), 1);
    delay(200);

    IPAddress apIP = WiFi.softAPIP();
    Serial.printf("[NET] Setup AP Active -> SSID: '%s' | IP: %s\n", ssid.c_str(), apIP.toString().c_str());

    if (enableCaptive) {
        _dnsServer.setErrorReplyCode(DNSReplyCode::NoError);
        _dnsServer.start(53, "*", apIP);
        _captiveActive = true;
    }
}

void DogNetworkManager::connectUplink(const String& ssid, const String& pass) {
    Serial.printf("[NET] Connecting to local Wi-Fi '%s'...\n", ssid.c_str());
    WiFi.begin(ssid.c_str(), pass.c_str());

    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 15000UL) {
        delay(250);
    }

    if (WiFi.status() == WL_CONNECTED) {
        Serial.printf("[NET] Connected! Local IP: %s | URL: http://dogc.local\n",
                      WiFi.localIP().toString().c_str());
        // mDNS is started once by begin() right after this call
    } else {
        Serial.println(F("[NET] Connection pending (will retry in background)..."));
    }
}


// "DogC Home" -> "dogc-home": letters, digits and '-' only (DNS rules), max 32
String DogNetworkManager::hostNameFor(const String& dogName) {
    String h;
    for (unsigned int i = 0; i < dogName.length() && h.length() < 32; i++) {
        char c = tolower((unsigned char)dogName[i]);
        if (isalnum((unsigned char)c)) h += c;
        else if (h.length() && h[h.length() - 1] != '-') h += '-';
    }
    while (h.length() && h[h.length() - 1] == '-') h.remove(h.length() - 1);
    return h.length() ? h : String(MDNS_HOSTNAME);
}

// The name for the router's device list: the dog's name as written ("DogC", "Fido-2"),
// only letters, digits and dashes (what DHCP names allow)
String DogNetworkManager::dhcpNameFor(const String& dogName) {
    String h;
    for (unsigned int i = 0; i < dogName.length() && h.length() < 32; i++) {
        char c = dogName[i];
        if (isalnum((unsigned char)c)) h += c;
        else if (h.length() && h[h.length() - 1] != '-') h += '-';
    }
    while (h.length() && h[h.length() - 1] == '-') h.remove(h.length() - 1);
    return h.length() ? h : String("DogC");
}

void DogNetworkManager::setupMDNS() {
    if (MDNS.begin(_mdnsName.c_str())) {
        MDNS.addService("http", "tcp", 80);
        Serial.printf("[NET] mDNS active: http://%s.local (and http://%s.local)\n", _mdnsName.c_str(), MDNS_HOSTNAME);
    } else {
        Serial.println(F("[NET] mDNS setup failed"));
    }
    _aliasIp = 0;
    refreshAlias();
}

void DogNetworkManager::applyName(const String& dogName) {
    String h = hostNameFor(dogName);
    String dn = dhcpNameFor(dogName);
    WiFi.setHostname(dn.c_str());
    WiFi.STA.setHostname(dn.c_str());         // The router sees it when DogC renews its address
    if (h == _mdnsName) return;
    if (_aliasIp && h == MDNS_HOSTNAME) { mdns_delegate_hostname_remove(MDNS_HOSTNAME); _aliasIp = 0; }
    _mdnsName = h;
    if (mdns_hostname_set(h.c_str()) == ESP_OK) Serial.printf("[NET] Dashboard now at http://%s.local\n", h.c_str());
    refreshAlias();
}

// dogc.local keeps working (Telegram messages and habits use it): an mDNS
// alias that points to DogC's own address, updated when the address changes
void DogNetworkManager::refreshAlias() {
    if (_mdnsName == MDNS_HOSTNAME || !isUplinkConnected()) return;
    uint32_t ip = (uint32_t)WiFi.localIP();
    if (!ip || ip == _aliasIp) return;
    mdns_ip_addr_t a = {};
    a.addr.type = ESP_IPADDR_TYPE_V4;
    a.addr.u_addr.ip4.addr = ip;
    a.next = nullptr;
    esp_err_t e = _aliasIp ? mdns_delegate_hostname_set_address(MDNS_HOSTNAME, &a)
                           : mdns_delegate_hostname_add(MDNS_HOSTNAME, &a);
    if (e == ESP_OK) _aliasIp = ip;
}

void DogNetworkManager::loop() {
    if (_captiveActive) {
        _dnsServer.processNextRequest();
    }

    // NAS Backup is looking for the NAS on other channels (a few seconds): hands off the Wi-Fi
    if (NasLink::radioBusy()) return;

    if (_hasUplink) {
        bool connected = (WiFi.status() == WL_CONNECTED);
        if (connected != _wasConnected) {
            _wasConnected = connected;
            ActivityLog.add("WIFI", connected,
                            connected ? "Connected to " + _targetSsid + " (" + WiFi.localIP().toString() + ")"
                                      : String("Wi-Fi connection lost, reconnecting..."));
        }
    }

    if (_hasUplink && millis() - _lastAliasCheck > 5000UL) {   // New address after a reconnection?
        _lastAliasCheck = millis();
        refreshAlias();
    }

    if (_hasUplink) {
        unsigned long now = millis();
        if (WiFi.status() == WL_CONNECTED) {
            _downSince = 0;
            _failStreak = 0;
            _nextTryAt = 0;
            if (!_upSince) _upSince = now | 1;
            if (!_wifiOk) { _wifiOk = true; Storage.saveUInt("wifi_ok", 1); }   // This password works
            // The hotspot goes 30 s after the Wi-Fi works; a phone still on it (many stay on a
            // network they joined) keeps it at most 3 minutes, to see that it worked
            // With the internet check on, the check decides (the Wi-Fi alone may be cut off)
            if (Timing::get(Timing::NET)) checkInternet(now);
            else if (_netDown || _gwDown) { _netDown = _gwDown = false; _netFails = 0; }   // Check turned off
            else if (_rescue && now - _upSince >= RESCUE_OFF_MS &&
                (WiFi.softAPgetStationNum() == 0 || now - _upSince >= 180000UL)) stopRescue();
        } else {
            _upSince = 0;
            _netNextAt = 0;
            _netFails = 0;
            _netOkSince = 0;
            if (!_downSince) _downSince = now | 1;
            if (!_rescue && now - _downSince >= RESCUE_AFTER_MS) startRescue();

            // A phone on the rescue hotspot: no tries of the home Wi-Fi at all. Each try (the
            // driver makes one every few seconds by itself) sends the radio around all the
            // channels, and the hotspot with it: the phone kept losing DogC's page.
            uint8_t phones = _rescue ? WiFi.softAPgetStationNum() : 0;
            if (phones != _apPhones) {
                _apPhones = phones;
                if (phones && !_staPaused) {
                    _staPaused = true;
                    WiFi.disconnect();
                    Serial.println(F("[NET] A phone is on the hotspot: home Wi-Fi tries paused"));
                } else if (!phones && _staPaused) {
                    _staPaused = false;
                    _nextTryAt = 0;
                    _lastFailAt = 0;
                    Serial.println(F("[NET] No phone on the hotspot: home Wi-Fi tries again"));
                }
            }
            if (_staPaused) return;
            // Joined the router and waiting for its address (DHCP, slow with a weak signal):
            // leave it alone. Restarting here threw away every join before the address came,
            // forever. Only an address that doesn't come in 60 s means something is stuck.
            uint32_t assoc = _assocAt;
            if (assoc) {
                if (now - assoc > 60000UL && now - _lastReconnectAttempt > 60000UL) {
                    _lastReconnectAttempt = now;
                    Serial.println(F("[NET] Joined but no address for 60 s: joining again..."));
                    WiFi.disconnect();
                    delay(100);
                    WiFi.begin(_targetSsid.c_str(), _targetPass.c_str());
                }
            } else if (now - _lastFailAt > 1500UL && (int32_t)(now - _nextTryAt) >= 0) {
                // Not joined, and the last try is over: the next one, after a wait that grows
                // with the failures (10, 20, 40, 80 s, then every 2 minutes). Never a burst:
                // routers ignore for a while a device that keeps knocking. Each try also moves
                // the radio around the channels (the hotspot's phones drop for a moment).
                uint32_t wait = 10000UL << min<uint8_t>(_failStreak, 4);
                if (wait > 120000UL) wait = 120000UL;
                if (_failStreak < 255) _failStreak++;
                _nextTryAt = now + wait;
                _lastReconnectAttempt = now;
                Serial.printf("[NET] Trying the Wi-Fi again (try %u, next in %lu s)\n", _failStreak, wait / 1000);
                WiFi.disconnect();          // A try stuck with no answer: stop it first ("sta is connecting")
                delay(100);
                WiFi.begin(_targetSsid.c_str(), _targetPass.c_str());
            }
        }
    }
}

// ============================================================================
// INTERNET AND ROUTER CHECK (rescue hotspot)
// Every few minutes (System, 5 by default) DogC tries to open a connection to two big
// public servers (Cloudflare and Google DNS, port 443/53): one answer is enough. With the
// internet there, it also knocks on the router (its web page, or its DNS): a router can
// cut a device off the home network and still let it reach the internet (seen on an Arris),
// then the dashboard can't be opened. The router is only asked when it answered DogC at
// least once on this network: some routers never answer, that's not a block.
// No answer: again after 10 s; still none = the hotspot comes on (and for the router, a
// Telegram alert: it still works). The checks go on at the same pace; the first one that
// works turns the hotspot off (a phone still on it keeps it at most 3 more minutes).
// ============================================================================
bool DogNetworkManager::internetOk() {
    static const uint8_t HOSTS[][4] = {{1, 1, 1, 1}, {8, 8, 8, 8}};
    static const uint16_t PORTS[]   = {443, 53};
    for (uint8_t i = 0; i < 2; i++) {
        WiFiClient c;
        bool ok = c.connect(IPAddress(HOSTS[i][0], HOSTS[i][1], HOSTS[i][2], HOSTS[i][3]), PORTS[i], 3000);
        c.stop();
        if (ok) return true;
    }
    return false;
}

// true: the router answered, or it isn't known to answer (nothing to say)
bool DogNetworkManager::routerOk() {
    IPAddress gw = WiFi.gatewayIP();
    if ((uint32_t)gw == 0) return true;
    static const uint16_t PORTS[] = {80, 443, 53};
    bool ok = false;
    for (uint8_t i = 0; i < 3 && !ok; i++) {
        WiFiClient c;
        ok = c.connect(gw, PORTS[i], 1500);
        c.stop();
    }
    ProbeGate::touch();                                   // The other checks keep their distance
    if (ok) {
        if (Storage.loadUInt("gw_seen", 0) != (uint32_t)gw) Storage.saveUInt("gw_seen", (uint32_t)gw);
        return true;
    }
    return Storage.loadUInt("gw_seen", 0) != (uint32_t)gw;   // Never answered here: not a block
}

void DogNetworkManager::checkInternet(unsigned long now) {
    uint32_t every = Timing::ms(Timing::NET);
    if (now - _upSince < 20000UL) return;                 // Just joined: let the address settle
    if (!_netNextAt) _netNextAt = (_rescue ? now : now + every) | 1;   // Hotspot on: check at once
    if ((int32_t)(now - _netNextAt) < 0) return;

    bool net = internetOk();
    bool gw  = net ? routerOk() : true;                   // No internet: that's the problem to show
    if (net && gw) {
        if (_netFails >= 2) Serial.println(F("[NET] Internet/router check: all fine again"));
        if (_gwDown) {
            ActivityLog.alert("WIFI", "The router answers DogC again", LVL_OK);
            TelegramQueue.enqueue("✅ *Your router answers DogC again*\n\nDogC is back on your home network.", LVL_OK);
        }
        _netFails = 0;
        _netDown = false;
        _gwDown = false;
        _netNextAt = (now + every) | 1;
        if (_rescue) {
            if (!_netOkSince) _netOkSince = now | 1;
            // A phone still on the hotspot keeps it a little (at most 3 min): look again in 30 s
            if (WiFi.softAPgetStationNum() == 0 || now - _netOkSince >= 180000UL) { stopRescue(); _netOkSince = 0; }
            else _netNextAt = (now + 30000UL) | 1;
        }
        return;
    }
    _netOkSince = 0;
    if (++_netFails < 2) {                                // Once could be a hiccup: again in 10 s
        Serial.println(net ? F("[NET] Router check: no answer, again in 10 s") : F("[NET] Internet check: no answer, again in 10 s"));
        _netNextAt = (now + 10000UL) | 1;
        return;
    }
    _netNextAt = (now + every) | 1;
    if (_netFails == 2) Serial.println(net ? F("[NET] Router check: the router doesn't answer DogC") : F("[NET] Internet check: no internet"));
    if (_netFails < 255) _netFails++;
    if (!net && !_netDown) {
        _netDown = true;
        ActivityLog.add("WIFI", false, "No internet on " + _targetSsid + (_rescue ? "" : ": hotspot on"));
    }
    if (net) _netDown = false;
    if (!gw && !_gwDown) {
        _gwDown = true;
        ActivityLog.alert("WIFI", "The router doesn't answer DogC: cut off the home network?", LVL_WARN);
        TelegramQueue.enqueue("⚠️ *Your router doesn't answer DogC*\n\n"
            "DogC still reaches the internet, but not your router: the router may have cut it off "
            "the home network (some do with devices they think are scanning), and the dashboard can't "
            "be opened from home.\n\nLook in the router's page for blocked devices or access control, "
            "or restart the router. Meanwhile DogC's hotspot *" + (_wifiOk && _targetPass.length() >= 8 ? String(RESCUE_HOME_SSID) : String(FACTORY_AP_SSID)) +
            "* is on: join it to open the dashboard.", LVL_WARN);
    }
    if (!_rescue) startRescue();
    _rescueForNet = true;
}

// Before a planned restart: tells the router DogC is leaving (a deauth), so it doesn't
// keep a stale entry for DogC and ignore it for a while when it comes back
void DogNetworkManager::leaveForRestart() {
    if (WiFi.status() == WL_CONNECTED || WiFi.isConnected()) {
        WiFi.disconnect(false, false);
        delay(300);
    }
}

void DogNetworkManager::startRescue() {
    if (!_cfg) return;
    bool online = WiFi.status() == WL_CONNECTED;   // On the Wi-Fi, but no internet (checkInternet)
    if (online) Serial.println(F("[NET] No internet or no router: rescue hotspot on"));
    else Serial.printf("[NET] No Wi-Fi '%s' for %lu s: rescue hotspot on\n", _targetSsid.c_str(), RESCUE_AFTER_MS / 1000);
    WiFi.mode(WIFI_AP_STA);
    _rescueHome = _wifiOk && _targetPass.length() >= 8;
    _rescueSsid = _rescueHome ? RESCUE_HOME_SSID : FACTORY_AP_SSID;
    startAccessPoint(_rescueSsid, _rescueHome ? _targetPass : String(FACTORY_AP_PASS), true);
    _rescue = true;
    if (online) return;                              // (logged by checkInternet)
    String why = whyNot();
    Serial.printf("[NET] Why: %s (reason %u)\n", why.c_str(), _reason);
    ActivityLog.add("WIFI", false, "Can't reach " + _targetSsid + ": hotspot " + _rescueSsid + " on");   // (80 characters at most)
}

void DogNetworkManager::hotspotFor(uint32_t ms) {
    _holdUntil = (millis() + ms) | 1;
    if (_rescue) return;
    Serial.printf("[NET] Hotspot asked for (%lu min)\n", (unsigned long)(ms / 60000UL));
    WiFi.mode(WIFI_AP_STA);
    _rescueHome = _wifiOk && _targetPass.length() >= 8;
    _rescueSsid = _rescueHome ? RESCUE_HOME_SSID : FACTORY_AP_SSID;
    startAccessPoint(_rescueSsid, _rescueHome ? _targetPass : String(FACTORY_AP_PASS), true);
    _rescue = true;
    ActivityLog.add("WIFI", true, "Hotspot " + _rescueSsid + " on, asked on Telegram");
}

bool DogNetworkManager::hotspotHeld() const {
    if (!_holdUntil) return false;
    long left = (long)(_holdUntil - millis());
    if (left > 0) return true;
    return _rescue && WiFi.softAPgetStationNum() > 0 && left > -1800000L;   // A phone on it: up to 30 min more
}

uint32_t DogNetworkManager::hotspotLeftSec() const {
    long left = (long)(_holdUntil - millis());
    return _holdUntil && left > 0 ? (uint32_t)left / 1000UL : 0;
}

void DogNetworkManager::hotspotOff() {
    _holdUntil = 0;
    if (_rescue && WiFi.status() == WL_CONNECTED && !_netDown && !_gwDown) stopRescue();
}

void DogNetworkManager::stopRescue() {
    if (hotspotHeld()) return;                       // Asked for on Telegram: kept until its time is up
    _holdUntil = 0;
    Serial.println(_rescueForNet ? F("[NET] Connection back: rescue hotspot off") : F("[NET] Wi-Fi back: rescue hotspot off"));
    _dnsServer.stop();
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
    _captiveActive = false;
    _rescue = false;
    ActivityLog.add("WIFI", true, (_rescueForNet ? String("Connection back") : "Wi-Fi " + _targetSsid + " back") + ", hotspot " + _rescueSsid + " off");
    _rescueForNet = false;
}

String DogNetworkManager::whyNot() const {
    switch (_reason) {
        case 0:   return "";
        case WIFI_REASON_NO_AP_FOUND:              return "it doesn't find it (too far, switched off, or renamed)";
        case WIFI_REASON_AUTH_FAIL:
        case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
        case WIFI_REASON_HANDSHAKE_TIMEOUT:
        case WIFI_REASON_802_1X_AUTH_FAILED:       return "the password is refused (changed?), or the signal is too weak";
        case WIFI_REASON_AUTH_EXPIRE:
        case WIFI_REASON_ASSOC_EXPIRE:             return "the router doesn't answer it (too far, or the router is blocking DogC for a while)";
        case WIFI_REASON_ASSOC_FAIL:
        case WIFI_REASON_BEACON_TIMEOUT:           return "the signal is too weak";
        default:                                   return "the router refuses it (code " + String(_reason) + ")";
    }
}

// A phone on DogC's own hotspot (not on the home Wi-Fi)
bool DogNetworkManager::fromHotspot(IPAddress ip) const {
    if (!_captiveActive) return false;
    IPAddress ap = WiFi.softAPIP();
    return ip[0] == ap[0] && ip[1] == ap[1] && ip[2] == ap[2];
}

bool DogNetworkManager::isUplinkConnected() {
    return (WiFi.status() == WL_CONNECTED);
}

String DogNetworkManager::getLocalIP() {
    return isUplinkConnected() ? WiFi.localIP().toString() : "0.0.0.0";
}

String DogNetworkManager::getApIP() {
    return _captiveActive ? WiFi.softAPIP().toString() : "Disabled";
}
