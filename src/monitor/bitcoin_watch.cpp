#include "monitor/bitcoin_watch.h"
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include "core/network_manager.h"
#include "core/telegram_queue.h"
#include "core/activity_log.h"

SystemConfig*   BitcoinWatchModule::_cfg = nullptr;
BtcWalletStatus BitcoinWatchModule::_status[MAX_BTC_WALLETS];
uint8_t BitcoinWatchModule::_count = 0;
bool    BitcoinWatchModule::_running = false;
uint8_t BitcoinWatchModule::_idx = 0;
uint8_t BitcoinWatchModule::_passErrors = 0;
uint8_t BitcoinWatchModule::_failPasses = 0;
bool    BitcoinWatchModule::_failAlerted = false;
bool    BitcoinWatchModule::_certAlerted = false;

// ============================================================================
// HELPERS
// ============================================================================
unsigned long BitcoinWatchModule::getIntervalMs() {
    if (_failPasses >= 3) return 120000UL;   // Server unreachable: check less often until it answers
    return (_cfg && _cfg->btcPublicApi) ? INTERVAL_CRYPTO_MS : INTERVAL_BTC_LOCAL_MS;
}

bool BitcoinWatchModule::needsTls() {
    return getBaseUrl().startsWith("https://");
}

String BitcoinWatchModule::getBaseUrl() {
    if (_cfg == nullptr) return "";
    if (_cfg->btcPublicApi) return BTC_PUBLIC_API_URL;
    String base = _cfg->btcNodeUrl;
    base.trim();
    while (base.endsWith("/")) base.remove(base.length() - 1);
    return base;
}

bool BitcoinWatchModule::parseLine(const String& line, String& addr, String& label, int64_t& lastSats) {
    int s1 = line.indexOf('|');
    if (s1 < 0) return false;
    int s2 = line.indexOf('|', s1 + 1);
    addr  = line.substring(0, s1);
    label = s2 > 0 ? line.substring(s1 + 1, s2) : line.substring(s1 + 1);
    lastSats = -1;
    if (s2 > 0) {
        String v = line.substring(s2 + 1);
        v.trim();
        if (v.length() && v != "-1") lastSats = strtoll(v.c_str(), nullptr, 10);
    }
    addr.trim();
    label.trim();
    if (label.length() == 0) label = addr.substring(0, 10) + "...";
    return addr.length() > 0;
}

// Basic sanity check: legacy (1...), P2SH (3...) and bech32/taproot (bc1...) mainnet addresses
bool BitcoinWatchModule::isValidAddress(const String& addr) {
    if (addr.length() < 26 || addr.length() > 62) return false;
    bool bech32 = addr.startsWith("bc1") || addr.startsWith("BC1");
    if (!bech32 && addr[0] != '1' && addr[0] != '3') return false;
    for (unsigned int i = 0; i < addr.length(); i++) {
        if (!isalnum((unsigned char)addr[i])) return false;
    }
    return true;
}

// 123456789 sats -> "1.23456789" (no 64-bit printf needed)
String BitcoinWatchModule::formatBtc(int64_t sats) {
    if (sats < 0) sats = -sats;
    uint32_t whole = (uint32_t)(sats / 100000000LL);
    uint32_t frac  = (uint32_t)(sats % 100000000LL);
    char buf[24];
    snprintf(buf, sizeof(buf), "%lu.%08lu", (unsigned long)whole, (unsigned long)frac);
    return String(buf);
}

static bool readInt64After(const String& json, int from, const char* key, int64_t& out) {
    int k = json.indexOf(key, from);
    if (k < 0) return false;
    k += strlen(key);
    while (k < (int)json.length() && (json[k] == ':' || json[k] == ' ')) k++;
    if (k >= (int)json.length() || !isdigit((unsigned char)json[k])) return false;
    int64_t v = 0;
    while (k < (int)json.length() && isdigit((unsigned char)json[k])) {
        v = v * 10 + (json[k] - '0');
        k++;
    }
    out = v;
    return true;
}

uint8_t BitcoinWatchModule::getProgressPercent() {
    if (!_running || _count == 0) return 100;
    return (uint8_t)((_idx * 100U) / _count);
}

void BitcoinWatchModule::onListChanged() {
    _count = Storage.countLines(PATH_CRYPTO);
    if (_count > MAX_BTC_WALLETS) _count = MAX_BTC_WALLETS;
    for (uint8_t i = 0; i < MAX_BTC_WALLETS; i++) {
        _status[i] = {-1, 0, false, false};
    }
    _running = false;
}

// One GET to the configured server.
//  - mempool.space: its certificate is verified against the built-in root store
//    (a man-in-the-middle could otherwise fake balances and hide a theft)
//  - own node: plain HTTP, or HTTPS with a self-signed certificate that can't be
//    verified (the node is inside your home)
#define MBEDTLS_X509_VERIFY_FAILED (-0x2700)

static int apiGet(const String& url, bool verify, String& body, bool& certFail) {
    certFail = false;
    HTTPClient http;
    http.setConnectTimeout(5000);
    http.setTimeout(8000);
    int code;
    if (url.startsWith("https://")) {
        WiFiClientSecure client;
        if (verify) client.useBuiltinCACertBundle();
        else client.setInsecure();
        if (!http.begin(client, url)) return -1;
        code = http.GET();
        if (code == 200) body = http.getString();
        http.end();
        if (code < 0 && verify) {
            char err[8];
            certFail = client.lastError(err, sizeof(err)) == MBEDTLS_X509_VERIFY_FAILED;
        }
    } else {
        WiFiClient client;
        if (!http.begin(client, url)) return -1;
        code = http.GET();
        if (code == 200) body = http.getString();
        http.end();
    }
    return code;
}

// GET <base>/api/address/<addr> (mempool / esplora API)
// Balance = confirmed (chain_stats) + unconfirmed (mempool_stats), so an outgoing
// transaction is reported as soon as it is broadcast, not after confirmation.
BitcoinWatchModule::FetchResult BitcoinWatchModule::fetchBalance(const String& addr, int64_t& sats, bool& pending) {
    String url = getBaseUrl() + "/api/address/" + addr;
    String body;
    bool certFail;
    int code = apiGet(url, _cfg->btcPublicApi, body, certFail);
    if (code < 0) return certFail ? FETCH_CERT : FETCH_NO_CONNECTION;
    if (code != 200) {
        Serial.printf("[BTC] %s -> HTTP %d\n", url.c_str(), code);
        return FETCH_HTTP_ERROR;
    }

    // The answer must be about the address we asked for (bech32 is case-insensitive)
    String lowBody = body.substring(0, 160);
    lowBody.toLowerCase();
    String lowAddr = addr;
    lowAddr.toLowerCase();
    if (lowBody.indexOf("\"address\":\"" + lowAddr + "\"") < 0) return FETCH_BAD_DATA;

    int chain = body.indexOf("\"chain_stats\"");
    int mem   = body.indexOf("\"mempool_stats\"");
    if (chain < 0 || mem < 0) return FETCH_BAD_DATA;

    int64_t cf, cs, mf, ms, mtx;
    if (!readInt64After(body, chain, "\"funded_txo_sum\"", cf) ||
        !readInt64After(body, chain, "\"spent_txo_sum\"", cs) ||
        !readInt64After(body, mem, "\"funded_txo_sum\"", mf) ||
        !readInt64After(body, mem, "\"spent_txo_sum\"", ms) ||
        !readInt64After(body, mem, "\"tx_count\"", mtx)) {
        return FETCH_BAD_DATA;
    }
    sats    = (cf - cs) + (mf - ms);
    pending = mtx > 0;
    // Sanity: a balance can't be negative nor exceed the 21 million BTC supply
    if (cs > cf || sats < 0 || sats > 2100000000000000LL) return FETCH_BAD_DATA;
    return FETCH_OK;
}

bool BitcoinWatchModule::testConnection(String& result) {
    String base = getBaseUrl();
    if (base.length() == 0) {
        result = "Enter your node address first.";
        return false;
    }
    if (base.startsWith("https://") && ESP.getFreeHeap() < MIN_HEAP_FOR_TLS) {
        result = "Not enough free memory right now, try again in a minute.";
        return false;
    }
    String body;
    bool certFail;
    int code = apiGet(base + "/api/blocks/tip/height", _cfg->btcPublicApi, body, certFail);
    body.trim();
    if (code == 200 && body.length() > 0 && isdigit((unsigned char)body[0])) {
        result = "Connected! Current block height: " + body;
        return true;
    }
    if (certFail) {
        result = "Couldn't verify the server's identity. Someone may be intercepting your connection.";
    } else if (code > 0) {
        result = "The server answered with error " + String(code) + ". Is it a mempool API address?";
    } else {
        result = "No answer. Check the address and port, and that the node is on.";
    }
    return false;
}

// ============================================================================
// SCHEDULER STEP
// ============================================================================
bool BitcoinWatchModule::runStep() {
    if (!_running) {
        _count = Storage.countLines(PATH_CRYPTO);
        if (_count > MAX_BTC_WALLETS) _count = MAX_BTC_WALLETS;
        if (_count == 0) return true;
        if (getBaseUrl().length() == 0) {
            ActivityLog.add("BTC", false, "Set your node address in Bitcoin Watch");
            return true;
        }
        if (!NetManager.isUplinkConnected()) return true;
        _idx        = 0;
        _passErrors = 0;
        _running    = true;
        return false;
    }

    if (!NetManager.isUplinkConnected()) {
        _running = false;
        return true;
    }

    if (_idx >= _count) {
        finishPass();
        return true;
    }

    uint8_t i = _idx++;
    String line, addr, label;
    int64_t lastSats;
    if (!Storage.readLine(PATH_CRYPTO, i, line) || !parseLine(line, addr, label, lastSats)) {
        return false;
    }

    int64_t sats = 0;
    bool pending = false;
    FetchResult r = fetchBalance(addr, sats, pending);
    if (r != FETCH_OK) {
        _status[i].error = true;
        _passErrors++;
        if (r == FETCH_CERT && !_certAlerted) {
            _certAlerted = true;
            ActivityLog.alert("BTC", "Can't verify mempool.space: someone may be intercepting your connection", LVL_DANGER);
            TelegramQueue.enqueue("🔴 *Bitcoin watch: can't verify mempool.space*\n\n"
                                  "The server didn't prove its identity, so DogC ignored its answers "
                                  "(someone could fake your balance to hide a theft). It may be an attack on your network.", LVL_DANGER);
        } else if (r == FETCH_BAD_DATA) {
            ActivityLog.add("BTC", false, "Unexpected answer from the server for " + label);
        }
        if (r == FETCH_NO_CONNECTION || r == FETCH_CERT) {
            // Every address goes to the same server: don't wait for the same timeout again
            for (uint8_t j = _idx; j < _count; j++) _status[j].error = true;
            _passErrors = _count;
            _idx = _count;
        }
        return false;
    }

    _status[i].sats      = sats;
    _status[i].pending   = pending;
    _status[i].error     = false;
    _status[i].checkedAt = millis() / 1000;

    if (lastSats < 0) {
        // First check of this address: remember the balance, no alert
        Storage.replaceLine(PATH_CRYPTO, i, addr + "|" + label + "|" + String((long long)sats));
        ActivityLog.add("BTC", true, "Now watching " + label + ": " + formatBtc(sats) + " BTC");
        return false;
    }

    if (sats == lastSats) return false;

    // Balance changed: save it (also covers changes that happened while DogC was off)
    Storage.replaceLine(PATH_CRYPTO, i, addr + "|" + label + "|" + String((long long)sats));

    int64_t delta = sats - lastSats;
    bool outgoing = delta < 0;
    String amount = String(outgoing ? "-" : "+") + formatBtc(delta) + " BTC";
    String safeLabel = TelegramQueueManager::escapeMarkdown(label);

    ActivityLog.alert("BTC", String(outgoing ? "Bitcoin leaving " : "Bitcoin received on ") + label + ": " + amount,
                      outgoing ? LVL_DANGER : LVL_OK);

    String msg = outgoing ? "🔴 *Bitcoin is leaving your wallet!*\n\n" : "✅ *Bitcoin received*\n\n";
    msg += "• Wallet: " + safeLabel + "\n";
    msg += "• Amount: " + amount + "\n";
    msg += String("• Status: ") + (pending ? "unconfirmed (just sent, waiting in the mempool)" : "confirmed") + "\n";
    msg += "• New balance: " + formatBtc(sats) + " BTC\n";
    if (outgoing) msg += "\n*If this wasn't you, act now.*\n";
    msg += "\nDetails: " + getBaseUrl() + "/address/" + addr;
    TelegramQueue.enqueue(msg, outgoing ? LVL_DANGER : LVL_WARN);   // Incoming rings too: you want to know
    return false;
}

void BitcoinWatchModule::finishPass() {
    _running = false;

    if (_passErrors >= _count) {
        if (_failPasses < 255) _failPasses++;
        ActivityLog.add("BTC", false, "Can't reach " + getBaseUrl());
        if (_failPasses == 3 && !_failAlerted) {
            _failAlerted = true;
            ActivityLog.alert("BTC", "Bitcoin watch can't reach " + getBaseUrl(), LVL_WARN);
            TelegramQueue.enqueue("⚠️ *Bitcoin watch can't reach the server*\n" + getBaseUrl() +
                                  "\n\nI'll keep trying. Until it works again I can't warn you about transactions.", LVL_WARN);
        }
        return;
    }

    _certAlerted = false;
    if (_failAlerted) {
        ActivityLog.alert("BTC", "Bitcoin watch is working again", LVL_OK);
        TelegramQueue.enqueue("✅ *Bitcoin watch is working again*", LVL_OK);
    }
    _failPasses  = 0;
    _failAlerted = false;
    ActivityLog.add("BTC", _passErrors == 0,
                    String(_count) + " wallet" + (_count == 1 ? "" : "s") + " checked" +
                    (_passErrors ? ", " + String(_passErrors) + " failed" : ""));
}
