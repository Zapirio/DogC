#pragma once
#include <Arduino.h>
#include "config.h"
#include "core/storage.h"

#define BTC_PUBLIC_API_URL "https://mempool.space"

struct BtcWalletStatus {
    int64_t  sats;        // Last balance seen (confirmed + unconfirmed), -1 = unknown
    uint32_t checkedAt;   // Uptime seconds of the last successful check
    bool     pending;     // Unconfirmed transactions in the mempool
    bool     error;       // Last check failed
};

// Watch-only Bitcoin addresses (no keys, nothing to sign). Uses a mempool API:
// the user's own node (recommended, private) or mempool.space (not private).
// Any balance change triggers an instant Telegram alert, including unconfirmed
// transactions. Requires Telegram: the scheduler doesn't run it otherwise.
class BitcoinWatchModule {
public:
    static void begin(SystemConfig* cfg) { _cfg = cfg; }
    static bool runStep();                       // Scheduler step: one address per call
    static uint8_t getProgressPercent();
    static unsigned long getIntervalMs();        // 30 s own node, 60 s public API, slower while unreachable
    static bool needsTls();                      // HTTPS source (needs TLS memory)
    static void abort() { _running = false; }    // Used by the scheduler's time budget

    static uint8_t getCount() { return _count; }
    static const BtcWalletStatus& getStatus(uint8_t i) { return _status[i]; }
    static bool isSourceFailing() { return _failPasses >= 3; }
    static String getBaseUrl();

    static void onListChanged();

    // Checks that the configured server answers (used by the "Test" button). Blocking, a few seconds.
    static bool testConnection(String& result);
    static bool parseLine(const String& line, String& addr, String& label, int64_t& lastSats);
    static bool isValidAddress(const String& addr);
    static String formatBtc(int64_t sats);

private:
    static SystemConfig* _cfg;
    static BtcWalletStatus _status[MAX_BTC_WALLETS];
    static uint8_t _count;
    static bool    _running;
    static uint8_t _idx;
    static uint8_t _passErrors;
    static uint8_t _failPasses;      // Consecutive passes where every request failed
    static bool    _failAlerted;
    static bool    _certAlerted;

    enum FetchResult : uint8_t { FETCH_OK, FETCH_HTTP_ERROR, FETCH_BAD_DATA, FETCH_NO_CONNECTION, FETCH_CERT };
    static FetchResult fetchBalance(const String& addr, int64_t& sats, bool& pending);
    static void finishPass();
};
