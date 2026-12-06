// Host stand-in for the bits of Arduino-ESP32 that nas_link.cpp (DogC) and
// nas_espnow.h (the NAS) use. Only what the simulation needs, nothing more.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <stdarg.h>
#include <string>
#include <algorithm>
#include <new>

using std::min;
using std::max;

// ---------- time (one virtual clock for both boards, see sim.cpp) ----------
uint32_t millis();
void delay(uint32_t ms);           // Advances the clock AND lets the other board run

// ---------- String ----------
class String {
public:
    std::string s;
    String() {}
    String(const char* c) : s(c ? c : "") {}
    String(const char* c, unsigned int n) : s(c, n) {}
    String(const std::string& x) : s(x) {}
    String(char c) : s(1, c) {}
    String(int v) : s(std::to_string(v)) {}
    String(unsigned v) : s(std::to_string(v)) {}
    String(long v) : s(std::to_string(v)) {}
    String(unsigned long v) : s(std::to_string(v)) {}
    unsigned length() const { return s.size(); }
    bool isEmpty() const { return s.empty(); }
    const char* c_str() const { return s.c_str(); }
    char operator[](unsigned i) const { return i < s.size() ? s[i] : 0; }
    char& operator[](unsigned i) { return s[i]; }
    char* begin() { return &s[0]; }
    char* end() { return &s[0] + s.size(); }
    const char* begin() const { return s.data(); }
    const char* end() const { return s.data() + s.size(); }
    void reserve(unsigned n) { s.reserve(n); }
    bool concat(const char* c, unsigned n) { s.append(c, n); return true; }
    String& operator+=(const String& o) { s += o.s; return *this; }
    String& operator+=(const char* c) { s += c; return *this; }
    String& operator+=(char c) { s += c; return *this; }
    String& operator+=(int v) { s += std::to_string(v); return *this; }
    String& operator+=(unsigned v) { s += std::to_string(v); return *this; }
    String& operator+=(long v) { s += std::to_string(v); return *this; }
    String& operator+=(unsigned long v) { s += std::to_string(v); return *this; }
    String& operator+=(unsigned char v) { s += std::to_string((unsigned)v); return *this; }
    String& operator+=(unsigned short v) { s += std::to_string((unsigned)v); return *this; }
    bool operator==(const String& o) const { return s == o.s; }
    bool operator!=(const String& o) const { return s != o.s; }
    bool operator==(const char* c) const { return s == c; }
    bool operator!=(const char* c) const { return s != c; }
    String substring(unsigned a) const { return a >= s.size() ? String() : String(s.substr(a)); }
    String substring(unsigned a, unsigned b) const {
        if (a > b) std::swap(a, b);
        if (a >= s.size()) return String();
        return String(s.substr(a, std::min<size_t>(b, s.size()) - a));
    }
    bool startsWith(const String& p) const { return s.compare(0, p.s.size(), p.s) == 0; }
    bool endsWith(const String& p) const { return s.size() >= p.s.size() && s.compare(s.size() - p.s.size(), p.s.size(), p.s) == 0; }
    int indexOf(char c, unsigned from = 0) const { size_t r = s.find(c, from); return r == std::string::npos ? -1 : (int)r; }
    int indexOf(const String& x, unsigned from = 0) const { size_t r = s.find(x.s, from); return r == std::string::npos ? -1 : (int)r; }
    int indexOf(const char* x, unsigned from = 0) const { size_t r = s.find(x, from); return r == std::string::npos ? -1 : (int)r; }
    int lastIndexOf(char c) const { size_t r = s.rfind(c); return r == std::string::npos ? -1 : (int)r; }
    void remove(unsigned i) { if (i < s.size()) s.erase(i); }
    void remove(unsigned i, unsigned n) { if (i < s.size()) s.erase(i, n); }
    long toInt() const { return atol(s.c_str()); }
    void trim() {
        size_t a = 0, b = s.size();
        while (a < b && isspace((unsigned char)s[a])) a++;
        while (b > a && isspace((unsigned char)s[b - 1])) b--;
        s = s.substr(a, b - a);
    }
};
inline String operator+(const String& a, const String& b) { String r(a); r += b; return r; }
inline String operator+(const String& a, const char* b) { String r(a); r += b; return r; }
inline String operator+(const char* a, const String& b) { String r(a); r += b; return r; }
inline String operator+(const String& a, char b) { String r(a); r += b; return r; }
inline String operator+(const String& a, int b) { String r(a); r += b; return r; }
inline String operator+(const String& a, unsigned b) { String r(a); r += b; return r; }
inline String operator+(const String& a, unsigned char b) { String r(a); r += b; return r; }
inline String operator+(const String& a, unsigned short b) { String r(a); r += b; return r; }
inline String operator+(const String& a, unsigned long b) { String r(a); r += b; return r; }

#define F(x) (x)
#define FPSTR(x) (x)
#define PROGMEM
#define RTC_NOINIT_ATTR
#define IRAM_ATTR

// ---------- Serial (quiet unless SIM_VERBOSE is set) ----------
extern bool simVerbose;
struct SimSerial {
    void println(const char* s = "") { if (simVerbose) printf("      [serial] %s\n", s); }
    void println(const String& s) { println(s.c_str()); }
    void print(const char* s) { if (simVerbose) printf("%s", s); }
    void printf(const char* f, ...) {
        if (!simVerbose) return;
        va_list a; va_start(a, f); ::printf("      [serial] "); vprintf(f, a); va_end(a);
    }
    void flush() {}
};
extern SimSerial Serial;

// ---------- FreeRTOS critical sections: single thread here ----------
typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(m) ((void)(m))
#define portEXIT_CRITICAL(m) ((void)(m))
typedef void* TaskHandle_t;
inline TaskHandle_t xTaskGetCurrentTaskHandle() { return (TaskHandle_t)1; }   // One task: the loop

// ---------- ESP ----------
struct SimRestart {};                      // Thrown by ESP.restart(): the scenario catches it
struct SimEsp { [[noreturn]] void restart() { throw SimRestart(); } };
extern SimEsp ESP;

#define ESP_OK 0
typedef int esp_err_t;
