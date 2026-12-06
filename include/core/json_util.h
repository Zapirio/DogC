#pragma once
#include <Arduino.h>

// Appends `s` to `out`, escaped for use inside a JSON string literal.
inline void jsonAppendEscaped(String& out, const char* s) {
    for (; *s; ++s) {
        char c = *s;
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\t': out += "\\t";  break;
            case '\r': break;
            default:
                if ((uint8_t)c < 0x20) {
                    char buf[7];
                    snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)(uint8_t)c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
}

inline void jsonAppendEscaped(String& out, const String& s) {
    jsonAppendEscaped(out, s.c_str());
}
