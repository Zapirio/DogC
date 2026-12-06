// In-memory file system with the fs::FS / File calls the two firmwares use.
// Each board has its own instance (DogC: LittleFS, the NAS: its microSD).
#pragma once
#include "Arduino.h"
#include <map>
#include <set>
#include <vector>
#include <memory>

#define FILE_READ   "r"
#define FILE_WRITE  "w"
#define FILE_APPEND "a"

namespace fs {

class FS;

class File {
public:
    File() {}
    File(FS* fs, const std::string& path, bool dir, char mode) : _fs(fs), _path(path), _dir(dir), _mode(mode) {}
    explicit operator bool() const { return _fs != nullptr; }
    size_t write(const uint8_t* b, size_t n);
    size_t write(uint8_t c) { return write(&c, 1); }
    size_t print(const char* s) { return write((const uint8_t*)s, strlen(s)); }
    size_t print(const String& s) { return print(s.c_str()); }
    size_t println(const String& s) { return print(s) + print("\r\n"); }
    size_t read(uint8_t* b, size_t n);
    int read() { uint8_t c; return read(&c, 1) == 1 ? c : -1; }
    int available();
    bool seek(uint32_t p) { _pos = p; return true; }
    size_t size() const;
    void close() { _fs = nullptr; }
    bool isDirectory() const { return _dir; }
    const char* name() const { return _path.c_str(); }
    File openNextFile();
private:
    FS* _fs = nullptr;
    std::string _path;
    bool _dir = false;
    char _mode = 'r';
    size_t _pos = 0;
    std::vector<std::string> _list;   // Directory entries, filled on the first openNextFile
    bool _listed = false;
    size_t _next = 0;
};

class FS {
public:
    std::map<std::string, std::vector<uint8_t>> files;
    std::set<std::string> dirs{"/"};
    uint32_t freeBytes = 0x7FFFFFFF;    // Lower it to simulate a full storage

    File open(const String& p, const char* mode = FILE_READ) {
        std::string path = p.s;
        if (dirs.count(path) && mode[0] == 'r') return File(this, path, true, 'r');
        if (mode[0] == 'r') return files.count(path) ? File(this, path, false, 'r') : File();
        if (!dirs.count(parent(path))) return File();          // Like LittleFS on the NAS: the folder must exist
        if (mode[0] == 'w' || !files.count(path)) files[path].clear();
        return File(this, path, false, mode[0]);
    }
    bool exists(const String& p) { return files.count(p.s) || dirs.count(p.s); }
    bool mkdir(const String& p) { dirs.insert(p.s); return true; }
    bool remove(const String& p) { return files.erase(p.s) > 0; }
    bool rename(const String& a, const String& b) {      // Replaces b, like LittleFS
        auto it = files.find(a.s);
        if (it == files.end()) return false;
        files[b.s] = it->second;
        files.erase(a.s);
        return true;
    }
    void end() {}
    static std::string parent(const std::string& p) {
        size_t i = p.rfind('/');
        return i == 0 || i == std::string::npos ? "/" : p.substr(0, i);
    }
    std::string text(const std::string& p) {             // For the checks in sim.cpp
        auto it = files.find(p);
        return it == files.end() ? std::string() : std::string(it->second.begin(), it->second.end());
    }
    uint32_t used() const { uint32_t u = 0; for (auto& f : files) u += f.second.size(); return u; }
};

inline size_t File::write(const uint8_t* b, size_t n) {
    if (!_fs || _dir || _mode == 'r') return 0;
    if (_fs->used() + n > _fs->freeBytes) return 0;
    auto& v = _fs->files[_path];
    if (_mode == 'a') _pos = v.size();
    if (v.size() < _pos + n) v.resize(_pos + n);
    memcpy(v.data() + _pos, b, n);
    _pos += n;
    return n;
}
inline size_t File::read(uint8_t* b, size_t n) {
    if (!_fs || _dir) return 0;
    auto it = _fs->files.find(_path);
    if (it == _fs->files.end() || _pos >= it->second.size()) return 0;
    size_t k = std::min(n, it->second.size() - _pos);
    memcpy(b, it->second.data() + _pos, k);
    _pos += k;
    return k;
}
inline int File::available() {
    if (!_fs) return 0;
    auto it = _fs->files.find(_path);
    return it == _fs->files.end() || _pos >= it->second.size() ? 0 : (int)(it->second.size() - _pos);
}
inline size_t File::size() const {
    if (!_fs) return 0;
    auto it = _fs->files.find(_path);
    return it == _fs->files.end() ? 0 : it->second.size();
}
inline File File::openNextFile() {
    if (!_fs || !_dir) return File();
    if (!_listed) {
        _listed = true;
        std::string pre = _path == "/" ? "/" : _path + "/";
        for (auto& f : _fs->files) if (FS::parent(f.first) == (_path == "/" ? "/" : _path)) _list.push_back(f.first);
        for (auto& d : _fs->dirs) if (d != _path && d != "/" && FS::parent(d) == (_path == "/" ? "/" : _path)) _list.push_back(d);
    }
    while (_next < _list.size()) {
        const std::string& p = _list[_next++];
        if (_fs->dirs.count(p)) return File(_fs, p, true, 'r');
        if (_fs->files.count(p)) return File(_fs, p, false, 'r');
    }
    return File();
}

}  // namespace fs

using fs::File;
