#pragma once
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>

extern std::string dataDir;
class File {
    struct Close { void operator()(FILE* file) const { fclose(file); } };
    std::unique_ptr<FILE, Close> file;
public:
    File() = default;
    explicit File(FILE* handle) : file(handle) {}
    explicit operator bool() const { return bool(file); }
    size_t size() const {
        const auto cursor = ftell(file.get());
        fseek(file.get(), 0, SEEK_END);
        const auto end = ftell(file.get());
        fseek(file.get(), cursor, SEEK_SET);
        return end;
    }
    int read(uint8_t* out, size_t length) { return fread(out, 1, length, file.get()); }
    size_t write(const uint8_t* data, size_t length) { return fwrite(data, 1, length, file.get()); }
    void close() { file.reset(); }
};
struct LittleFSConfig { void setAutoFormat(bool) {} };
struct Filesystem {
    void setConfig(const LittleFSConfig&) {}
    bool begin() { return std::filesystem::is_directory(dataDir); }
    File open(const char* path, const char* mode) { return File(fopen((dataDir + path).c_str(), mode)); }
    bool rename(const char* from, const char* to) {
        return !std::rename((dataDir + from).c_str(), (dataDir + to).c_str());
    }
    bool remove(const char* path) { return !std::remove((dataDir + path).c_str()); }
};
inline Filesystem LittleFS;
