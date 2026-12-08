#pragma once
#include <string>

constexpr int WIFI_AP = 1, WIFI_OFF = 0, WIFI_AP_STA = 3;
extern std::string queuedRequest, response;
class WiFiClient {
    std::string input;
    size_t cursor = 0;
    bool open = false;
public:
    WiFiClient() = default;
    explicit WiFiClient(std::string bytes) : input(std::move(bytes)), open(true) {}
    explicit operator bool() const { return connected(); }
    bool connected() const { return open; }
    void stop() { open = false; }
    void setTimeout(int) {}
    void setNoDelay(bool) {}
    int available() const { return connected() && cursor < input.size(); }
    int read() { return static_cast<unsigned char>(input[cursor++]); }
    size_t write(const uint8_t* bytes, size_t size) {
        if (!open) return 0;
        response.append(reinterpret_cast<const char*>(bytes), size);
        return size;
    }
};
struct WiFiServer {
    bool started = false;
    explicit WiFiServer(int) {}
    void begin() { started = true; }
    void close() { started = false; }
    bool hasClient() const { return started && !queuedRequest.empty(); }
    WiFiClient accept() {
        WiFiClient result(std::move(queuedRequest));
        queuedRequest.clear();
        return result;
    }
};
struct IPAddress { IPAddress(int, int, int, int) {} };
struct WiFiRadio {
    void persistent(bool) {}
    bool mode(int) { return true; }
    void softAPdisconnect(bool) {}
    bool softAP(const char*, const char*, int, bool, int) { return true; }
    bool softAPConfig(IPAddress, IPAddress, IPAddress) { return true; }
    unsigned softAPgetStationNum() { return 0; }
};
inline WiFiRadio WiFi;
