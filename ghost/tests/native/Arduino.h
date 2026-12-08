#pragma once
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <random>
#include <poll.h>
#include <unistd.h>

extern uint32_t clockOffset;
inline uint32_t millis() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count() + clockOffset;
}
inline void yield() {}
struct SerialPort {
    int fd = -1;
    void setRxBufferSize(size_t) {}
    void begin(int) {}
    int available() const {
        if (fd < 0) return 0;
        pollfd result{fd, POLLIN, 0};
        return poll(&result, 1, 0) > 0 && result.revents & POLLIN;
    }
    int read() {
        char c;
        return ::read(fd, &c, 1) == 1 ? static_cast<uint8_t>(c) : -1;
    }
    void println(const char* line) {
        if (fd >= 0) dprintf(fd, "%s\r\n", line);
    }
};
inline SerialPort Serial;
struct Esp {
    uint8_t* random(uint8_t* dest, size_t size) {
        std::random_device rng;
        for (size_t i = 0; i < size; ++i) dest[i] = rng();
        return dest;
    }
    uint32_t random() { return std::random_device{}(); }
    int getFreeHeap() { return 20000; } // Host shim, never a hardware measurement.
};
inline Esp ESP;
