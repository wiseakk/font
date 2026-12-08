#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace ghost {
constexpr size_t MaxLine = 512;
constexpr size_t MaxSnapshot = 6144;
constexpr uint32_t LeaseMs = 120000;
constexpr uint32_t TransferMs = 8000;

inline bool number(const char* text, uint32_t& result) {
    if (!*text || strlen(text) > 10) return false;
    uint64_t value = 0;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9') return false;
        value = value * 10 + (*text - '0');
    }
    if (value > UINT32_MAX) return false;
    result = value;
    return true;
}

inline bool timestamp(const char* s) {
    if (strlen(s) != 20) return false;
    const char* shape = "0000-00-00T00:00:00Z";
    for (size_t i = 0; shape[i]; ++i) {
        if (shape[i] == '0' ? (s[i] < '0' || s[i] > '9') : (s[i] != shape[i])) return false;
    }
    return true;
}

inline size_t fields(char* line, char** out, size_t max) {
    size_t count = 1;
    out[0] = line;
    for (; *line; ++line) {
        if (*line == '\t') {
            if (count == max) return 0;
            *line = 0;
            out[count++] = line + 1;
        }
    }
    return count;
}

inline uint32_t crc32(uint32_t crc, const char* data, size_t size) {
    crc = ~crc;
    while (size--) {
        crc ^= static_cast<uint8_t>(*data++);
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

inline bool utf8(const char* s, bool tabs = false) {
    for (auto p = reinterpret_cast<const unsigned char*>(s); *p;) {
        unsigned c = *p++;
        if (c < 0x80) {
            if ((c < 32 && !(tabs && c == 9)) || c == 127) return false;
            continue;
        }
        unsigned remaining, value, minimum;
        if ((c & 0xe0) == 0xc0) { remaining = 1; value = c & 31; minimum = 0x80; }
        else if ((c & 0xf0) == 0xe0) { remaining = 2; value = c & 15; minimum = 0x800; }
        else if ((c & 0xf8) == 0xf0) { remaining = 3; value = c & 7; minimum = 0x10000; }
        else return false;
        while (remaining--) {
            if ((*p & 0xc0) != 0x80) return false;
            value = (value << 6) | (*p++ & 63);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return false;
    }
    return true;
}

struct Snapshot {
    char rows[MaxSnapshot + 1]{};
    char time[21]{};
    size_t size = 0;
    uint32_t id = 0;
};

class Wire {
public:
    using Reply = void (*)(const char*);
    using Configure = bool (*)(const char*);
    using Extension = bool (*)(size_t, char**, uint32_t, Reply);

    const Snapshot& snapshot() const { return slots[active]; }
    bool online(uint32_t now) const { return received && uint32_t(now - updated) < LeaseMs; }
    uint32_t age(uint32_t now) const { return uint32_t(now - updated); }
    void expire(uint32_t now) {
        if (received && uint32_t(now - updated) >= LeaseMs) received = false;
        if (transferring && uint32_t(now - started) >= TransferMs) transferring = false;
    }

    void feed(char c, uint32_t now, Reply reply, Configure configure = nullptr, Extension extension = nullptr) {
        expire(now);
        if (c == '\n') {
            if (overflow) reject(reply, "line-limit");
            else if (length) {
                line[length] = 0;
                process(now, reply, configure, extension);
            }
            length = 0;
            overflow = false;
        } else if (length < MaxLine && c && !overflow) {
            line[length++] = c;
        } else {
            overflow = true;
        }
    }

private:
    Snapshot slots[2];
    unsigned active = 0;
    bool received = false, matched = false, transferring = false, overflow = false;
    uint32_t updated = 0, started = 0, expectedRows = 0, rowCount = 0, checksum = 0;
    char line[MaxLine + 1]{};
    size_t length = 0;

    static bool validRow(char** f) {
        static constexpr const char* kinds[] = {
            "interface", "address", "route", "neighbor", "dns", "dhcp",
            "service", "segment", "event", "diagnostic", "advertisement", "vendor"
        };
        bool kind = false;
        for (const char* name : kinds) if (!strcmp(f[1], name)) kind = true;
        return kind && (!strcmp(f[2], "confirmed") || !strcmp(f[2], "inferred") ||
                        !strcmp(f[2], "unknown")) && *f[3] && timestamp(f[4]) && *f[5];
    }

    void reject(Reply reply, const char* reason) {
        transferring = false;
        char result[64];
        snprintf(result, sizeof result, "ERR\t%s", reason);
        reply(result);
    }

    void process(uint32_t now, Reply reply, Configure configure, Extension extension) {
        if (!utf8(line, true)) return reject(reply, "encoding");
        const uint32_t nextCrc = line[0] == 'R' ? crc32(crc32(checksum, line, length), "\n", 1) : 0;
        char* f[8];
        const size_t count = fields(line, f, 8);
        if (!count) return reject(reply, "fields");
        uint32_t id, value;
        char result[64];
        if (!strcmp(f[0], "H")) {
            matched = transferring = false;
            if (count != 3 || !number(f[1], id) || !id || strcmp(f[2], "1"))
                return reject(reply, "version");
            matched = true;
            snprintf(result, sizeof result, "H\t%lu\t1\t%zu", static_cast<unsigned long>(id), MaxSnapshot);
            return reply(result);
        }
        if (!matched) return reject(reply, "handshake");
        if (!strcmp(f[0], "K") && count == 2 && !transferring && configure) {
            if (!configure(f[1])) return reject(reply, "ap-key");
            return reply("K\tOK");
        }
        if (!transferring && extension && extension(count, f, now, reply)) return;
        Snapshot& next = slots[active ^ 1];
        if (!strcmp(f[0], "B") && count == 4 && number(f[1], id) && id &&
            timestamp(f[2]) && number(f[3], value) && value <= 128) {
            transferring = true;
            next.size = rowCount = checksum = 0;
            next.rows[0] = 0;
            next.id = id;
            memcpy(next.time, f[2], sizeof next.time);
            expectedRows = value;
            started = now;
            return;
        }
        if (!transferring) return reject(reply, "transaction");
        if (!strcmp(f[0], "R") && count == 8 && validRow(f)) {
            if (rowCount >= expectedRows || next.size + length + 1 > MaxSnapshot)
                return reject(reply, "snapshot-limit");
            for (size_t i = 1; i < count; ++i) f[i][-1] = '\t';
            memcpy(next.rows + next.size, line, length);
            next.size += length;
            next.rows[next.size++] = '\n';
            next.rows[next.size] = 0;
            checksum = nextCrc;
            ++rowCount;
            return;
        }
        if (!strcmp(f[0], "E") && count == 3 && number(f[1], id) && number(f[2], value) &&
            id == next.id && rowCount == expectedRows && value == checksum) {
            active ^= 1;
            received = true;
            updated = now;
            transferring = false;
            snprintf(result, sizeof result, "A\t%lu", static_cast<unsigned long>(id));
            return reply(result);
        }
        reject(reply, "invalid-frame");
    }
};
}
