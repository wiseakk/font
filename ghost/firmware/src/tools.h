#pragma once
#include "wire.h"

namespace ghost {
struct Job {
    static constexpr size_t Capacity = 2688;
    uint32_t id = 0, started = 0, contact = 0, crc = 0, next = 0;
    bool contacted = false, delivered = false;
    const char* state = "idle";
    char task[249]{};
    char rows[Capacity + 1]{};
    size_t size = 0;

    bool available(uint32_t now) const { return contacted && uint32_t(now - contact) <= 5000; }
    bool running() const { return !strcmp(state, "queued") || !strcmp(state, "running"); }

    void expire(uint32_t now) {
        if (running() && (!available(now) || uint32_t(now - started) >= 30000)) {
            state = "expired";
            rows[0] = 0;
            size = 0;
        }
    }

    int start(const char* body, uint32_t now) {
        expire(now);
        if (!available(now)) return 503;
        if (running() || (id && uint32_t(now - started) < 300)) return 409;
        const size_t count = strlen(body);
        if (!count || count >= sizeof task || !utf8(body, true)) return 400;
        const char* delim = strchr(body, '\t');
        const size_t op = delim ? size_t(delim - body) : count;
        const bool ok = (delim && ((op == 3 && (!strncmp(body, "tcp", 3) ||
                        !strncmp(body, "dns", 3) || !strncmp(body, "lab", 3))) ||
                        (op == 4 && !strncmp(body, "page", 4)) ||
                        (op == 8 && !strncmp(body, "analysis", 8))));
        if (!ok) return 400;
        strcpy(task, body);
        if (!++id) ++id;
        started = now;
        size = next = crc = 0;
        rows[0] = 0;
        delivered = false;
        state = "queued";
        return 202;
    }

    void cancel(uint32_t requested) {
        if (requested != id || !running()) return;
        state = "cancelled";
        rows[0] = 0;
        size = 0;
    }

    bool frame(size_t count, char** f, uint32_t now, Wire::Reply reply) {
        if (!strcmp(f[0], "P") && count == 2 && !strcmp(f[1], "1")) {
            expire(now);
            contacted = true;
            contact = now;
            if (!running()) { reply("J\tidle"); return true; }
            char message[286];
            if (delivered)
                snprintf(message, sizeof message, "J\tkeep\t%lu", static_cast<unsigned long>(id));
            else {
                snprintf(message, sizeof message, "J\tstart\t%lu\t%s", static_cast<unsigned long>(id), task);
                delivered = true;
                state = "running";
            }
            reply(message);
            return true;
        }
        if (strcmp(f[0], "T")) return false;
        uint32_t requested, token, checksum;
        if (count < 4 || !number(f[1], requested) || requested != id || !running() || !delivered) {
            if (count > 2 && !strcmp(f[2], "E")) reply("Q\tstale");
            return true;
        }
        if (count == 5 && number(f[2], token) && token == next && *f[3] && strlen(f[3]) <= 40 &&
            size + strlen(f[3]) + strlen(f[4]) + 2 <= Capacity) {
            const int written = snprintf(rows + size, sizeof rows - size, "%s\t%s\n", f[3], f[4]);
            crc = crc32(crc, rows + size, written);
            size += written;
            ++next;
            return true;
        }
        if (count == 5 && !strcmp(f[2], "E") && number(f[3], token) && token == next &&
            number(f[4], checksum) && checksum == crc) {
            state = "done";
            reply("Q\tOK");
            return true;
        }
        strcpy(rows, "error\ttransfer\n");
        size = strlen(rows);
        state = "done";
        if (!strcmp(f[2], "E")) reply("Q\tbad");
        return true;
    }
};
}
