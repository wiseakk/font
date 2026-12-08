#pragma once
#include "wire.h"
#include <strings.h>

namespace ghost {
constexpr size_t MaxHeaders = 4096;
constexpr size_t MaxBody = 272;

struct Request {
    char method[5]{}, path[96]{}, token[33]{}, buffer[1600]{}, body[MaxBody + 1]{};
    size_t length = 0, total = 0, bodyLen = 0, expected = 0;
    bool first = true, headersDone = false, host = false, api = false, hasLength = false;
    bool plain = false, authorized = false;

    // 0: incomplete, 200: complete, otherwise the response status.
    int feed(char c) {
        if (!c) return 400;
        if (headersDone) {
            body[bodyLen++] = c;
            return bodyLen == expected ? 200 : 0;
        }
        if (++total > MaxHeaders || length >= sizeof(buffer) - 1) return 431;
        if (c != '\n') {
            buffer[length++] = c;
            return 0;
        }
        if (!length || buffer[length - 1] != '\r') return 400;
        buffer[length - 1] = 0;
        length = 0;
        if (first) {
            first = false;
            char version[9], extra;
            if (sscanf(buffer, "%4s %95s %8s %c", method, path, version, &extra) != 3 ||
                (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0")) || path[0] != '/')
                return 400;
            return (!strcmp(method, "GET") || !strcmp(method, "POST")) ? 0 : 405;
        }
        if (!buffer[0]) {
            if (!host) return 400;
            if (!strcmp(method, "POST") && (!plain || !hasLength || !expected)) return 400;
            if (!strcmp(method, "GET") && expected) return 400;
            headersDone = true;
            return expected ? 0 : 200;
        }
        char* value = strchr(buffer, ':');
        if (!value) return 400;
        *value++ = 0;
        while (*value == ' ' || *value == '\t') ++value;
        if (!strcasecmp(buffer, "Host")) {
            if (host || (strcmp(value, "192.168.4.1") && strcmp(value, "192.168.4.1:80"))) return 400;
            host = true;
        } else if (!strcasecmp(buffer, "Content-Length")) {
            uint32_t size;
            if (hasLength || !number(value, size)) return 400;
            if (size > MaxBody) return 413;
            expected = size;
            hasLength = true;
        } else if (!strcasecmp(buffer, "Transfer-Encoding")) {
            return 400;
        } else if (!strcasecmp(buffer, "Content-Type")) {
            plain = !strcmp(value, "text/plain") || !strcmp(value, "text/plain;charset=UTF-8") ||
                    !strcmp(value, "text/plain; charset=UTF-8");
        } else if (!strcasecmp(buffer, "X-Ghost")) {
            api = !strcmp(value, "1");
        } else if (!strcasecmp(buffer, "Authorization")) {
            if (authorized || strlen(value) != 39 || strncmp(value, "Bearer ", 7)) return 400;
            memcpy(token, value + 7, sizeof token);
            authorized = true;
        }
        return 0;
    }
};
}
