#pragma once
#include "wire.h"

namespace ghost {
constexpr size_t MaxUsers = 8, MaxMessages = 20, NickSize = 32, BodySize = 240;
constexpr uint32_t PresenceMs = 18000, SessionMs = 30 * 60 * 1000;

struct User {
    uint32_t id = 0, seen = 0, sent = 0;
    bool hasSent = false;
    char nick[NickSize + 1]{}, token[33]{};
    bool present(uint32_t now) const { return id && uint32_t(now - seen) < PresenceMs; }
};

struct Message {
    uint32_t id = 0, from = 0, to = 0, replyTo = 0;
    uint64_t sentAt = 0;
    char nick[NickSize + 1]{}, body[BodySize + 1]{};
    bool visible(uint32_t user) const { return id && (!to || user == from || user == to); }
};

inline bool validText(const char* text, size_t max) {
    const size_t size = strlen(text);
    return size && size <= max && strspn(text, " ") != size && utf8(text);
}

class Chat {
public:
    User users[MaxUsers];
    Message messages[MaxMessages];
    size_t cursor = 0;

    static bool validSession(const User& user, uint32_t now) {
        return user.id && uint32_t(now - user.seen) < SessionMs;
    }

    void expire(uint32_t now) {
        for (auto& user : users) if (user.id && !validSession(user, now)) user = {};
    }

    User* authenticate(const char* token, uint32_t now) {
        if (strlen(token) != 32) return nullptr;
        for (auto& user : users) {
            if (!validSession(user, now)) continue;
            unsigned diff = 0;
            for (size_t i = 0; i < 32; ++i) diff |= user.token[i] ^ token[i];
            if (!diff) {
                user.seen = now;
                return &user;
            }
        }
        return nullptr;
    }

    bool rename(User& user, const char* nick) {
        if (!validText(nick, NickSize)) return false;
        for (auto& other : users)
            if (other.id && &other != &user && !strcmp(other.nick, nick)) return false;
        strcpy(user.nick, nick);
        return true;
    }

    User* create(const char* nick, const char* token, uint32_t now) {
        for (auto& user : users) {
            if (user.id) continue;
            if (!rename(user, nick)) return nullptr;
            user.id = ++lastUser;
            user.seen = now;
            strcpy(user.token, token);
            return &user;
        }
        return nullptr;
    }

    int send(User& user, uint32_t to, const char* body, uint32_t now, uint64_t uptime, uint32_t replyTo = 0) {
        if (!validText(body, BodySize) || to == user.id) return 400;
        if (to) {
            bool found = false;
            for (const auto& other : users) if (other.id == to && validSession(other, now)) found = true;
            if (!found) return 404;
        }
        if (replyTo) {
            bool sameThread = false;
            for (const auto& earlier : messages) {
                if (earlier.id != replyTo) continue;
                sameThread = to == 0 ? earlier.to == 0 :
                    (earlier.from == user.id && earlier.to == to) ||
                    (earlier.from == to && earlier.to == user.id);
            }
            if (!sameThread) return 404;
        }
        if (user.hasSent && uint32_t(now - user.sent) < 750) return 429;
        user.sent = now;
        user.hasSent = true;
        Message& message = messages[cursor];
        cursor = (cursor + 1) % MaxMessages;
        message.id = ++lastMessage;
        message.from = user.id;
        message.to = to;
        message.sentAt = uptime;
        message.replyTo = replyTo;
        strcpy(message.nick, user.nick);
        strcpy(message.body, body);
        return 204;
    }
private:
    uint32_t lastUser = 0, lastMessage = 0;
};
}
