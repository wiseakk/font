#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <LittleFS.h>
#include <new>
#include "chat.h"
#include "http.h"
#include "tools.h"
#include "radar.h"

namespace {
using namespace ghost;
WiFiServer server(80);
WiFiClient client;
Wire wire;
Chat chat;
Radar radar;
Job job;
Request request;
uint32_t clientSince, bootId;
uint32_t lastTick;
uint64_t uptimeMs;

uint64_t uptime(uint32_t now) {
    uptimeMs += uint32_t(now - lastTick);
    lastTick = now;
    return uptimeMs;
}
bool mounted, ap, restartAp;
char apKey[64]{};
uint8_t output[768];
size_t outputSize;
bool outputFailed;

bool validKey(const char* key) {
    const size_t size = strlen(key);
    if (size < 8 || size > 63) return false;
    for (; *key; ++key) if (*key < 32 || *key > 126) return false;
    return true;
}

bool configure(const char* key) {
    if (!mounted || !validKey(key)) return false;
    File file = LittleFS.open("/ap.key.tmp", "w");
    if (!file) return false;
    const bool written = file.write(reinterpret_cast<const uint8_t*>(key), strlen(key)) == strlen(key);
    file.close();
    if (!written || !LittleFS.rename("/ap.key.tmp", "/ap.key")) {
        LittleFS.remove("/ap.key.tmp");
        return false;
    }
    strcpy(apKey, key);
    restartAp = true;
    return true;
}

void sendLine(const char* line) { Serial.println(line); }

bool extension(size_t count, char** fields, uint32_t now, Wire::Reply reply) {
    return job.frame(count, fields, now, reply);
}
void radarDone(void* result, STATUS status) { radar.finish(result, status, millis()); }

void pollUart() {
    wire.expire(millis());
    for (unsigned budget = 1024; budget && Serial.available(); --budget)
        wire.feed(static_cast<char>(Serial.read()), millis(), sendLine, configure, extension);
}

void startAp() {
    client.stop();
    server.close();
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_AP);
    const IPAddress address(192, 168, 4, 1);
    ap = WiFi.softAP("GHOST-Local", apKey, 1, false, 4) &&
         WiFi.softAPConfig(address, address, IPAddress(255, 255, 255, 0));
    if (ap) {
        bootId = ESP.random();
        server.begin();
    }
    else WiFi.mode(WIFI_OFF);
}

void flushResponse() {
    if (outputSize && !outputFailed)
        outputFailed = client.write(output, outputSize) != outputSize;
    outputSize = 0;
}

void emit(const char* data, size_t size) {
    while (size && !outputFailed) {
        const size_t count = std::min(size, sizeof output - outputSize);
        memcpy(output + outputSize, data, count);
        outputSize += count;
        data += count;
        size -= count;
        if (outputSize == sizeof output) flushResponse();
    }
}

void emit(const char* text) { emit(text, strlen(text)); }
void emit(char value) { emit(&value, 1); }

template<typename... Args> void format(const char* pattern, Args... args) {
    char text[512];
    const int size = snprintf(text, sizeof text, pattern, args...);
    if (size >= 0 && static_cast<size_t>(size) < sizeof text) emit(text, size);
}

void headers(int code, const char* type, int length = -1) {
    const char* reason = code == 200 ? "OK" : code == 204 ? "No Content" : "Error";
    format("HTTP/1.1 %d %s\r\nContent-Type: %s\r\n"
                  "Connection: close\r\nCache-Control: no-store\r\n"
                  "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
                  "Content-Security-Policy: default-src 'self'; base-uri 'none'; "
                  "form-action 'none'; frame-ancestors 'none'\r\n", code, reason, type);
    if (length >= 0) format("Content-Length: %d\r\n", length);
    emit("\r\n");
}

void plain(int code, const char* text = "") {
    headers(code, "text/plain; charset=utf-8", strlen(text));
    emit(text);
}

void quote(const char* data, size_t size) {
    emit('"');
    size_t start = 0;
    for (size_t i = 0; i < size; ++i) {
        const char* escape = nullptr;
        switch (data[i]) {
            case '"': escape = "\\\""; break;
            case '\\': escape = "\\\\"; break;
            case '\t': escape = "\\t"; break;
            case '\n': escape = "\\n"; break;
        }
        if (!escape) continue;
        if (i > start) emit(data + start, i - start);
        emit(escape);
        start = i + 1;
    }
    if (size > start) emit(data + start, size - start);
    emit('"');
}

void quote(const char* data) { quote(data, strlen(data)); }

void status(uint32_t now) {
    const auto& snapshot = wire.snapshot();
    headers(200, "application/json");
    format("{\"esp\":\"online\",\"boot\":%lu,\"free_heap\":%lu,\"stations\":%u,"
                  "\"agent\":\"%s\",\"updated\":", static_cast<unsigned long>(bootId),
                  static_cast<unsigned long>(ESP.getFreeHeap()), WiFi.softAPgetStationNum(),
                  wire.online(now) ? "online" : "offline");
    if (snapshot.id) quote(snapshot.time);
    else emit("null");
    emit(",\"age_ms\":");
    if (snapshot.id) format("%lu", static_cast<unsigned long>(wire.age(now)));
    else emit("null");
    emit(",\"rows\":");
    quote(snapshot.rows, snapshot.size);
    emit('}');
}

void jobStatus(uint32_t now) {
    job.expire(now);
    headers(200, "application/json");
    format("{\"available\":%s,\"id\":%lu,\"state\":", job.available(now) ? "true" : "false",
           static_cast<unsigned long>(job.id));
    quote(job.state);
    emit(",\"rows\":");
    quote(!strcmp(job.state, "done") ? job.rows : "");
    emit('}');
}

void radarStatus(uint32_t now) {
    headers(200, "application/json");
    const char* state = radar.running ? "running" : radar.failed ? "error" : radar.haveResult ? "done" : "idle";
    format("{\"state\":\"%s\",\"total\":%u,\"age_ms\":", state, radar.total);
    if (radar.haveResult) format("%lu", static_cast<unsigned long>(uint32_t(now - radar.measured)));
    else emit("null");
    emit(",\"counts\":[");
    for (unsigned i = 0; i < 14; ++i) format("%s%u", i ? "," : "", radar.channels[i]);
    emit("],\"aps\":[");
    for (unsigned i = 0; i < radar.size; ++i) {
        const auto& ap = radar.points[i];
        format("%s{\"channel\":%u,\"rssi\":%d,\"security\":%u,\"ssid\":",
               i ? "," : "", ap.channel, ap.rssi, ap.security);
        quote(ap.ssid);
        emit('}');
    }
    emit("]}");
}

void history(const User& user, uint32_t now) {
    const uint64_t readAt = uptime(now);
    headers(200, "application/json");
    format("{\"self\":%lu,\"boot\":%lu,\"nick\":", static_cast<unsigned long>(user.id),
                  static_cast<unsigned long>(bootId));
    quote(user.nick);
    emit(",\"people\":[");
    bool comma = false;
    for (const auto& person : chat.users) {
        if (!person.present(now)) continue;
        format("%s{\"id\":%lu,\"nick\":", comma ? "," : "", static_cast<unsigned long>(person.id));
        quote(person.nick);
        emit('}');
        comma = true;
    }
    emit("],\"messages\":[");
    comma = false;
    for (size_t offset = 0; offset < MaxMessages; ++offset) {
        const auto& msg = chat.messages[(chat.cursor + offset) % MaxMessages];
        if (!msg.visible(user.id)) continue;
        format("%s{\"id\":%lu,\"from\":%lu,\"to\":%lu,\"nick\":", comma ? "," : "",
                      static_cast<unsigned long>(msg.id), static_cast<unsigned long>(msg.from),
                      static_cast<unsigned long>(msg.to));
        quote(msg.nick);
        emit(",\"body\":");
        quote(msg.body);
        const uint64_t age = readAt - msg.sentAt;
        if (age <= UINT32_MAX) format(",\"age_ms\":%lu", static_cast<unsigned long>(age));
        else emit(",\"age_ms\":null");
        if (msg.replyTo) format(",\"reply_to\":%lu", static_cast<unsigned long>(msg.replyTo));
        emit('}');
        comma = true;
    }
    emit("]}");
}

void asset(const char* path, const char* type) {
    File file = mounted ? LittleFS.open(path, "r") : File();
    if (!file) return plain(!strcmp(path, "/index.html") ? 503 : 404, "Asset unavailable");
    headers(200, type, file.size());
    flushResponse();
    uint8_t bytes[768];
    while (client.connected()) {
        const auto size = file.read(bytes, sizeof bytes);
        if (outputFailed || size <= 0 || client.write(bytes, size) != static_cast<size_t>(size)) break;
        pollUart();
        yield();
    }
}

void handle(uint32_t now) {
    const char* path = request.path;
    const bool get = !strcmp(request.method, "GET");
    if (get && !strcmp(path, "/")) return asset("/index.html", "text/html; charset=utf-8");
    if (get && !strcmp(path, "/app.js")) return asset(path, "text/javascript; charset=utf-8");
    if (get && !strcmp(path, "/style.css")) return asset(path, "text/css; charset=utf-8");
    if (get && !strcmp(path, "/font")) return asset("/Reaver-Regular.otf", "font/otf");
    if (strncmp(path, "/api/", 5)) return plain(404, "Not found");
    if (!request.api) return plain(403, "X-Ghost required");
    if (get && !strcmp(path, "/api/status")) return status(now);
    if (!strcmp(path, "/api/radar")) {
        if (get) return radarStatus(now);
        if (strcmp(request.body, "scan")) return plain(400, "Invalid action");
        const int code = radar.start(now, radarDone);
        if (code != 202) return plain(code, "Radar unavailable or cooling down");
        return radarStatus(now);
    }
    if (!strcmp(path, "/api/job")) {
        if (get) return jobStatus(now);
        const int code = job.start(request.body, now);
        if (code != 202) return plain(code, code == 503 ? "Linux tools offline" : "Job rejected");
        return jobStatus(now);
    }
    if (!get && !strcmp(path, "/api/job/cancel")) {
        uint32_t id;
        if (!number(request.body, id)) return plain(400, "Invalid job");
        job.cancel(id);
        return jobStatus(now);
    }


    chat.expire(now);
    if (!get && !strcmp(path, "/api/join")) {
        if (!validText(request.body, NickSize)) return plain(400, "Invalid nickname");
        char token[33];
        uint8_t bytes[16];
        if (!ESP.random(bytes, sizeof bytes)) return plain(503, "Random source unavailable");
        for (size_t i = 0; i < sizeof bytes; ++i) snprintf(token + i * 2, 3, "%02x", bytes[i]);
        const auto* user = chat.create(request.body, token, now);
        if (!user) return plain(409, "Nickname taken or chat full");
        headers(200, "application/json");
        format("{\"token\":\"%s\"}", token);
        return;
    }
    auto* user = chat.authenticate(request.token, now);
    if (!user) return plain(401, "Session expired");
    if (get && !strcmp(path, "/api/messages")) return history(*user, now);
    if (!get && !strcmp(path, "/api/nick"))
        return chat.rename(*user, request.body) ? plain(204) : plain(409, "Nickname invalid or taken");
    const bool responding = !strcmp(path, "/api/reply");
    if (!get && (!strcmp(path, "/api/send") || responding)) {
        char* content = strchr(request.body, '\n');
        if (!content) return plain(400, "Recipient required");
        *content++ = 0;
        uint32_t to;
        if (!number(request.body, to)) return plain(400, "Invalid recipient");
        uint32_t replyTo = 0;
        if (responding) {
            char* body = strchr(content, '\n');
            if (!body) return plain(400, "Reply ID required");
            *body++ = 0;
            if (!number(content, replyTo) || !replyTo) return plain(400, "Invalid reply ID");
            content = body;
        }
        const int result = chat.send(*user, to, content, now, uptime(now), replyTo);
        return plain(result, result == 204 ? "" : "Message rejected");
    }
    plain(404, "Not found");
}

void pollHttp() {
    if (!ap) return;
    if (!client) {
        if (!server.hasClient()) return;
        client = server.accept();
        client.setTimeout(400);
        client.setNoDelay(true);
        request.~Request();
        new (&request) Request();
        outputSize = 0;
        outputFailed = false;
        clientSince = millis();
    }
    for (unsigned budget = 768; budget && client.available(); --budget) {
        const int result = request.feed(static_cast<char>(client.read()));
        if (!result) continue;
        if (result == 200) handle(millis());
        else plain(result, "Invalid HTTP request");
        flushResponse();
        client.stop();
        return;
    }
    if (uint32_t(millis() - clientSince) >= 1800) client.stop();
}
}

void setup() {
    Serial.setRxBufferSize(2048);
    Serial.begin(115200);
    WiFi.persistent(false);
    WiFi.mode(WIFI_OFF);
    LittleFSConfig fsConfig;
    fsConfig.setAutoFormat(false);
    LittleFS.setConfig(fsConfig);
    mounted = LittleFS.begin();
    File file = mounted ? LittleFS.open("/ap.key", "r") : File();
    if (file && file.size() < sizeof apKey) {
        file.read(reinterpret_cast<uint8_t*>(apKey), file.size());
        file.close();
        if (validKey(apKey)) startAp();
    }
}

void loop() {
    uptime(millis());
    pollUart();
    if (restartAp) {
        restartAp = false;
        chat.~Chat();
        new (&chat) Chat();
        startAp();
    }
    pollHttp();
    chat.expire(millis());
    radar.tick(millis());
    job.expire(millis());
    yield();
}
