#pragma once

// The SDK callback owns its linked list. The application copies only bounded AP metadata.
extern "C" {
#include <user_interface.h>
}
#include "wire.h"

namespace ghost {
struct AccessPoint {
    char ssid[33]{};
    int8_t rssi = 0;
    uint8_t channel = 0, security = 0;
};
class Radar {
public:
    AccessPoint points[18];
    uint16_t channels[14]{}, total = 0;
    uint8_t size = 0;
    bool haveResult = false, running = false, failed = false;
    bool needsApMode = false, attempted = false;
    uint32_t started = 0, measured = 0;

    int start(uint32_t now, scan_done_cb_t callback) {
        if (running || (attempted && uint32_t(now - started) < 15000)) return 429;
        if (ESP.getFreeHeap() < 14000) return 503;
        attempted = true;
        started = now;
        failed = false;
        // Set this before enabling station mode, including on previously provisioned boards.
        if (wifi_station_get_auto_connect() && !wifi_station_set_auto_connect(0)) {
            failed = true;
            return 503;
        }
        if (!WiFi.mode(WIFI_AP_STA)) { failed = true; return 503; }
        wifi_station_set_reconnect_policy(false);
        wifi_station_disconnect();
        scan_config config{};
        config.scan_type = WIFI_SCAN_TYPE_PASSIVE;
        config.scan_time.passive = 105;
        running = wifi_station_scan(&config, callback);
        if (!running) { failed = true; needsApMode = true; return 503; }
        return 202;
    }

    void finish(void* head, int status, uint32_t now) {
        if (!running) return;
        running = false;
        needsApMode = true;
        failed = status != OK;
        if (failed) return;
        memset(channels, 0, sizeof channels);
        total = size = 0;
        for (auto* entry = static_cast<bss_info*>(head); entry && total < 2048; entry = STAILQ_NEXT(entry, next)) {
            if (entry->channel < 1 || entry->channel > 14) continue;
            ++total;
            ++channels[entry->channel - 1];
            size_t slot = size;
            if (size != 18) ++size;
            else {
                slot = 0;
                for (size_t i = 1; i < size; ++i) if (points[i].rssi < points[slot].rssi) slot = i;
                if (entry->rssi <= points[slot].rssi) continue;
            }
            auto& out = points[slot];
            const size_t count = entry->ssid_len < 32 ? entry->ssid_len : 32;
            memcpy(out.ssid, entry->ssid, count);
            out.ssid[count] = 0;
            if (!utf8(out.ssid)) strcpy(out.ssid, "[UTF-8 unavailable]");
            out.rssi = entry->rssi;
            out.channel = entry->channel;
            out.security = entry->authmode;
        }
        haveResult = true;
        measured = now;
    }

    void tick(uint32_t now) {
        if (running && uint32_t(now - started) > 8000) {
            running = false;
            failed = true;
            needsApMode = true;
        }
        if (needsApMode) {
            needsApMode = false;
            WiFi.mode(WIFI_AP);
        }
    }
};
}
