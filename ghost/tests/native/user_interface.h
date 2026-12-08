#pragma once
#define STAILQ_NEXT(item, field) ((item)->field)
enum STATUS { OK };
using scan_done_cb_t = void (*)(void*, STATUS);
enum { WIFI_SCAN_TYPE_PASSIVE };
struct bss_info {
    bss_info* next;
    uint8_t ssid[32], ssid_len, channel;
    int8_t rssi;
    uint8_t authmode;
};
struct scan_config { int scan_type; struct { unsigned passive; } scan_time; };
static inline int wifi_station_get_auto_connect() { return 0; }
static inline bool wifi_station_set_auto_connect(int) { return true; }
static inline bool wifi_station_set_reconnect_policy(bool) { return true; }
static inline void wifi_station_disconnect() {}
static inline bool wifi_station_scan(scan_config* config, scan_done_cb_t callback) {
    if (config->scan_type != WIFI_SCAN_TYPE_PASSIVE) return false;
    extern bss_info* fixture_scan;
    static bss_info last{nullptr, "GHOST fixture open", 18, 11, -80, 0};
    static bss_info first{&last, "GHOST fixture WPA2", 18, 1, -56, 3};
    // Delivery after start, like the firmware SDK.
    extern scan_done_cb_t pending_scan;
    fixture_scan = &first;
    pending_scan = callback;
    return true;
}
