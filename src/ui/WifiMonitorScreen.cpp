// ============================================================================
// WifiMonitorScreen.cpp — Passive 802.11 Wi-Fi Monitor & PCAP Recorder.
// ============================================================================
#include "ui/WifiMonitorScreen.hpp"
#include "core/Logger.hpp"
#include "core/PwrState.hpp"
#include "ui/fonts.h"

#include <Arduino.h>
#include <FS.h>
#include <SD_MMC.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/ringbuf.h>
#include <freertos/task.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace ui {

namespace {

constexpr const char* kTag = "WifiMon";
constexpr size_t kRingBufBytes = 32768;
constexpr size_t kMaxSnapLen = 1600;
constexpr size_t kMaxNetworks = 24;

struct NetEntry {
    uint8_t bssid[6];
    char ssid[33];
    int8_t rssi;
    uint8_t channel;
    uint32_t last_seen_ms;
    bool has_eapol;
};

#pragma pack(push, 1)
struct PcapGlobalHdr {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapRecHdr {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};
#pragma pack(pop)

RingbufHandle_t s_rb = nullptr;
TaskHandle_t s_writer_task = nullptr;
portMUX_TYPE s_net_mux = portMUX_INITIALIZER_UNLOCKED;

NetEntry s_nets[kMaxNetworks];
size_t s_net_count = 0;

std::atomic<bool> s_running{false};
std::atomic<bool> s_ch_locked{false};
std::atomic<uint8_t> s_cur_ch{1};
std::atomic<uint32_t> s_eapol_cnt{0};
std::atomic<uint32_t> s_deauth_cnt{0};
std::atomic<uint32_t> s_pcap_pkts{0};
char s_pcap_name[32] = "Нет SD";

void upsertNetwork(const uint8_t* bssid, const char* ssid, int8_t rssi, uint8_t ch, bool eapol) {
    const uint32_t now = millis();
    portENTER_CRITICAL(&s_net_mux);
    int idx = -1;
    for (size_t i = 0; i < s_net_count; ++i) {
        if (memcmp(s_nets[i].bssid, bssid, 6) == 0) {
            idx = static_cast<int>(i);
            break;
        }
    }
    if (idx < 0) {
        if (s_net_count < kMaxNetworks) {
            idx = static_cast<int>(s_net_count++);
        } else {
            uint32_t oldest = UINT32_MAX;
            for (size_t i = 0; i < kMaxNetworks; ++i) {
                if (s_nets[i].last_seen_ms < oldest) {
                    oldest = s_nets[i].last_seen_ms;
                    idx = static_cast<int>(i);
                }
            }
        }
        memset(&s_nets[idx], 0, sizeof(NetEntry));
        memcpy(s_nets[idx].bssid, bssid, 6);
    }
    if (ssid && ssid[0] != '\0') {
        strncpy(s_nets[idx].ssid, ssid, 32);
        s_nets[idx].ssid[32] = '\0';
    }
    s_nets[idx].rssi = rssi;
    if (ch >= 1 && ch <= 14) s_nets[idx].channel = ch;
    s_nets[idx].last_seen_ms = now;
    if (eapol) s_nets[idx].has_eapol = true;
    portEXIT_CRITICAL(&s_net_mux);
}

bool isEapolFrame(const uint8_t* payload, uint16_t len) {
    if (len < 32) return false;
    const uint16_t fc = payload[0] | (payload[1] << 8);
    const uint8_t ftype = (fc >> 2) & 0x03;
    if (ftype != 2) return false; // Data frame only
    const uint8_t subtype = (fc >> 4) & 0x0F;
    const bool to_ds = (fc >> 8) & 0x01;
    const bool from_ds = (fc >> 9) & 0x01;
    size_t hdr_len = 24;
    if (to_ds && from_ds) hdr_len += 6;
    if (subtype & 0x08) hdr_len += 2; // QoS
    if (fc & 0x8000) hdr_len += 4;    // HTC
    if (len < hdr_len + 8) return false;
    // LLC/SNAP header for 802.1X EAPOL (EtherType 0x888E)
    const uint8_t* llc = payload + hdr_len;
    return llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03 &&
           llc[6] == 0x88 && llc[7] == 0x8E;
}

void IRAM_ATTR sniffer_cb(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_running.load(std::memory_order_relaxed) || !buf) return;
    if (type == WIFI_PKT_MISC) return;

    const auto* pkt = static_cast<wifi_promiscuous_pkt_t*>(buf);
    const uint8_t* data = pkt->payload;
    uint16_t len = pkt->rx_ctrl.sig_len;
    if (len > 4) len -= 4; // Strip trailing FCS
    if (len < 10 || len > kMaxSnapLen) return;

    const uint16_t fc = data[0] | (data[1] << 8);
    const uint8_t ftype = (fc >> 2) & 0x03;
    const uint8_t subtype = (fc >> 4) & 0x0F;
    const int8_t rssi = pkt->rx_ctrl.rssi;
    const uint8_t ch = pkt->rx_ctrl.channel;

    // Management frames: Beacon (8), ProbeResp (5), Deauth (12), Disassoc (10)
    if (ftype == 0 && len >= 24) {
        if (subtype == 12 || subtype == 10) {
            s_deauth_cnt.fetch_add(1, std::memory_order_relaxed);
        } else if ((subtype == 8 || subtype == 5) && len >= 38) {
            const uint8_t* bssid = data + 16;
            char ssid[33] = {0};
            uint8_t ds_ch = ch;
            size_t pos = 36;
            while (pos + 2 <= len) {
                const uint8_t tag = data[pos];
                const uint8_t tlen = data[pos + 1];
                if (pos + 2 + tlen > len) break;
                if (tag == 0 && tlen > 0 && tlen <= 32) {
                    memcpy(ssid, data + pos + 2, tlen);
                    ssid[tlen] = '\0';
                } else if (tag == 3 && tlen == 1) {
                    ds_ch = data[pos + 2];
                }
                pos += 2 + tlen;
            }
            upsertNetwork(bssid, ssid, rssi, ds_ch, false);
        }
    } else if (ftype == 2 && len >= 24) {
        if (isEapolFrame(data, len)) {
            s_eapol_cnt.fetch_add(1, std::memory_order_relaxed);
            const bool to_ds = (fc >> 8) & 0x01;
                       const uint8_t* bssid = to_ds ? (data + 4) : (data + 10);
            upsertNetwork(bssid, nullptr, rssi, ch, true);
        }
    }

        if (s_rb) {
        uint8_t frame_buf[sizeof(PcapRecHdr) + kMaxSnapLen];
        auto* hdr = reinterpret_cast<PcapRecHdr*>(frame_buf);
        const uint64_t us = esp_timer_get_time();
        hdr->ts_sec = static_cast<uint32_t>(us / 1000000ULL);
        hdr->ts_usec = static_cast<uint32_t>(us % 1000000ULL);
        hdr->incl_len = len;
        hdr->orig_len = len;
        memcpy(frame_buf + sizeof(PcapRecHdr), data, len);
        xRingbufferSend(s_rb, frame_buf, sizeof(PcapRecHdr) + len, 0);
    }

}
 
       void pcap_writer_task(void* arg) {
    File pcap_file;
    if (SD_MMC.cardType() != CARD_NONE) {
        if (!SD_MMC.exists("/pcap")) SD_MMC.mkdir("/pcap");
        for (int i = 1; i <= 9999; ++i) {
            char path[32];
            snprintf(path, sizeof(path), "/pcap/cap_%04d.pcap", i);
            if (!SD_MMC.exists(path)) {
                pcap_file = SD_MMC.open(path, FILE_WRITE);
                if (pcap_file) {
                    PcapGlobalHdr ghdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 105};
                    pcap_file.write(reinterpret_cast<const uint8_t*>(&ghdr), sizeof(ghdr));
                    pcap_file.flush();
                    snprintf(s_pcap_name, sizeof(s_pcap_name), "cap_%04d.pcap", i);
                }
                break;
            }
        }
    } else {
        snprintf(s_pcap_name, sizeof(s_pcap_name), "Нет SD-карты");
    }

    uint32_t last_hop_ms = millis();
    uint32_t last_flush_ms = millis();
    uint8_t ch = 1;
    esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    s_cur_ch.store(ch);

    while (s_running.load()) {
        size_t item_size = 0;
        void* item = xRingbufferReceive(s_rb, &item_size, pdMS_TO_TICKS(50));
        if (item) {
            if (pcap_file) {
                pcap_file.write(static_cast<const uint8_t*>(item), item_size);
                s_pcap_pkts.fetch_add(1, std::memory_order_relaxed);
            }
            vRingbufferReturnItem(s_rb, item);
        }

        const uint32_t now = millis();
        if (pcap_file && (now - last_flush_ms) >= 1500) {
            pcap_file.flush();
            last_flush_ms = now;
        }
        if (!s_ch_locked.load() && (now - last_hop_ms) >= 350) {
            ch = (ch % 13) + 1;
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            s_cur_ch.store(ch);
            last_hop_ms = now;
        }
    }

    if (pcap_file) {
        pcap_file.flush();
        pcap_file.close();
    }
    s_writer_task = nullptr;
    vTaskDelete(nullptr);
}

void startSniffer() {
    if (s_running.load()) return;
    core::pwr::wifiMonitorActive.store(true);
    WiFi.softAPdisconnect(true);
    WiFi.disconnect(true, false);
    WiFi.mode(WIFI_STA);
    delay(50);

    portENTER_CRITICAL(&s_net_mux);
    s_net_count = 0;
    portEXIT_CRITICAL(&s_net_mux);

    s_eapol_cnt.store(0);
    s_deauth_cnt.store(0);
    s_pcap_pkts.store(0);
    s_ch_locked.store(false);
    s_cur_ch.store(1);

    if (!s_rb) s_rb = xRingbufferCreate(kRingBufBytes, RINGBUF_TYPE_NOSPLIT);
    s_running.store(true);

    wifi_promiscuous_filter_t filt{};
    filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
    esp_wifi_set_promiscuous(true);

    xTaskCreatePinnedToCore(pcap_writer_task, "pcap_wr", 4096, nullptr, 2, &s_writer_task, 0);
    LOGI(kTag, "Passive monitor started");
}

void stopSniffer() {
    if (!s_running.load()) return;
    s_running.store(false);
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(nullptr);

    for (int i = 0; i < 20 && s_writer_task != nullptr; ++i) {
        delay(25);
    }
    if (s_rb) {
        vRingbufferDelete(s_rb);
        s_rb = nullptr;
    }
    core::pwr::wifiMonitorActive.store(false);
    LOGI(kTag, "Passive monitor stopped");
}

} // namespace
void WifiMonitorScreen::create(AppHost* host) {
   void WifiMonitorScreen::create(AppHost* host) {
    App::create(host);
    lv_obj_set_style_bg_color(root_, lv_color_hex(0x0B0F14), 0);
    lv_obj_set_style_pad_all(root_, 12, 0);

    top_bar_ = lv_obj_create(root_);
    lv_obj_set_size(top_bar_, 386, 54);
    lv_obj_align(top_bar_, LV_ALIGN_TOP_MID, 0, 8);
    lv_obj_set_style_bg_color(top_bar_, lv_color_hex(0x161E29), 0);
    lv_obj_set_style_border_width(top_bar_, 0, 0);
    lv_obj_set_style_radius(top_bar_, 12, 0);
    lv_obj_clear_flag(top_bar_, LV_OBJ_FLAG_SCROLLABLE);

    lbl_ch_ = lv_label_create(top_bar_);
    lv_obj_set_style_text_font(lbl_ch_, &ui_font_ru_20, 0);
    lv_obj_set_style_text_color(lbl_ch_, lv_color_hex(0x00E676), 0);
    lv_label_set_text(lbl_ch_, "CH: 1 (SCAN)");
    lv_obj_align(lbl_ch_, LV_ALIGN_LEFT_MID, 4, 0);
    btn_lock_ = lv_btn_create(top_bar_);
    lv_obj_set_size(btn_lock_, 126, 38);
    lv_obj_align(btn_lock_, LV_ALIGN_RIGHT_MID, -2, 0);
    lv_obj_set_style_bg_color(btn_lock_, lv_color_hex(0x263238), 0);
    lv_obj_add_event_cb(btn_lock_, lock_btn_cb, LV_EVENT_CLICKED, this);

    lbl_lock_ = lv_label_create(btn_lock_);
    lv_obj_set_style_text_font(lbl_lock_, &ui_font_ru_16, 0);
    lv_label_set_text(lbl_lock_, "Lock CH");
    lv_obj_center(lbl_lock_);

    lv_obj_t* stat_box = lv_obj_create(root_);
    lv_obj_set_size(stat_box, 386, 68);
    lv_obj_align(stat_box, LV_ALIGN_TOP_MID, 0, 70);
    lv_obj_set_style_bg_color(stat_box, lv_color_hex(0x131922), 0);
    lv_obj_set_style_border_width(stat_box, 0, 0);
    lv_obj_set_style_radius(stat_box, 12, 0);
    lv_obj_clear_flag(stat_box, LV_OBJ_FLAG_SCROLLABLE);

    lbl_eapol_ = lv_label_create(stat_box);
    lv_obj_set_style_text_font(lbl_eapol_, &ui_font_ru_20, 0);
    lv_obj_set_style_text_color(lbl_eapol_, lv_color_hex(0xFFD54F), 0);
    lv_label_set_text(lbl_eapol_, "EAPOL: 0");
    lv_obj_align(lbl_eapol_, LV_ALIGN_TOP_LEFT, 4, -4);

    lbl_deauth_ = lv_label_create(stat_box);
    lv_obj_set_style_text_font(lbl_deauth_, &ui_font_ru_20, 0);
    lv_obj_set_style_text_color(lbl_deauth_, lv_color_hex(0xFF5252), 0);
    lv_label_set_text(lbl_deauth_, "Deauth: 0");
    lv_obj_align(lbl_deauth_, LV_ALIGN_TOP_RIGHT, -4, -4);

    lbl_pcap_ = lv_label_create(stat_box);
    lv_obj_set_style_text_font(lbl_pcap_, &ui_font_ru_16, 0);
    lv_obj_set_style_text_color(lbl_pcap_, lv_color_hex(0x90A4AE), 0);
    lv_label_set_text(lbl_pcap_, "PCAP: ожидание...");
    lv_obj_align(lbl_pcap_, LV_ALIGN_BOTTOM_LEFT, 4, 4);

    net_list_ = lv_obj_create(root_);
    lv_obj_set_size(net_list_, 386, 336);
    lv_obj_align(net_list_, LV_ALIGN_TOP_MID, 0, 146);
    lv_obj_set_style_bg_color(net_list_, lv_color_hex(0x0E131A), 0);
    lv_obj_set_style_border_width(net_list_, 0, 0);
    lv_obj_set_style_radius(net_list_, 12, 0);
    lv_obj_set_flex_flow(net_list_, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_style_pad_row(net_list_, 6, 0);
}
void WifiMonitorScreen::show() {
    App::show();
    last_eapol_alert_ = 0;
    flash_ticks_ = 0;
    startSniffer();
    if (!ui_timer_) {
        ui_timer_ = lv_timer_create(ui_timer_cb, 400, this);
    }
}

void WifiMonitorScreen::hide() {
    if (ui_timer_) {
        lv_timer_del(ui_timer_);
        ui_timer_ = nullptr;
    }
    stopSniffer();
    App::hide();
}

void WifiMonitorScreen::lock_btn_cb(lv_event_t* e) {
    auto* self = static_cast<WifiMonitorScreen*>(lv_event_get_user_data(e));
    if (!self) return;
    const bool locked = !s_ch_locked.load();
    s_ch_locked.store(locked);
    lv_label_set_text(self->lbl_lock_, locked ? "Unlock CH" : "Lock CH");
    lv_obj_set_style_bg_color(self->btn_lock_,
        lv_color_hex(locked ? 0xD84315 : 0x263238), 0);
}

void WifiMonitorScreen::ui_timer_cb(lv_timer_t* t) {
    auto* self = static_cast<WifiMonitorScreen*>(lv_timer_get_user_data(t));
    if (self) self->onUiTick();
}

void WifiMonitorScreen::playAlertBeep() {
    int16_t pcm[800];
    for (size_t i = 0; i < 800; ++i) {
        pcm[i] = static_cast<int16_t>(11000.0f * sinf(2.0f * 3.1415926f * 1350.0f * i / 16000.0f));
    }
    hal_.audio.playPcm(pcm, 800);
    hal_.audio.paEnable(false);
}

void WifiMonitorScreen::onUiTick() {
    const uint8_t ch = s_cur_ch.load();
    const bool locked = s_ch_locked.load();
    const uint32_t eapol = s_eapol_cnt.load();
    const uint32_t deauth = s_deauth_cnt.load();
    const uint32_t pkts = s_pcap_pkts.load();

    if (eapol > last_eapol_alert_) {
        last_eapol_alert_ = eapol;
        flash_ticks_ = 3;
        playAlertBeep();
    }
    if (flash_ticks_ > 0) {
        --flash_ticks_;
        lv_obj_set_style_bg_color(root_,
            lv_color_hex((flash_ticks_ % 2) ? 0x2E7D32 : 0x0B0F14), 0);
    }

    char buf[64];
    snprintf(buf, sizeof(buf), "CH: %u %s", ch, locked ? "[LOCK]" : "[SCAN]");
    lv_label_set_text(lbl_ch_, buf);

    snprintf(buf, sizeof(buf), "EAPOL: %lu", static_cast<unsigned long>(eapol));
    lv_label_set_text(lbl_eapol_, buf);

    snprintf(buf, sizeof(buf), "Deauth: %lu", static_cast<unsigned long>(deauth));
    lv_label_set_text(lbl_deauth_, buf);

    snprintf(buf, sizeof(buf), "SD: %s (%lu pkts)", s_pcap_name, static_cast<unsigned long>(pkts));
    lv_label_set_text(lbl_pcap_, buf);

    NetEntry copy[kMaxNetworks];
    size_t count = 0;
    portENTER_CRITICAL(&s_net_mux);
    count = s_net_count;
    memcpy(copy, s_nets, count * sizeof(NetEntry));
    portEXIT_CRITICAL(&s_net_mux);

    for (size_t i = 0; i < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            if (copy[j].rssi > copy[i].rssi) {
                NetEntry tmp = copy[i];
                copy[i] = copy[j];
                copy[j] = tmp;
            }
        }
    }

    lv_obj_clean(net_list_);
    const size_t show_n = count > 10 ? 10 : count;
    for (size_t i = 0; i < show_n; ++i) {
        lv_obj_t* row = lv_obj_create(net_list_);
        lv_obj_set_size(row, 360, 42);
        lv_obj_set_style_bg_color(row, lv_color_hex(copy[i].has_eapol ? 0x1B3B2B : 0x161E29), 0);
        lv_obj_set_style_border_width(row, 0, 0);
        lv_obj_set_style_radius(row, 8, 0);
        lv_obj_clear_flag(row, LV_OBJ_FLAG_SCROLLABLE);

        lv_obj_t* lbl = lv_label_create(row);
        lv_obj_set_style_text_font(lbl, &ui_font_ru_16, 0);
        lv_obj_set_style_text_color(lbl, lv_color_hex(copy[i].has_eapol ? 0x69F0AE : 0xECEFF1), 0);
        const char* name = copy[i].ssid[0] ? copy[i].ssid : "<hidden>";
        snprintf(buf, sizeof(buf), "%s [CH%u] %ddBm", name, copy[i].channel, copy[i].rssi);
        lv_label_set_text(lbl, buf);
        lv_obj_align(lbl, LV_ALIGN_LEFT_MID, 2, 0);
    }
}

} // namespace ui
