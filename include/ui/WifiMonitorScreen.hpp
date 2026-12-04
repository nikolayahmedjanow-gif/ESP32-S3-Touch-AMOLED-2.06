// ============================================================================
// WifiMonitorScreen.hpp — Passive 802.11 Wi-Fi Monitor & PCAP Recorder.
// ============================================================================
#pragma once

#include "ui/App.hpp"
#include "hal/Hal.hpp"
#include <lvgl.h>
#include <cstdint>

namespace ui {

class WifiMonitorScreen final : public App {
public:
    explicit WifiMonitorScreen(hal::Hal& hal) : hal_(hal) {}

    const char* title() const override { return "Wi-Fi Монитор"; }
    const char* icon() const override { return LV_SYMBOL_WIFI; }
    uint32_t accent() const override { return 0x00E676; }

    void create(AppHost* host) override;
    void show() override;
    void hide() override;

private:
    static void lock_btn_cb(lv_event_t* e);
    static void ui_timer_cb(lv_timer_t* t);
    void onUiTick();
    void playAlertBeep();

    hal::Hal& hal_;
    lv_timer_t* ui_timer_ = nullptr;

    lv_obj_t* top_bar_ = nullptr;
    lv_obj_t* lbl_ch_ = nullptr;
    lv_obj_t* btn_lock_ = nullptr;
    lv_obj_t* lbl_lock_ = nullptr;
    lv_obj_t* lbl_eapol_ = nullptr;
    lv_obj_t* lbl_deauth_ = nullptr;
    lv_obj_t* lbl_pcap_ = nullptr;
    lv_obj_t* net_list_ = nullptr;

    uint32_t last_eapol_alert_ = 0;
    uint8_t flash_ticks_ = 0;
};

} // namespace ui
