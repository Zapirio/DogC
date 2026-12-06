#pragma once
#include "side.h"
#include "esp_wifi.h"
#include <stdint.h>
#include <stddef.h>
typedef struct { uint8_t* src_addr; uint8_t* des_addr; void* rx_ctrl; } esp_now_recv_info_t;
typedef struct { uint8_t peer_addr[6]; uint8_t channel; wifi_interface_t ifidx; bool encrypt; } esp_now_peer_info_t;
typedef void (*esp_now_recv_cb_t)(const esp_now_recv_info_t*, const uint8_t*, int);
// Send callback (IDF 5.5): SUCCESS = the receiver's Wi-Fi chip acknowledged the frame
typedef enum { ESP_NOW_SEND_SUCCESS = 0, ESP_NOW_SEND_FAIL } esp_now_send_status_t;
typedef struct { uint8_t* des_addr; uint8_t* src_addr; } esp_now_send_info_t;
typedef void (*esp_now_send_cb_t)(const esp_now_send_info_t*, esp_now_send_status_t);
#define esp_now_register_send_cb   SIM_SIDE(esp_now_register_send_cb)
#define esp_now_unregister_send_cb SIM_SIDE(esp_now_unregister_send_cb)
int esp_now_register_send_cb(esp_now_send_cb_t cb);
int esp_now_unregister_send_cb();
#define esp_now_init              SIM_SIDE(esp_now_init)
#define esp_now_deinit            SIM_SIDE(esp_now_deinit)
#define esp_now_register_recv_cb  SIM_SIDE(esp_now_register_recv_cb)
#define esp_now_unregister_recv_cb SIM_SIDE(esp_now_unregister_recv_cb)
#define esp_now_add_peer          SIM_SIDE(esp_now_add_peer)
#define esp_now_mod_peer          SIM_SIDE(esp_now_mod_peer)
#define esp_now_del_peer          SIM_SIDE(esp_now_del_peer)
#define esp_now_is_peer_exist     SIM_SIDE(esp_now_is_peer_exist)
#define esp_now_fetch_peer        SIM_SIDE(esp_now_fetch_peer)
#define esp_now_send              SIM_SIDE(esp_now_send)
int esp_now_init();
int esp_now_deinit();
int esp_now_register_recv_cb(esp_now_recv_cb_t cb);
int esp_now_unregister_recv_cb();
int esp_now_add_peer(const esp_now_peer_info_t* p);
int esp_now_mod_peer(const esp_now_peer_info_t* p);
int esp_now_del_peer(const uint8_t* mac);
bool esp_now_is_peer_exist(const uint8_t* mac);
int esp_now_fetch_peer(bool first, esp_now_peer_info_t* p);
int esp_now_send(const uint8_t* mac, const uint8_t* data, size_t len);
