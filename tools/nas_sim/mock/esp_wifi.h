#pragma once
#include "side.h"
#include <stdint.h>
typedef enum { WIFI_IF_STA = 0, WIFI_IF_AP = 1 } wifi_interface_t;
typedef enum { WIFI_SECOND_CHAN_NONE = 0 } wifi_second_chan_t;
#define esp_wifi_set_channel SIM_SIDE(esp_wifi_set_channel)
#define esp_wifi_get_channel SIM_SIDE(esp_wifi_get_channel)
int esp_wifi_set_channel(uint8_t ch, wifi_second_chan_t s);
int esp_wifi_get_channel(uint8_t* ch, wifi_second_chan_t* s);
