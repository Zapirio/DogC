#pragma once
typedef struct sim_netif esp_netif_t;
esp_netif_t* esp_netif_get_handle_from_ifkey(const char* key);
