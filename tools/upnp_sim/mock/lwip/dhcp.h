#pragma once
#include <stdint.h>
#include "lwip/netif.h"
// Just what dhcp_watch.cpp reads: is there a lease, and which server gave it
typedef struct { uint32_t addr; } ip4_addr_t;
typedef struct { ip4_addr_t u_addr; } ip_addr_t;
struct dhcp { ip_addr_t server_ip_addr; };
#define ip_2_ip4(a) (&(a)->u_addr)
#define ip4_addr_get_u32(a) ((a)->addr)
#ifdef __cplusplus
extern "C" {
#endif
int dhcp_supplied_address(const struct netif* n);
struct dhcp* sim_dhcp_data(struct netif* n);
#ifdef __cplusplus
}
#endif
#define netif_dhcp_data(n) sim_dhcp_data(n)
