#pragma once
// The few lwIP UDP calls of the active DHCP check (dhcp_watch.cpp), for the PC
#include "lwip/pbuf.h"
#include "lwip/dhcp.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef int8_t err_t;
#define ERR_OK 0
#define ERR_USE (-8)
#define SOF_REUSEADDR 0x04
#define SOF_BROADCAST 0x20
struct udp_pcb;
typedef void (*udp_recv_fn)(void* arg, struct udp_pcb* pcb, struct pbuf* p, const ip_addr_t* addr, u16_t port);
struct udp_pcb { struct udp_pcb* next; u16_t local_port; uint8_t so_options; udp_recv_fn recv; };
extern struct udp_pcb* udp_pcbs;
extern const ip_addr_t sim_ip_any, sim_ip_bcast;
#define IP_ADDR_ANY (&sim_ip_any)
#define IP_ADDR_BROADCAST (&sim_ip_bcast)
#define ip_set_option(pcb, opt)   ((pcb)->so_options |= (opt))
#define ip_reset_option(pcb, opt) ((pcb)->so_options &= ~(opt))
#define ip_get_option(pcb, opt)   (((pcb)->so_options & (opt)) != 0)
struct udp_pcb* udp_new(void);
err_t udp_bind(struct udp_pcb* pcb, const ip_addr_t* ip, u16_t port);
void  udp_recv(struct udp_pcb* pcb, udp_recv_fn fn, void* arg);
void  udp_remove(struct udp_pcb* pcb);
err_t udp_sendto_if(struct udp_pcb* pcb, struct pbuf* p, const ip_addr_t* dst, u16_t port, struct netif* nif);
#ifdef __cplusplus
}
#endif
