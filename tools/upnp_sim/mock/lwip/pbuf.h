#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef uint16_t u16_t;
typedef enum { PBUF_TRANSPORT } pbuf_layer;
typedef enum { PBUF_RAM } pbuf_type;
struct pbuf { void* payload; u16_t len; };
struct pbuf* pbuf_alloc(pbuf_layer l, u16_t len, pbuf_type t);
void pbuf_free(struct pbuf* p);
u16_t pbuf_copy_partial(const struct pbuf* p, void* buf, u16_t len, u16_t offset);
#ifdef __cplusplus
}
#endif
