#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

#define KEY 0xAA

struct decrypt_ctx {
    struct xdp_md *ctx;
    __u32 payload_offset;
};

static int decrypt_callback(__u32 index, void *data) {
    struct decrypt_ctx *loop_ctx = data;
    struct xdp_md *ctx = loop_ctx->ctx;

    // 1. Calculamos el offset
    __u32 current_offset = loop_ctx->payload_offset + index;

    // --- LA LÍNEA MÁGICA PARA EL VERIFICADOR ---
    // Le aseguramos que el offset jamás será una locura.
    // 9000 es un límite seguro para paquetes de red (Jumbo frames).
    if (current_offset > 9000) {
        return 1; // Abortar
    }

    unsigned char *data_start = (unsigned char *)(long)ctx->data;
    unsigned char *data_end   = (unsigned char *)(long)ctx->data_end;

    // 2. Ahora el Verificador sabe que current_offset está entre 0 y 9000. 
    // Por tanto, 'p' no va a desbordar catastróficamente la memoria.
    unsigned char *p = data_start + current_offset;

    // 3. Comprobación final contra el final real del paquete
    if ((void *)(p + 1) > (void *)data_end) {
        return 1; 
    }

    // 4. ¡Desencriptamos!
    *p = *p ^ KEY; 

    return 0;
}

SEC("xdp")
int xdp_desencriptador_moderno(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP) return XDP_PASS;

    __u32 ip_hlen = ip->ihl * 4;
    
    struct udphdr *udp = (void *)ip + ip_hlen;
    if ((void *)(udp + 1) > data_end) return XDP_PASS;
    if (udp->dest != __constant_htons(8080)) return XDP_PASS;

    __u32 offset = sizeof(struct ethhdr) + ip_hlen + sizeof(struct udphdr);

    if ((unsigned char *)data + offset > (unsigned char *)data_end) return XDP_PASS;

    __u16 udp_len = __builtin_bswap16(udp->len);
    if (udp_len < sizeof(struct udphdr)) return XDP_PASS; 
    
    __u32 payload_len = udp_len - sizeof(struct udphdr);

    if (payload_len == 0 || payload_len > 9000) return XDP_PASS;

    if ((unsigned char *)data + offset + payload_len > (unsigned char *)data_end) {
        return XDP_PASS; 
    }

    struct decrypt_ctx loop_ctx = {
        .ctx = ctx,
        .payload_offset = offset,
    };

    bpf_loop(payload_len, decrypt_callback, &loop_ctx, 0);

    udp->check = 0;

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";