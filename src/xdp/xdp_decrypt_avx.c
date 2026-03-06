#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

/* 1. ACTUALIZAMOS LA FIRMA DE LA FUNCIÓN
 * Pasamos ctx, offset y len. Todo seguro para el Verificador.
 */
extern void bpf_xdp_decrypt_payload(struct xdp_md *ctx, __u32 offset, __u32 len) __ksym;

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
    
    __u16 udp_len = __builtin_bswap16(udp->len);
    if (udp_len < sizeof(struct udphdr)) return XDP_PASS; 
    
    __u32 payload_len = udp_len - sizeof(struct udphdr);
    if (payload_len == 0 || payload_len > 9000) return XDP_PASS;


    bpf_xdp_decrypt_payload(ctx, offset, payload_len);

    udp->check = 0;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";