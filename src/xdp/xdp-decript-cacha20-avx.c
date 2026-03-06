#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

// 1. Definimos la estructura exacta que espera tu kfunc
struct chacha_state {
    __u32 state[16];
};

// 2. Declaramos tu kfunc externa para que libbpf la resuelva en el kernel
extern void bpf_xdp_decrypt_chacha20(struct xdp_md *ctx, __u32 offset, __u32 len, struct chacha_state *st) __ksym;

SEC("xdp")
int xdp_desencriptador_chacha20(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // --- Parsing de Cabeceras ---
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP) return XDP_PASS;

    __u32 ip_hlen = ip->ihl * 4;
    struct udphdr *udp = (void *)ip + ip_hlen;
    if ((void *)(udp + 1) > data_end) return XDP_PASS;
    
    // Filtramos por puerto
    if (udp->dest != __constant_htons(8080)) return XDP_PASS;

    // Calculamos inicio del payload
    __u32 offset = sizeof(struct ethhdr) + ip_hlen + sizeof(struct udphdr);
    if ((unsigned char *)data + offset > (unsigned char *)data_end) return XDP_PASS;

    // Calculamos tamaño del payload
    __u16 udp_len = __builtin_bswap16(udp->len);
    if (udp_len < sizeof(struct udphdr)) return XDP_PASS; 
    
    __u32 payload_len = udp_len - sizeof(struct udphdr);
    if (payload_len == 0 || payload_len > 9000) return XDP_PASS;
    if ((unsigned char *)data + offset + payload_len > (unsigned char *)data_end) return XDP_PASS;

    // --- Preparación del Estado y Llamada a la kfunc ---
    
    // Inicializamos el estado en la pila (stack) de eBPF
    struct chacha_state st = {
        .state = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, // Constantes
            0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, // Key
            0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c, // Key
            0x00000001,                                     // Contador
            0x00000000, 0x4a000000, 0x00000000              // Nonce
        }
    };


    bpf_xdp_decrypt_chacha20(ctx, offset, payload_len, &st);

    // Invalidamos el checksum UDP porque hemos modificado el payload
    udp->check = 0; 

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
