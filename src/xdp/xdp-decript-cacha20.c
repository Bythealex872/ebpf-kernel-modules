#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QUARTERROUND(a, b, c, d) \
    a += b; d ^= a; d = ROTL(d, 16); \
    c += d; b ^= c; b = ROTL(b, 12); \
    a += b; d ^= a; d = ROTL(d, 8);  \
    c += d; b ^= c; b = ROTL(b, 7);

// Contexto que pasaremos a cada iteración del bucle
struct chacha_ctx {
    struct xdp_md *ctx;
    __u32 payload_offset;
    __u32 payload_len;
    __u32 state[16];      // Estado inicial (Key, Nonce)
};

// Genera 64 bytes de Keystream para el bloque actual
static __always_inline void chacha20_block(__u32 state[16], __u8 keystream[64]) {
    __u32 ws[16];
    
    #pragma unroll
    for (int i = 0; i < 16; i++) ws[i] = state[i];

    #pragma unroll
    for (int i = 0; i < 10; i++) {
        QUARTERROUND(ws[0], ws[4], ws[8],  ws[12]);
        QUARTERROUND(ws[1], ws[5], ws[9],  ws[13]);
        QUARTERROUND(ws[2], ws[6], ws[10], ws[14]);
        QUARTERROUND(ws[3], ws[7], ws[11], ws[15]);
        QUARTERROUND(ws[0], ws[5], ws[10], ws[15]);
        QUARTERROUND(ws[1], ws[6], ws[11], ws[12]);
        QUARTERROUND(ws[2], ws[7], ws[8],  ws[13]);
        QUARTERROUND(ws[3], ws[4], ws[9],  ws[14]);
    }

    #pragma unroll
    for (int i = 0; i < 16; i++) ws[i] += state[i];

    __u32 *ks32 = (__u32 *)keystream;
    #pragma unroll
    for (int i = 0; i < 16; i++) ks32[i] = ws[i];
}

// Callback: Procesa UN BLOQUE de hasta 64 bytes por iteración
static int decrypt_callback(__u32 index, void *data) {
    struct chacha_ctx *loop_ctx = data;
    struct xdp_md *ctx = loop_ctx->ctx;

    // 1. Calculamos el offset de este bloque de 64 bytes
    __u32 chunk_offset = loop_ctx->payload_offset + (index * 64);
    
    // Límite de seguridad para el verificador (Jumbo frames)
    if (chunk_offset > 9000) return 1; 

    unsigned char *data_start = (unsigned char *)(long)ctx->data;
    unsigned char *data_end   = (unsigned char *)(long)ctx->data_end;
    unsigned char *p = data_start + chunk_offset;

    // 2. Comprobación inicial del puntero
    if ((void *)p > (void *)data_end) return 1;

    // 3. Calculamos cuántos bytes quedan en este chunk (puede ser < 64 al final)
    __u32 bytes_left = loop_ctx->payload_len - (index * 64);
    __u32 chunk_size = (bytes_left < 64) ? bytes_left : 64;

    // 4. Comprobación final contra data_end para el chunk entero
    if ((void *)(p + chunk_size) > (void *)data_end) return 1;

    // 5. Preparamos el estado de ChaCha20 para este bloque
    __u32 block_state[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) block_state[i] = loop_ctx->state[i];
    
    // Magia de ChaCha20: El contador de bloque sube con el 'index' del bpf_loop
    block_state[12] += index; 

    // 6. Generamos el Keystream de 64 bytes
    __u8 keystream[64];
    chacha20_block(block_state, keystream);


    for (int i = 0; i < 64; i++) {
        // Salimos si hemos terminado el chunk
        if (i >= chunk_size) break;
        
        // LA LÍNEA MÁGICA: Le demostramos al verificador en cada 
        // iteración que no nos pasamos del final del paquete.
        if ((void *)(p + i + 1) > (void *)data_end) break;
        
        p[i] ^= keystream[i];
    }

    return 0; // Continuar al siguiente bloque
}

SEC("xdp")
int xdp_desencriptador_chacha20(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // --- Parsing de Cabeceras (Idéntico a tu código) ---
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
    if ((unsigned char *)data + offset + payload_len > (unsigned char *)data_end) return XDP_PASS;

    // --- Inicialización y Bucle ---
    struct chacha_ctx loop_ctx = {
        .ctx = ctx,
        .payload_offset = offset,
        .payload_len = payload_len,
        .state = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, // Constantes
            0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, // Key
            0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c, // Key
            0x00000001,                                     // Contador
            0x00000000, 0x4a000000, 0x00000000              // Nonce
        }
    };

    __u32 num_blocks = (payload_len + 63) / 64;

    bpf_loop(num_blocks, decrypt_callback, &loop_ctx, 0);

    udp->check = 0; // Recalcular checksum es necesario si modificas el payload

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";