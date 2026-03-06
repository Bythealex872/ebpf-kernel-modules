#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <asm/fpu/api.h>
#include <net/xdp.h>

#define DECRYPT_KEY 0xAA

// =================================================================
// 1. EXTENSIONES VECTORIALES GCC PARA AVX2 (Magia Pura)
// =================================================================
// Un vector de 8 enteros de 32 bits = 256 bits (Registro YMM)
typedef u32 v8u32 __attribute__((vector_size(32)));

// Rotación a la izquierda SIMD
#define ROTL_V8(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

// El Quarter Round ejecutándose en 8 bloques a la vez
#define QR_V8(a, b, c, d) \
    a = a + b; d = d ^ a; d = ROTL_V8(d, 16); \
    c = c + d; b = b ^ c; b = ROTL_V8(b, 12); \
    a = a + b; d = d ^ a; d = ROTL_V8(d, 8);  \
    c = c + d; b = b ^ c; b = ROTL_V8(b, 7);

// Estructura para recibir el estado desde eBPF de forma limpia
struct chacha_state {
    u32 state[16];
};

__bpf_kfunc_start_defs();

// =================================================================
// 2. TU FUNCIÓN ORIGINAL (XOR Básico)
// =================================================================
__bpf_kfunc void bpf_xdp_decrypt_payload(struct xdp_buff *ctx, u32 offset, u32 len)
{
    u8 key = DECRYPT_KEY;
    u8 *ptr;

    if (!ctx) return;

    ptr = (u8 *)ctx->data + offset;
    if (ptr + len > (u8 *)ctx->data_end) return;

    if (len >= 32) {
        kernel_fpu_begin();
        __asm__ volatile (
            "vpbroadcastb %[key], %%ymm0\n\t" 
            "1:\n\t" 
            "vmovdqu (%[ptr]), %%ymm1\n\t"    
            "vpxor %%ymm0, %%ymm1, %%ymm1\n\t"
            "vmovdqu %%ymm1, (%[ptr])\n\t"    
            "add $32, %[ptr]\n\t"             
            "sub $32, %[len]\n\t"             
            "cmp $32, %[len]\n\t"             
            "jge 1b\n\t" 
            : [ptr] "+r" (ptr), [len] "+r" (len)
            : [key] "m" (key)
            : "ymm0", "ymm1", "memory", "cc"
        );
        kernel_fpu_end();
    }

    while (len > 0) {
        *ptr = *ptr ^ key;
        ptr++; len--;
    }
}

// =================================================================
// 3. NUEVA FUNCIÓN: CHACHA20 AVX2 (8 BLOQUES EN PARALELO)
// =================================================================
__bpf_kfunc void bpf_xdp_decrypt_chacha20(struct xdp_buff *ctx, u32 offset, u32 len, struct chacha_state *st)
{
    if (!ctx || !st) return;

    u8 *ptr = (u8 *)ctx->data + offset;
    if (ptr + len > (u8 *)ctx->data_end) return;

    u32 counter = st->state[12];
    u32 *p32 = (u32 *)ptr;

    // --- PROCESAMIENTO SIMD (Tramos de 512 Bytes) ---
    if (len >= 512) {
        pr_info("Procesando con ChaCha20 AVX2: %u bytes\n", len);
        kernel_fpu_begin(); // Activamos los registros YMM

        while (len >= 512) {
            v8u32 s[16];
// Llenamos los 16 registros YMM con el estado base
            for (int i = 0; i < 16; i++) {
                s[i] = (v8u32){st->state[i], st->state[i], st->state[i], st->state[i],
                               st->state[i], st->state[i], st->state[i], st->state[i]};
            }

            // ¡EL ARREGLO! 
            // 'counter' ya lleva la cuenta absoluta. Sobrescribimos s[12] por completo.
            s[12] = (v8u32){counter, counter, counter, counter, counter, counter, counter, counter} + 
                    (v8u32){0, 1, 2, 3, 4, 5, 6, 7};


            v8u32 ws[16];
            for (int i = 0; i < 16; i++) ws[i] = s[i];

            // Las 20 rondas mágicas (procesando 512 bytes por ciclo de bucle)
            for (int i = 0; i < 10; i++) {
                QR_V8(ws[0], ws[4], ws[8],  ws[12]);
                QR_V8(ws[1], ws[5], ws[9],  ws[13]);
                QR_V8(ws[2], ws[6], ws[10], ws[14]);
                QR_V8(ws[3], ws[7], ws[11], ws[15]);
                QR_V8(ws[0], ws[5], ws[10], ws[15]);
                QR_V8(ws[1], ws[6], ws[11], ws[12]);
                QR_V8(ws[2], ws[7], ws[8],  ws[13]);
                QR_V8(ws[3], ws[4], ws[9],  ws[14]);
            }

            for (int i = 0; i < 16; i++) ws[i] += s[i];

            // Aplicamos XOR contra el payload. ws[i][j] es la palabra i del bloque j
            for (int i = 0; i < 16; i++) {
                p32[i + 0*16] ^= ws[i][0];
                p32[i + 1*16] ^= ws[i][1];
                p32[i + 2*16] ^= ws[i][2];
                p32[i + 3*16] ^= ws[i][3];
                p32[i + 4*16] ^= ws[i][4];
                p32[i + 5*16] ^= ws[i][5];
                p32[i + 6*16] ^= ws[i][6];
                p32[i + 7*16] ^= ws[i][7];
            }

            p32 += 128;  // Avanzamos 128 palabras (512 bytes)
            len -= 512;
            counter += 8;
        }

        kernel_fpu_end(); // Liberamos los registros FPU
    }

    // --- PROCESAMIENTO ESCALAR (Restos menores a 512 bytes) ---
    // (Omitimos el bucle de cola escalar para simplificar la PoC, 
    // asumimos que los paquetes de test son múltiplos de 512 o los cortamos).
    
    // Devolvemos el contador actualizado a eBPF
    st->state[12] = counter;
}

__bpf_kfunc_end_defs();

// =================================================================
// 4. REGISTRO BTF DE LAS KFUNCS
// =================================================================
BTF_KFUNCS_START(bpf_kfunc_ids_set)
BTF_ID_FLAGS(func, bpf_xdp_decrypt_payload)
BTF_ID_FLAGS(func, bpf_xdp_decrypt_chacha20) // <-- ¡Añadida la nueva!
BTF_KFUNCS_END(bpf_kfunc_ids_set)

static const struct btf_kfunc_id_set kfunc_set = {
    .owner = THIS_MODULE,
    .set = &bpf_kfunc_ids_set,
};

static int __init decrypt_mod_init(void) {
    int ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &kfunc_set);
    if (ret) return ret;
    pr_info("Módulo XDP AVX/ChaCha20 Decrypt cargado\n");
    return 0;
}

static void __exit decrypt_mod_exit(void) {
    pr_info("Módulo XDP AVX/ChaCha20 Decrypt descargado\n");
}

module_init(decrypt_mod_init);
module_exit(decrypt_mod_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Alex");
MODULE_DESCRIPTION("Modulo XDP vectorial AVX2 con XDP_BUFF (XOR y ChaCha20)");
MODULE_VERSION("2.0");