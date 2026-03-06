#include <linux/linkage.h>

.intel_syntax noprefix


/*
 * ===========================================================================
 * FUNCTION 1: pmc_start_prof
 * ===========================================================================
 */
SYM_FUNC_START(pmc_start_prof)
    push rbp
    mov  rbp, rsp
    
    push rbx
    push r12
    push r13
    push r14
    push r15

    /* 1. Guardar argumentos */
    mov  r10, rdi   /* idx1 */
    mov  r11, rsi   /* idx2 */
    mov  r12, rdx   /* idx3 */
    mov  r13, rcx   /* idx4 */

    /* 2. Leer Global Control */
    mov  ecx, 0x38f
    rdmsr
    shl  rdx, 32
    or   rax, rdx
    mov  r14, rax   /* R14 = Original */

    /* 3. Crear mascara "Disabled" */
    mov  r15, r14
    
    /* Usamos etiquetas numericas locales (1f = forward, 1: = definicion) */
    test r10d, r10d; js 1f; btr r15, r10; 1: /* idx1 */
    test r11d, r11d; js 2f; btr r15, r11; 2: /* idx2 */
    test r12d, r12d; js 3f; btr r15, r12; 3: /* idx3 */
    test r13d, r13d; js 4f; btr r15, r13; 4: /* idx4 */

    /* 4. Deshabilitar contadores */
    mov  rax, r15
    mov  rdx, r15
    shr  rdx, 32
    mov  ecx, 0x38f
    wrmsr

    /* 5. Poner a CERO (ZERO) - Usamos etiquetas unicas con sufijo _start */
    
    /* idx1 */
    test r10d, r10d; js .Lskip_z1_start
    mov  ecx, 0xC1;  cmp r10d, 32; jl .Lcal_z1_start
    mov  ecx, 0x309; sub ecx, 32
.Lcal_z1_start: 
    add ecx, r10d; xor eax, eax; xor edx, edx; wrmsr
.Lskip_z1_start:

    /* idx2 */
    test r11d, r11d; js .Lskip_z2_start
    mov  ecx, 0xC1;  cmp r11d, 32; jl .Lcal_z2_start
    mov  ecx, 0x309; sub ecx, 32
.Lcal_z2_start: 
    add ecx, r11d; xor eax, eax; xor edx, edx; wrmsr
.Lskip_z2_start:

    /* idx3 */
    test r12d, r12d; js .Lskip_z3_start
    mov  ecx, 0xC1;  cmp r12d, 32; jl .Lcal_z3_start
    mov  ecx, 0x309; sub ecx, 32
.Lcal_z3_start: 
    add ecx, r12d; xor eax, eax; xor edx, edx; wrmsr
.Lskip_z3_start:

    /* idx4 */
    test r13d, r13d; js .Lskip_z4_start
    mov  ecx, 0xC1;  cmp r13d, 32; jl .Lcal_z4_start
    mov  ecx, 0x309; sub ecx, 32
.Lcal_z4_start: 
    add ecx, r13d; xor eax, eax; xor edx, edx; wrmsr
.Lskip_z4_start:

    /* 6. Habilitar contadores */
    mov  rbx, r15
    test r10d, r10d; js 5f; bts rbx, r10; 5:
    test r11d, r11d; js 6f; bts rbx, r11; 6:
    test r12d, r12d; js 7f; bts rbx, r12; 7:
    test r13d, r13d; js 8f; bts rbx, r13; 8:

    mov  rax, rbx
    mov  rdx, rbx
    shr  rdx, 32
    mov  ecx, 0x38f
    wrmsr
    

    /* 7. Retornar MSR Original */
    mov  rax, r14   

    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    pop  rbp
    RET
SYM_FUNC_END(pmc_start_prof)

/*
 * ===========================================================================
 * FUNCTION 2: pmc_stop_prof (FIXED)
 * ===========================================================================
 * Arguments (System V AMD64 ABI):
 * RDI = original_msr
 * RSI = idx1
 * RDX = idx2  <-- CLOBBERED BY RDTSCP
 * RCX = idx3  <-- CLOBBERED BY RDTSCP (The bug was here)
 * R8  = idx4
 * R9  = struct prof_data *
 */
SYM_FUNC_START(pmc_stop_prof)
    push rbp
    mov  rbp, rsp

    /* --- CRITICAL FIX: SAVE VOLATILE ARGUMENTS --- */
    /* RDTSCP destroys RDX and RCX. We must move them 
     * to safe registers (R10, R11) BEFORE executing RDTSCP.
     */
    mov  r10, rdx   /* Save idx2 (was RDX) into R10 */
    mov  r11, rcx   /* Save idx3 (was RCX) into R11 */

    /* 1. READ TSC IMMEDIATELY */
    rdtscp          /* Returns: EDX:EAX = TSC, ECX = TSC_AUX */
    
    /* We need to save the result (RAX/RDX) and preserve RBX */
    push rbx        /* Save caller's RBX */
    
    shl  rdx, 32
    or   rax, rdx
    mov  rbx, rax   /* RBX now holds the STOP TIMESTAMP */

    /* Save other callee-saved registers */
    push r12
    push r13
    push r14
    push r15

    /* 2. Map Arguments to Working Registers */
    /* RDI (original_msr) is safe */
    /* RSI (idx1) is safe */
    
    /* We use our saved copies for idx2 and idx3 */
    /* idx2 is in R10 */
    /* idx3 is in R11 */
    
    mov  r12, r8    /* Move idx4 (R8) to R12 */
    mov  r13, r9    /* Move struct ptr (R9) to R13 */

    /* 3. Re-calculate "Disabled" Mask (Step 5) */
    /* We take the Original MSR (RDI) and force our bits to 0 */
    mov  r15, rdi   /* R15 = Base mask */
    
    /* Use RSI for idx1 */
    test esi, esi; js 1f; btr r15, rsi; 1: 
    
    /* Use R10 for idx2 */
    test r10d, r10d; js 2f; btr r15, r10; 2: 
    
    /* Use R11 for idx3 */
    test r11d, r11d; js 3f; btr r15, r11; 3: 
    
    /* Use R12 for idx4 */
    test r12d, r12d; js 4f; btr r15, r12; 4:

    /* Write Disabled Mask (Freeze counters) */
    mov  rax, r15
    mov  rdx, r15
    shr  rdx, 32
    mov  ecx, 0x38f
    wrmsr
    

    /* 4. Read Counters -> Struct */
    test r13, r13; jz .Lskip_read_all_stop /* Null pointer check */

    /* --- IDX 1 (RSI) --- */
    test esi, esi; js .Lskip_r1_stop
    mov  ecx, 0xC1;  cmp esi, 32; jl .Lcal_r1_stop
    mov  ecx, 0x309; sub ecx, 32
.Lcal_r1_stop: 
    add ecx, esi
    rdmsr
    shl rdx, 32; or rax, rdx
    mov [r13], rax      /* struct.ctr1 */
.Lskip_r1_stop:

    /* --- IDX 2 (R10) --- */
    test r10d, r10d; js .Lskip_r2_stop
    mov  ecx, 0xC1;  cmp r10d, 32; jl .Lcal_r2_stop
    mov  ecx, 0x309; sub ecx, 32
.Lcal_r2_stop: 
    add ecx, r10d
    rdmsr
    shl rdx, 32; or rax, rdx
    mov [r13+8], rax    /* struct.ctr2 */
.Lskip_r2_stop:

    /* --- IDX 3 (R11) --- */
    test r11d, r11d; js .Lskip_r3_stop
    mov  ecx, 0xC1;  cmp r11d, 32; jl .Lcal_r3_stop
    mov  ecx, 0x309; sub ecx, 32
.Lcal_r3_stop: 
    add ecx, r11d
    rdmsr
    shl rdx, 32; or rax, rdx
    mov [r13+16], rax   /* struct.ctr3 */
.Lskip_r3_stop:

    /* --- IDX 4 (R12) --- */
    test r12d, r12d; js .Lskip_r4_stop
    mov  ecx, 0xC1;  cmp r12d, 32; jl .Lcal_r4_stop
    mov  ecx, 0x309; sub ecx, 32
.Lcal_r4_stop: 
    add ecx, r12d
    rdmsr
    shl rdx, 32; or rax, rdx
    mov [r13+24], rax   /* struct.ctr4 */
.Lskip_r4_stop:

.Lskip_read_all_stop:
    /* 5. Restore Original MSR (Step 7) */
    mov  rax, rdi   /* RDI still holds original MSR */
    mov  rdx, rdi
    shr  rdx, 32
    mov  ecx, 0x38f
    wrmsr

    /* 6. Return the TSC we captured at entry (in RBX) */
    mov  rax, rbx

    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    pop  rbp
    RET
SYM_FUNC_END(pmc_stop_prof)