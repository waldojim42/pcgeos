/*
 * mulrow.h - the one inner loop of all the big-number code.
 *
 *     uint32_t BnMulAddRow(uint32_t *t, const uint32_t *a, uint32_t b, uint16_t n)
 *
 * (in bn.c, a wrapper that calls MulAddRowSafe below) does
 * t[0..n) += a[0..n) * b and returns the carry out of limb n-1.
 * Every limb step is a 32x32 -> 64 bit multiply plus two 32-bit adds, which
 * cannot overflow 64 bits: (2^32-1)^2 + 2 (2^32-1) = 2^64 - 1.
 *
 * Three implementations, chosen here (the asm needs a 386 or later):
 *   host (test) builds     MulAddRow64   plain C with a 64-bit type
 *   Watcom 16-bit (GEOS)   MulAddRowAsm  inline 80386 code, 32-bit data operations
 *                                        with 16-bit addressing (what Watcom's -3
 *                                        does); needs a 386 or later and a kernel
 *                                        that saves the upper register halves on a
 *                                        thread switch (SUPPORT_32BIT_DATA_REGS,
 *                                        on for the fg product, checked in the kernel)
 *   MULROW_PLAINC          MulAddRowC    plain C on 16x16 products; slow, no asm.
 *                                        A fallback and a way to test the asm.
 *
 * The loop borrows DS to read a (DS is pushed and popped inside; the GEOS compile
 * flags do not let a pragma declare DS modified) and uses ES for t. It must NOT
 * touch FS or GS: GEOS's extended-memory swap driver keeps them loaded with 32-bit
 * "big real mode" limits, and in real mode reloading them, even with their old
 * value, resets the limit to 64K.
 *
 * History: the first GEOS build of this hung the machine right after the first
 * multiply. That was the register/argument order problem described at MulArgs, not
 * the segment use; a version that copied a to the stack to avoid DS (kept the
 * hang, and was 10 times slower because of the copy) was a wrong turn.
 */
#ifndef MULROW_H
#define MULROW_H

#include "tlsport.h"

#if defined(__WATCOMC__) && !defined(__386__)

#ifndef MULROW_PLAINC
/*
 * ONE argument, a pointer to this block, on purpose. With several register
 * parameters the pragma maps registers to arguments in the order of the calling
 * convention in force: left to right for the default, but right to left under
 * the -ecp (Pascal) convention GEOS builds with. The first version had four
 * parameters and in GEOS every one landed in the wrong register (n became the
 * far pointer 0:n, so the loop wrote over the interrupt vectors). A single
 * parameter cannot be misordered.
 */
typedef struct {
    uint32_t *t;        /* +0   destination, far */
    const uint32_t *a;  /* +4   source, far */
    uint32_t b;         /* +8   multiplier */
    uint16_t n;         /* +12  limb count, at least 1 */
} MulArgs;
extern uint32_t MulAddRowAsm(MulArgs *p);
#pragma aux MulAddRowAsm = \
    "push ds" \
    "push bp" \
    "mov ecx, es:[bx+8]" \
    "mov bp, es:[bx+12]" \
    "lds si, es:[bx+4]" \
    "les di, es:[bx]" \
    "xor ebx, ebx" \
    "again:" \
    "mov eax, [si]" \
    "mul ecx" \
    "add eax, ebx" \
    "adc edx, 0" \
    "add eax, es:[di]" \
    "adc edx, 0" \
    "mov es:[di], eax" \
    "mov ebx, edx" \
    "add si, 4" \
    "add di, 4" \
    "dec bp" \
    "jnz again" \
    "pop bp" \
    "pop ds" \
    "mov ax, bx" \
    "shr ebx, 16" \
    "mov dx, bx" \
    parm [es bx] \
    value [dx ax] \
    modify [ax bx cx dx si di es];

static uint32_t MulAddRowSS(uint32_t *t, const uint32_t *a, uint32_t b, uint16_t n)
{
    MulArgs args;
    args.t = t;
    args.a = a;
    args.b = b;
    args.n = n;
    return MulAddRowAsm(&args);
}
#endif

#ifdef MULROW_PLAINC
static uint32_t MulAddRowC(uint32_t *t, const uint32_t *a, uint32_t b, uint16_t n)
{
    uint32_t carry = 0, x, lo, mid1, mid2, hi, w;
    uint16_t j;
    uint32_t bl = b & 0xFFFFUL, bh = b >> 16;
    for (j = 0; j < n; j++) {
        x = a[j];
        lo = (x & 0xFFFFUL) * bl;
        mid1 = (x & 0xFFFFUL) * bh;
        mid2 = (x >> 16) * bl;
        hi = (x >> 16) * bh;
        w = lo + (mid1 << 16); hi += (mid1 >> 16) + (w < lo); lo = w;
        w = lo + (mid2 << 16); hi += (mid2 >> 16) + (w < lo); lo = w;
        w = lo + carry; hi += (w < lo); lo = w;
        w = lo + t[j]; hi += (w < lo); lo = w;
        t[j] = lo;
        carry = hi;
    }
    return carry;
}
#define MulAddRowSafe MulAddRowC
#else
#define MulAddRowSafe MulAddRowSS
#endif

#else   /* host */

static uint32_t MulAddRow64(uint32_t *t, const uint32_t *a, uint32_t b, uint16_t n)
{
    uint64_t c = 0;
    uint16_t j;
    for (j = 0; j < n; j++) {
        c += (uint64_t)a[j] * b + t[j];
        t[j] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}
#define MulAddRowSafe MulAddRow64

#endif

#endif
