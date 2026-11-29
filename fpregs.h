/* fpregs.h - floating-point and vector registers of one thread. */
#ifndef FPREGS_H
#define FPREGS_H

#include <stdint.h>
#include <sys/types.h>

struct fpregs {
    uint16_t fcw, fsw;
    uint8_t ftw;        /* one bit per physical x87 register: in use */
    uint32_t mxcsr;
    uint8_t st[8][16];  /* ST(0)..ST(7), 80 bits used */
    int nvec;           /* 16, or 32 with AVX-512 */
    int width;          /* bytes per vector register: 16, 32 or 64 */
    int has_masks;      /* AVX-512 k0..k7 */
    uint8_t v[32][64];  /* xmm/ymm/zmm, lowest byte first */
    uint64_t k[8];
};

/* tid must be in a ptrace-stop. Returns 0 on success. */
int fpregs_read(pid_t tid, struct fpregs *out);

#endif
