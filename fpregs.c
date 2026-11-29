/* fpregs.c - decode the XSAVE area that ptrace hands out. */
#define _GNU_SOURCE
#include "fpregs.h"

#include <cpuid.h>
#include <elf.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>

/* XSAVE state components */
enum { X_AVX = 2, X_OPMASK = 5, X_ZMM_HI256 = 6, X_HI16_ZMM = 7 };

#define XCR0_OFFSET 464 /* where Linux records the enabled components */

static void decode_legacy(struct fpregs *out, const uint8_t *p)
{
    memcpy(&out->fcw, p, 2);
    memcpy(&out->fsw, p + 2, 2);
    out->ftw = p[4];
    memcpy(&out->mxcsr, p + 24, 4);
    memcpy(out->st, p + 32, sizeof out->st);
    for (int i = 0; i < 16; i++)
        memcpy(out->v[i], p + 160 + i * 16, 16);
    out->nvec = 16;
    out->width = 16;
}

/* Location of a component in the (non-compacted) layout, or NULL. */
static const uint8_t *component(const uint8_t *area, size_t len,
                                uint64_t enabled, int n, size_t need)
{
    unsigned size, offset, c, d;
    if (!(enabled >> n & 1) ||
        !__get_cpuid_count(0xd, n, &size, &offset, &c, &d) || size < need ||
        offset + need > len)
        return NULL;
    return area + offset;
}

int fpregs_read(pid_t tid, struct fpregs *out)
{
    static uint8_t area[16384] __attribute__((aligned(64)));
    struct iovec io = { area, sizeof area };
    memset(out, 0, sizeof *out);

    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_X86_XSTATE, &io) != 0 ||
        io.iov_len < 576) {
        /* no XSAVE: x87 and SSE only */
        struct user_fpregs_struct fx;
        if (ptrace(PTRACE_GETFPREGS, tid, 0, &fx) != 0)
            return -1;
        decode_legacy(out, (const uint8_t *)&fx);
        return 0;
    }
    decode_legacy(out, area);

    uint64_t enabled;
    memcpy(&enabled, area + XCR0_OFFSET, 8);
    size_t len = io.iov_len;
    const uint8_t *p;

    if ((p = component(area, len, enabled, X_AVX, 16 * 16))) {
        for (int i = 0; i < 16; i++)
            memcpy(out->v[i] + 16, p + i * 16, 16);
        out->width = 32;
    }
    const uint8_t *masks = component(area, len, enabled, X_OPMASK, 8 * 8);
    const uint8_t *upper = component(area, len, enabled, X_ZMM_HI256, 16 * 32);
    const uint8_t *high = component(area, len, enabled, X_HI16_ZMM, 16 * 64);
    if (masks && upper && high) {
        memcpy(out->k, masks, sizeof out->k);
        for (int i = 0; i < 16; i++) {
            memcpy(out->v[i] + 32, upper + i * 32, 32);
            memcpy(out->v[16 + i], high + i * 64, 64);
        }
        out->has_masks = 1;
        out->nvec = 32;
        out->width = 64;
    }
    return 0;
}
