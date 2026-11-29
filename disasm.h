/* disasm.h - x86-64 disassembly of the target's memory, using Capstone. */
#ifndef DISASM_H
#define DISASM_H

#include "target.h"

struct insn {
    uint64_t addr;
    int len;           /* at least 1, even for unreadable or invalid bytes */
    uint8_t bytes[16];
    char text[200];    /* mnemonic and operands */
    char note[256];    /* what the operands refer to, or "" */
    int has_target;    /* a call or jump whose destination is known */
    uint64_t target;
    int has_ref;       /* a data address the instruction mentions */
    uint64_t ref;
};

/* With annotate zero only addr, len, bytes and text are filled in. */
void dis_one(struct target *t, uint64_t addr, struct insn *out, int annotate);
/* Start of the instruction count places before addr, or addr itself if addr is
 * inside an instruction of a known function. */
uint64_t dis_back(struct target *t, uint64_t addr, int count);
void dis_close(void);

#endif
