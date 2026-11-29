/* unwind.h - reconstruct a thread's call stack. */
#ifndef UNWIND_H
#define UNWIND_H

#include "target.h"

struct frame {
    uint64_t pc, sp;
    char how; /* 'r' registers, 'c' unwind tables, 'f' frame pointer guess */
    char signal; /* pc is where a signal interrupted, not a return address */
};

/* Returns the number of frames written, innermost first. */
int unwind_stack(struct target *t, const struct user_regs_struct *regs,
                 struct frame *out, int max);

#endif
