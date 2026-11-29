/* stackview.h - the full-screen view of every thread's call stack. */
#ifndef STACKVIEW_H
#define STACKVIEW_H

#include "target.h"

/* (Re)builds the stacks, highlighting the given thread. */
void stackview_open(struct target *t, pid_t selected);
void stackview_draw(const char *message);
/* Returns 1 to close the view, 2 to show *pc of thread *tid, 0 if handled,
 * -1 to treat as a global key. */
int  stackview_key(int c, pid_t *tid, uint64_t *pc);

#endif
