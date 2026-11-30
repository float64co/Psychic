/* fpview.h - the full-screen floating-point and SIMD register view. */
#ifndef FPVIEW_H
#define FPVIEW_H

#include "fpregs.h"

/* Draws rows 2 to the bottom. regs is NULL if unavailable, old is NULL if
 * there is nothing to compare against. */
void fpview_draw(const struct fpregs *regs, const struct fpregs *old,
                 const char *message);
/* Returns 1 to close the view, 0 if handled, -1 to treat as a global key. */
int fpview_key(int c);

#endif
