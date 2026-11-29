/* ui.h - bits shared between the viewer and the process picker. */
#ifndef UI_H
#define UI_H

#include <signal.h>
#include <sys/types.h>

#include "target.h"

enum {
    C_TITLE = 1, C_CHANGED, C_CODE, C_HEAP, C_STACK, C_DATA, C_DIM,
    C_BRAND, C_BANNER
};

void draw_title(void); /* the top row */
int  map_color(const struct mapping *m);

/* Lets the user choose a process. confirm_hosts asks twice before picking an
 * ancestor of this program. With can_cancel, Esc returns -1. error, if not NULL, says why the previous
 * choice failed. *selected keeps the highlighted pid between calls. Returns
 * the chosen pid, or 0 if the user quit. */
pid_t pick_process(int confirm_hosts, int can_cancel, const char *error,
                   pid_t *selected,
                   const volatile sig_atomic_t *quit);

#endif
