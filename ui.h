/* ui.h - bits shared between the viewer and the process picker. */
#ifndef UI_H
#define UI_H

#include <signal.h>
#include <sys/types.h>

#include "target.h"

enum {
    C_TITLE = 1, C_CHANGED, C_CODE, C_HEAP, C_STACK, C_DATA, C_DIM,
    C_BRAND, C_BANNER, C_MATCH
};

#define WHEEL_STEP 3

struct mouse {
    int y, x;
    int wheel; /* -1 up, 1 down, 0 neither */
    int click; /* left button pressed */
    int drag;  /* moved with the button held */
    int release;
};

/* Call once after getch() returns KEY_MOUSE. Returns 0 for a wheel step or a
 * left click, 1 for a drag or release (of interest only to what can be
 * dragged), and -1 for anything else. */
int  mouse_read(struct mouse *m);

/* Scrolls a list of count items showing rows at a time, keeping the selection
 * on screen. */
static inline void wheel_scroll(long delta, long count, long rows, long *top,
                                long *sel)
{
    long max = count > rows ? count - rows : 0;
    long to = *top + delta;
    to = to < 0 ? 0 : to > max ? max : to;
    if (to == *top) /* at an end: let the selection finish the journey */
        *sel += delta;
    *top = to;
    if (*sel >= to + rows)
        *sel = to + rows - 1;
    if (*sel < to)
        *sel = to;
    if (*sel >= count)
        *sel = count ? count - 1 : 0;
}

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
