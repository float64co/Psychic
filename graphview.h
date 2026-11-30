/* graphview.h - draws the two graphs, as a pane or the whole screen. */
#ifndef GRAPHVIEW_H
#define GRAPHVIEW_H

#include <signal.h>

#include "target.h"

enum graph_result {
    GV_HANDLED,
    GV_UNHANDLED, /* not a key of this view */
    GV_ENTER      /* show the code at *addr */
};

/* Call when the target's memory or the selected thread has changed. */
void graph_invalidate(void);

/* The control-flow graph of the function around cursor. Its selection is the
 * cursor: moving in the graph moves the cursor. */
void flow_draw(struct target *t, int y, int x, int h, int w, uint64_t cursor,
               pid_t tid, int focused);
enum graph_result flow_key(int c, uint64_t *cursor);

/* The call graph around the function containing cursor. */
void calls_draw(struct target *t, int y, int x, int h, int w, uint64_t cursor,
                pid_t tid, int focused);
enum graph_result calls_key(struct target *t, int c, uint64_t *addr,
                            const volatile sig_atomic_t *quit);

/* A wheel step or click at row and column inside the frame. Returns 1 if a
 * click picked something, setting *cursor to it. */
int  flow_mouse(int row, int col, int wheel, uint64_t *cursor);
/* A click on the background starts a drag, which moves the drawing. */
int  flow_dragging(void);
void flow_drag(int row, int col);
void flow_release(void);
void calls_mouse(int row, int wheel);

#endif
