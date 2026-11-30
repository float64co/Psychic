/* listview.h - full-screen lists: references to something, and all functions. */
#ifndef LISTVIEW_H
#define LISTVIEW_H

#include <signal.h>

#include "target.h"

enum list_result {
    LV_HANDLED,
    LV_UNHANDLED, /* a global key: let the caller deal with it */
    LV_CLOSE,
    LV_CODE,      /* show the code at *addr */
    LV_DATA       /* show the data at *addr */
};

/* Starts a new search for what refers to [addr, addr+len). */
void listview_refs(struct target *t, uint64_t addr, uint64_t len,
                   const char *label, const volatile sig_atomic_t *quit);
void listview_functions(struct target *t);
/* Redo the current list after the target's memory has changed. */
void listview_reload(struct target *t, const volatile sig_atomic_t *quit);
void listview_draw(const char *message);
enum list_result listview_key(struct target *t, int c, uint64_t *addr,
                              const volatile sig_atomic_t *quit);
void listview_reset(void);

#endif
