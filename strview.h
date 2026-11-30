/* strview.h - the full-screen strings view. */
#ifndef STRVIEW_H
#define STRVIEW_H

#include <signal.h>

#include "target.h"

enum strview_result {
    SV_HANDLED,
    SV_UNHANDLED, /* a global key: let the caller deal with it */
    SV_CLOSE,     /* return to the main view */
    SV_JUMP,      /* return to the main view at *addr */
    SV_XREF       /* show what refers to the len bytes at *addr */
};

/* Call on entering the view: scans if there is no up-to-date snapshot. */
void strview_open(struct target *t, const volatile sig_atomic_t *quit);
/* The target has run, so the snapshot may no longer match memory. */
void strview_stale(void);
/* Draws rows 2 to the bottom of the screen. */
void strview_draw(const char *message);
enum strview_result strview_key(int c, uint64_t *addr, uint64_t *len);
void strview_free(void);

#endif
