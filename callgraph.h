/* callgraph.h - who calls whom, and which of it is on a thread's stack now. */
#ifndef CALLGRAPH_H
#define CALLGRAPH_H

#include "target.h"
#include "xref.h"

struct call {
    uint64_t func; /* start of the other function, or the address called */
    uint64_t site; /* the instruction that calls */
    char name[120];
    int tail;      /* a jump rather than a call */
};

struct calls {
    struct call *v;
    size_t n, cap;
    int indirect; /* calls whose destination cannot be known */
    int truncated;
};

/* Start and name of the function containing addr. Returns 0 on success. */
int  cg_function(struct target *t, uint64_t addr, uint64_t *start, char *name,
                 size_t len);
/* Each function called from, or calling, the one at start; once each. */
void cg_callees(struct target *t, uint64_t start, struct calls *out);
void cg_callers(struct target *t, uint64_t start, struct calls *out,
                xref_progress progress, void *arg);
void cg_free(struct calls *c);

/* Unwinds every thread. selected names the one to tell apart. */
void cg_live_update(struct target *t, pid_t selected);
/* 0: on no stack; 1: on another thread's; 2: on the selected thread's. */
int  cg_live_level(uint64_t func);
/* The same for an address that execution is at or will return to. */
int  cg_live_between(uint64_t lo, uint64_t hi);
void cg_live_reset(void);

#endif
