/* xref.h - find what refers to a range of addresses. */
#ifndef XREF_H
#define XREF_H

#include "target.h"

struct ref {
    uint64_t at; /* the instruction, or the word holding the pointer */
    uint64_t to; /* the address it refers to, within the range asked for */
    int code;
};

struct refs {
    struct ref *v; /* code first, then pointers, each by address */
    size_t n, cap, ncode;
    int truncated; /* cancelled, or too many to keep */
};

/* Called now and then; return nonzero to cancel. */
typedef int (*xref_progress)(uint64_t done, uint64_t total, void *arg);

/* Searches executable mappings for instructions, and other readable mappings
 * for aligned pointers, that refer to [lo, hi). The target must have a stopped
 * thread or be a snapshot. */
int  xref_find(struct target *t, uint64_t lo, uint64_t hi, struct refs *out,
               xref_progress progress, void *arg);
void xref_free(struct refs *r);
/* A file page can be mapped more than once, and code uses only one of the
 * addresses. Returns the n'th other address holding the same bytes of the same
 * file as addr, or 0. */
uint64_t xref_alias(const struct target *t, uint64_t addr, int n);

#endif
