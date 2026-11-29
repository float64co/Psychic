/* scan.h - find every string in a stopped process's memory. */
#ifndef SCAN_H
#define SCAN_H

#include "target.h"

#define SCAN_MIN_CHARS 3     /* shortest run that is recorded */
#define SCAN_MAX_BYTES 4096  /* longer runs are split into pieces */

enum { ENC_ASCII, ENC_UTF8, ENC_UTF16 };

struct found {
    uint64_t addr;
    size_t text;       /* offset of the NUL-terminated UTF-8 text in arena */
    uint32_t chars;
    uint32_t group;    /* index of the first entry with the same text */
    uint32_t count;    /* how many entries have this text */
    uint32_t region;   /* index into regions */
    uint8_t enc;
};

struct strings {
    struct found *v;           /* sorted by address */
    size_t n, cap;
    char *arena;
    size_t used, arena_cap;
    struct mapping *regions;   /* copy of the mappings at scan time */
    size_t nregions;
    uint64_t unread;           /* bytes in readable mappings that failed */
    int truncated;             /* stopped early: cancelled or out of room */
};

/* Called now and then during a scan; return nonzero to cancel. */
typedef int (*scan_progress)(uint64_t done, uint64_t total, void *arg);

/* The target must have a stopped thread. Returns 0, or -1 with errno set. */
int  strings_scan(struct strings *s, struct target *t, scan_progress progress,
                  void *arg);
void strings_free(struct strings *s);
/* flags[i] is set if the text of now->v[i] is nowhere in before. Returns 0, or
 * -1 if out of memory. */
int  strings_mark_new(const struct strings *now, const struct strings *before,
                      unsigned char *flags);

#endif
