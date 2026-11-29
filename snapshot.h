/* snapshot.h - copy a process's state, then let it carry on untraced. */
#ifndef SNAPSHOT_H
#define SNAPSHOT_H

#include <signal.h>
#include <time.h>

#include "target.h"

struct page {
    uint64_t addr;
    uint8_t *data; /* NULL: the page could not be read */
};

/* Pages of readable mappings that are not listed here were all zero. */
struct memcopy {
    struct page *pages; /* sorted by address */
    size_t n, cap;
    uint64_t page_size;
    uint64_t bytes;     /* held in pages */
    uint64_t end;       /* nothing at or above this was captured */
    time_t taken;
    double paused_ms;   /* how long the target was held */
};

/* Stops the target just long enough to copy it, then detaches. On success t
 * holds the snapshot, and the target_* functions read from it. */
int  snapshot_take(struct target *t, pid_t pid,
                   const volatile sig_atomic_t *cancel, char *err,
                   size_t errlen);
/* Detaches any thread that was too slow to stop during the capture. */
void snapshot_release(void);
void snapshot_free(struct memcopy *c);

void snapshot_read(const struct target *t, uint64_t addr, uint8_t *buf,
                   uint8_t *ok, size_t len);
/* Address of the first page at or after addr that is not simply zero. */
uint64_t snapshot_next(const struct memcopy *c, uint64_t addr);

#endif
