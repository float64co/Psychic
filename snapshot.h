/* snapshot.h - copy a process's state, then let it carry on untraced. */
#ifndef SNAPSHOT_H
#define SNAPSHOT_H

#include <signal.h>
#include <time.h>

#include "target.h"

struct page {
    uint64_t addr;
    uint8_t *data;
};

struct range {
    uint64_t start, end;
};

/* Memory of readable mappings that is in neither list was all zero. */
struct memcopy {
    struct page *pages; /* sorted by address */
    size_t n, cap;
    struct range *bad;  /* could not be read; sorted */
    size_t nbad, capbad;
    uint64_t page_size;
    uint64_t bytes;     /* held in pages and ranges */
    uint64_t end;       /* nothing at or above this was captured */
    time_t taken;
    double paused_ms;   /* how long the target was held */
};

/* Stops the target just long enough to copy it, then detaches. On success t
 * holds the snapshot, and the target_* functions read from it. */
int  snapshot_take(struct target *t, pid_t pid,
                   const volatile sig_atomic_t *cancel, char *err,
                   size_t errlen);
/* fn is called now and then while the target is held; if it returns nonzero
 * the capture is abandoned. */
void snapshot_on_interrupt(int (*fn)(void));
/* Detaches any thread that was too slow to stop during the capture. */
void snapshot_release(void);
void snapshot_free(struct memcopy *c);

void snapshot_read(const struct target *t, uint64_t addr, uint8_t *buf,
                   uint8_t *ok, size_t len);
/* Address of the first captured, non-zero memory at or after addr, or
 * UINT64_MAX if there is none. */
uint64_t snapshot_next(const struct memcopy *c, uint64_t addr);

#endif
