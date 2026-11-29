/* snapshot.c - copy a process's state, then let it carry on untraced. */
#define _GNU_SOURCE
#include "snapshot.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLOCK_PAGES 256

void snapshot_release(void)
{
    int status;
    pid_t tid;
    while ((tid = waitpid(-1, &status, __WALL | WNOHANG)) > 0) {
        if (!WIFSTOPPED(status))
            continue;
        /* pass on a signal that was about to be delivered */
        int sig = status >> 16 ? 0 : WSTOPSIG(status);
        ptrace(PTRACE_DETACH, tid, 0, (void *)(long)sig);
    }
}

void snapshot_free(struct memcopy *c)
{
    if (!c)
        return;
    for (size_t i = 0; i < c->n; i++)
        free(c->pages[i].data);
    free(c->pages);
    free(c);
}

/* index of the first stored page at or after addr */
static size_t lower_bound(const struct memcopy *c, uint64_t addr)
{
    size_t lo = 0, hi = c->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (c->pages[mid].addr < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

uint64_t snapshot_next(const struct memcopy *c, uint64_t addr)
{
    size_t i = lower_bound(c, addr & ~(c->page_size - 1));
    uint64_t next = i < c->n ? c->pages[i].addr : UINT64_MAX;
    if (next > c->end)
        next = c->end; /* uncaptured memory is not "zero" */
    return next > addr ? next : addr;
}

void snapshot_read(const struct target *t, uint64_t addr, uint8_t *buf,
                   uint8_t *ok, size_t len)
{
    const struct memcopy *c = t->copy;
    memset(buf, 0, len);
    memset(ok, 0, len);

    for (size_t done = 0, n; done < len; done += n) {
        uint64_t a = addr + done;
        uint64_t page = a & ~(c->page_size - 1);
        n = page + c->page_size - a;
        if (n > len - done)
            n = len - done;

        const struct mapping *m = target_find_map(t, a);
        if (!m || !mapping_readable(m) || page >= c->end)
            continue;
        size_t i = lower_bound(c, page);
        if (i < c->n && c->pages[i].addr == page) {
            if (!c->pages[i].data)
                continue;
            memcpy(buf + done, c->pages[i].data + (a - page), n);
        }
        memset(ok + done, 1, n);
    }
}

/* half of what is free, so that copying a huge process cannot sink the host */
static uint64_t memory_budget(void)
{
    uint64_t kb = 0;
    char line[128];
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "MemAvailable: %" SCNu64, &kb) == 1)
                break;
        fclose(f);
    }
    return kb ? kb * 1024 / 2 : (uint64_t)256 << 20;
}

static int store(struct memcopy *c, uint64_t addr, const uint8_t *data)
{
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 1024;
        struct page *p = realloc(c->pages, cap * sizeof *p);
        if (!p)
            return -1;
        c->pages = p;
        c->cap = cap;
    }
    uint8_t *copy = NULL;
    if (data) {
        if (!(copy = malloc(c->page_size)))
            return -1;
        memcpy(copy, data, c->page_size);
        c->bytes += c->page_size;
    }
    c->pages[c->n].addr = addr;
    c->pages[c->n++].data = copy;
    return 0;
}

static int anonymous(const struct mapping *m)
{
    return m->perms[3] == 'p' &&
           (!m->name[0] || !strcmp(m->name, "[heap]") ||
            !strncmp(m->name, "[stack", 6) || !strncmp(m->name, "[anon", 5));
}

/* Returns 0, or -1 if the capture had to stop early (c->end says where). */
static int copy_mapping(struct memcopy *c, const struct mapping *m, int mem,
                        int pagemap, uint8_t *buf, uint64_t budget,
                        const volatile sig_atomic_t *cancel)
{
    static const uint8_t zero[65536];
    uint64_t ps = c->page_size;

    for (uint64_t base = m->start; base < m->end;) {
        if (*cancel || c->bytes >= budget) {
            c->end = base;
            return -1;
        }
        size_t count = (m->end - base) / ps;
        if (count > BLOCK_PAGES)
            count = BLOCK_PAGES;

        /* Anonymous pages never touched (neither present nor swapped) are
         * zero. Skipping them keeps the pause short for big reservations. */
        uint64_t info[BLOCK_PAGES];
        int known = pagemap >= 0 && anonymous(m) &&
                    pread(pagemap, info, count * 8, (off_t)(base / ps * 8)) ==
                        (ssize_t)(count * 8);

        for (size_t i = 0, j; i < count; i = j) {
            if (known && !(info[i] >> 62)) {
                j = i + 1;
                continue;
            }
            for (j = i + 1; j < count && (!known || info[j] >> 62); j++)
                ;
            uint64_t a = base + i * ps;
            ssize_t got = pread(mem, buf, (j - i) * ps, (off_t)a);
            size_t pages = got > 0 ? (size_t)got / ps : 0;
            for (size_t k = 0; k < pages; k++)
                if (memcmp(buf + k * ps, zero, ps) &&
                    store(c, a + k * ps, buf + k * ps) != 0)
                    goto full;
            if (pages < j - i) { /* note the bad page and carry on after it */
                if (store(c, a + pages * ps, NULL) != 0)
                    goto full;
                j = i + pages + 1;
            }
        }
        base += count * ps;
        continue;
full:
        c->end = base;
        return -1;
    }
    return 0;
}

static struct memcopy *copy_memory(struct target *live, uint64_t budget,
                                   const volatile sig_atomic_t *cancel)
{
    pid_t tid = 0;
    for (size_t i = 0; i < live->nthreads && !tid; i++)
        if (live->threads[i].stopped)
            tid = live->threads[i].tid;
    if (!tid) {
        errno = EBUSY;
        return NULL;
    }

    char path[64];
    snprintf(path, sizeof path, "/proc/%d/task/%d/mem", (int)live->pid,
             (int)tid);
    int mem = open(path, O_RDONLY | O_CLOEXEC);
    if (mem < 0)
        return NULL;
    snprintf(path, sizeof path, "/proc/%d/task/%d/pagemap", (int)live->pid,
             (int)tid);
    int pagemap = open(path, O_RDONLY | O_CLOEXEC); /* optional */

    struct memcopy *c = calloc(1, sizeof *c);
    uint64_t ps = (uint64_t)sysconf(_SC_PAGESIZE);
    uint8_t *buf = malloc(BLOCK_PAGES * ps);
    if (c && buf) {
        c->page_size = ps;
        c->end = UINT64_MAX;
        for (size_t i = 0; i < live->nmaps; i++)
            if (mapping_readable(&live->maps[i]) &&
                copy_mapping(c, &live->maps[i], mem, pagemap, buf, budget,
                             cancel) != 0)
                break;
    } else {
        free(c);
        c = NULL;
        errno = ENOMEM;
    }
    free(buf);
    close(mem);
    if (pagemap >= 0)
        close(pagemap);
    return c;
}

static double elapsed_ms(const struct timespec *since)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - since->tv_sec) * 1e3 +
           (now.tv_nsec - since->tv_nsec) / 1e6;
}

int snapshot_take(struct target *t, pid_t pid,
                  const volatile sig_atomic_t *cancel, char *err,
                  size_t errlen)
{
    struct target live;
    struct timespec start;
    uint64_t budget = memory_budget(); /* before the clock starts */

    memset(t, 0, sizeof *t);
    snapshot_release();
    clock_gettime(CLOCK_MONOTONIC, &start);
    if (target_attach(&live, pid, err, errlen) != 0) {
        target_detach(&live);
        snapshot_release();
        return -1;
    }

    /* ---- the target is stopped from here: copy and nothing else ---- */
    for (size_t i = 0; i < live.nthreads; i++) {
        struct thread *th = &live.threads[i];
        th->no_regs = target_getregs(&live, th->tid, &th->regs) != 0;
        th->no_fp = target_getfpregs(&live, th->tid, &th->fp) != 0;
    }
    struct memcopy *c = copy_memory(&live, budget, cancel);
    int error = errno;

    struct thread *threads = malloc(live.nthreads * sizeof *threads);
    struct mapping *maps =
        malloc((live.nmaps ? live.nmaps : 1) * sizeof *maps);
    if (threads && maps) {
        memcpy(threads, live.threads, live.nthreads * sizeof *threads);
        memcpy(maps, live.maps, live.nmaps * sizeof *maps);
    }
    t->pid = live.pid;
    memcpy(t->comm, live.comm, sizeof t->comm);
    t->nthreads = t->capthreads = live.nthreads;
    t->nmaps = t->capmaps = live.nmaps;

    target_detach(&live);
    snapshot_release();
    /* ---- and running again from here ---- */

    if (!c || !threads || !maps || *cancel) {
        snprintf(err, errlen, "cannot copy %d: %s", (int)pid,
                 *cancel ? "interrupted" : strerror(c ? ENOMEM : error));
        snapshot_free(c);
        free(threads);
        free(maps);
        memset(t, 0, sizeof *t);
        return -1;
    }

    c->paused_ms = elapsed_ms(&start);
    c->taken = time(NULL);
    for (size_t i = 0; i < t->nthreads; i++) {
        threads[i].stopped = 1; /* its saved state can be read */
        threads[i].group_stop = threads[i].pending_sig = 0;
    }
    t->threads = threads;
    t->maps = maps;
    t->copy = c;
    t->changed = 1;
    return 0;
}
