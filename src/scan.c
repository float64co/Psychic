/* scan.c - find every string in a stopped process's memory.
 *
 * PTRACE_PEEKDATA moves one word per system call, far too slow for a whole
 * address space, so this reads /proc/PID/task/TID/mem, which the kernel allows
 * us to do because we are the tracer. */
#define _GNU_SOURCE
#include "scan.h"
#include "snapshot.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHUNK (1 << 20)
#define MAX_ENTRIES (4u * 1000 * 1000)
#define MAX_ARENA ((size_t)512 << 20)

/* a run of characters being collected */
struct run {
    uint64_t addr;
    uint32_t len, chars;
    int wide;                    /* contains non-ASCII */
    char text[SCAN_MAX_BYTES];
};

struct state {
    struct strings *s;
    uint32_t region;
    struct run narrow, utf16;
    /* partly decoded UTF-8 sequence */
    unsigned char seq[4];
    int have, need;
    uint64_t seq_addr;
    /* UTF-16LE: a printable byte waiting for its zero */
    int held;
    unsigned char held_byte;
    uint64_t held_addr;
};

static void emit(struct state *st, struct run *r, int enc)
{
    struct strings *s = st->s;
    uint32_t len = r->len, chars = r->chars;
    r->len = r->chars = 0;
    int wide = r->wide;
    r->wide = 0;
    if (chars < SCAN_MIN_CHARS || s->truncated)
        return;

    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 4096;
        struct found *v =
            cap <= MAX_ENTRIES * 2 ? realloc(s->v, cap * sizeof *v) : NULL;
        if (!v) {
            s->truncated = 1;
            return;
        }
        s->v = v;
        s->cap = cap;
    }
    if (s->used + len + 1 > s->arena_cap) {
        size_t cap = s->arena_cap ? s->arena_cap * 2 : 1 << 16;
        char *a = cap <= MAX_ARENA ? realloc(s->arena, cap) : NULL;
        if (!a) {
            s->truncated = 1;
            return;
        }
        s->arena = a;
        s->arena_cap = cap;
    }

    struct found *f = &s->v[s->n++];
    memset(f, 0, sizeof *f);
    f->addr = r->addr;
    f->text = s->used;
    f->chars = chars;
    f->region = st->region;
    f->enc = enc == ENC_ASCII && wide ? ENC_UTF8 : enc;
    memcpy(s->arena + s->used, r->text, len);
    s->arena[s->used + len] = '\0';
    s->used += len + 1;
}

static void append(struct state *st, struct run *r, int enc, uint64_t addr,
                   const unsigned char *bytes, int n)
{
    if (r->len + n >= SCAN_MAX_BYTES)
        emit(st, r, enc);
    if (!r->len)
        r->addr = addr;
    memcpy(r->text + r->len, bytes, n);
    r->len += n;
    r->chars++;
    if (n > 1)
        r->wide = 1;
}

static int printable(unsigned char c)
{
    return (c >= 0x20 && c < 0x7f) || c == '\t';
}

/* rejects overlong forms, surrogates, C1 controls, private use, specials */
static int good_codepoint(const unsigned char *p, int n)
{
    static const uint32_t smallest[] = { 0, 0, 0xa0, 0x800, 0x10000 };
    uint32_t cp = p[0] & (0x7f >> n);
    for (int i = 1; i < n; i++)
        cp = cp << 6 | (p[i] & 0x3f);
    return cp >= smallest[n] && cp < 0xf0000 &&
           !(cp >= 0xd800 && cp <= 0xf8ff) && !(cp >= 0xfff0 && cp <= 0xffff);
}

static void feed_utf8(struct state *st, unsigned char c, uint64_t addr)
{
    if (st->need) {
        if ((c & 0xc0) == 0x80) {
            st->seq[st->have++] = c;
            if (st->have < st->need)
                return;
            int n = st->need;
            st->need = 0;
            if (good_codepoint(st->seq, n))
                append(st, &st->narrow, ENC_ASCII, st->seq_addr, st->seq, n);
            else
                emit(st, &st->narrow, ENC_ASCII);
            return;
        }
        st->need = 0; /* broken sequence; look at c afresh */
        emit(st, &st->narrow, ENC_ASCII);
    }
    if (printable(c)) {
        append(st, &st->narrow, ENC_ASCII, addr, &c, 1);
    } else if (c >= 0xc2 && c <= 0xf4) {
        st->seq[0] = c;
        st->have = 1;
        st->need = c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        st->seq_addr = addr;
    } else {
        emit(st, &st->narrow, ENC_ASCII);
    }
}

/* ASCII-range UTF-16LE only: other scripts are indistinguishable from noise */
static void feed_utf16(struct state *st, unsigned char c, uint64_t addr)
{
    if (st->held) {
        st->held = 0;
        if (!c) {
            append(st, &st->utf16, ENC_UTF16, st->held_addr, &st->held_byte,
                   1);
            return;
        }
        emit(st, &st->utf16, ENC_UTF16);
    }
    if (printable(c)) {
        st->held = 1;
        st->held_byte = c;
        st->held_addr = addr;
    } else {
        emit(st, &st->utf16, ENC_UTF16);
    }
}

static void end_runs(struct state *st)
{
    emit(st, &st->narrow, ENC_ASCII);
    emit(st, &st->utf16, ENC_UTF16);
    st->need = st->held = 0;
}

/* like pread on a snapshot, for at most one page */
static ssize_t read_copy(struct target *t, uint64_t a, unsigned char *buf,
                         size_t len)
{
    static uint8_t ok[65536];
    target_read(t, a, buf, ok, len);
    return ok[0] ? (ssize_t)len : -1;
}

static int by_text(const void *a, const void *b, void *arg)
{
    const struct strings *s = arg;
    size_t i = *(const uint32_t *)a, j = *(const uint32_t *)b;
    int c = strcmp(s->arena + s->v[i].text, s->arena + s->v[j].text);
    return c ? c : (i > j) - (i < j);
}

static int by_addr(const void *a, const void *b)
{
    uint64_t x = ((const struct found *)a)->addr;
    uint64_t y = ((const struct found *)b)->addr;
    return (x > y) - (x < y);
}

static void group_duplicates(struct strings *s)
{
    uint32_t *order = malloc((s->n ? s->n : 1) * sizeof *order);
    for (size_t i = 0; i < s->n; i++) {
        s->v[i].group = (uint32_t)i;
        s->v[i].count = 1;
    }
    if (!order)
        return;
    for (size_t i = 0; i < s->n; i++)
        order[i] = (uint32_t)i;
    qsort_r(order, s->n, sizeof *order, by_text, s);
    for (size_t i = 0, end; i < s->n; i = end) {
        const char *text = s->arena + s->v[order[i]].text;
        for (end = i + 1; end < s->n; end++)
            if (strcmp(s->arena + s->v[order[end]].text, text))
                break;
        for (size_t k = i; k < end; k++) {
            s->v[order[k]].group = order[i];
            s->v[order[k]].count = (uint32_t)(end - i);
        }
    }
    free(order);
}

static int by_string(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int strings_mark_new(const struct strings *now, const struct strings *before,
                     unsigned char *flags)
{
    const char **old = malloc((before->n ? before->n : 1) * sizeof *old);
    if (!old)
        return -1;
    for (size_t i = 0; i < before->n; i++)
        old[i] = before->arena + before->v[i].text;
    if (before->n)
        qsort(old, before->n, sizeof *old, by_string);
    for (size_t i = 0; i < now->n; i++) {
        const char *text = now->arena + now->v[i].text;
        flags[i] = !before->n || !bsearch(&text, old, before->n, sizeof *old,
                                          by_string);
    }
    free(old);
    return 0;
}

void strings_free(struct strings *s)
{
    free(s->v);
    free(s->arena);
    free(s->regions);
    memset(s, 0, sizeof *s);
}

int strings_scan(struct strings *s, struct target *t, scan_progress progress,
                 void *arg)
{
    strings_free(s);

    pid_t tid = 0;
    for (size_t i = 0; i < t->nthreads && !tid; i++)
        if (t->threads[i].stopped)
            tid = t->threads[i].tid;
    if (!tid) {
        errno = ESRCH;
        return -1;
    }
    target_load_maps(t);

    int fd = -1;
    if (!t->copy) {
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/task/%d/mem", (int)t->pid,
                 (int)tid);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return -1;
    }

    unsigned char *buf = malloc(CHUNK);
    struct state *st = calloc(1, sizeof *st);
    s->regions = malloc((t->nmaps ? t->nmaps : 1) * sizeof *s->regions);
    if (!buf || !st || !s->regions) {
        free(buf);
        free(st);
        if (fd >= 0)
            close(fd);
        strings_free(s);
        errno = ENOMEM;
        return -1;
    }
    if (t->nmaps)
        memcpy(s->regions, t->maps, t->nmaps * sizeof *s->regions);
    s->nregions = t->nmaps;
    st->s = s;

    uint64_t total = 0, done = 0;
    for (size_t i = 0; i < s->nregions; i++)
        if (mapping_readable(&s->regions[i]))
            total += s->regions[i].end - s->regions[i].start;

    uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    for (size_t i = 0; i < s->nregions && !s->truncated; i++) {
        const struct mapping *m = &s->regions[i];
        if (!mapping_readable(m))
            continue;
        st->region = (uint32_t)i;
        uint64_t a = m->start;
        while (a < m->end && !s->truncated) {
            if (progress && progress(done, total, arg)) {
                s->truncated = 1;
                break;
            }
            size_t want = m->end - a < CHUNK ? m->end - a : CHUNK;
            ssize_t got;
            if (t->copy) {
                uint64_t next = snapshot_next(t->copy, a);
                if (next > a) { /* jump over zeros, which end any string */
                    feed_utf8(st, 0, a);
                    feed_utf16(st, 0, a);
                    end_runs(st);
                    next = next < m->end ? next : m->end;
                    done += next - a;
                    a = next;
                    continue;
                }
                got = read_copy(t, a, buf, want < page ? want : page);
            } else {
                got = pread(fd, buf, want, (off_t)a);
            }
            if (got <= 0) { /* skip the page that cannot be read */
                end_runs(st);
                s->unread += page;
                a += page;
                done += page;
                continue;
            }
            for (ssize_t k = 0; k < got; k++) {
                feed_utf8(st, buf[k], a + k);
                feed_utf16(st, buf[k], a + k);
            }
            a += got;
            done += got;
        }
        /* a cancelled scan still keeps the run in progress */
        int cut = s->truncated;
        s->truncated = 0;
        end_runs(st);
        s->truncated |= cut;
    }

    free(buf);
    free(st);
    if (fd >= 0)
        close(fd);
    if (s->n)
        qsort(s->v, s->n, sizeof *s->v, by_addr);
    group_duplicates(s);
    return 0;
}
