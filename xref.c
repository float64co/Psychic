/* xref.c - find what refers to a range of addresses.
 *
 * Disassembling everything would be slow, so code is searched for the bytes
 * that could encode a reference (a rip-relative displacement, a branch offset
 * or an absolute address) and only those places are decoded to confirm. */
#define _GNU_SOURCE
#include "xref.h"
#include "disasm.h"
#include "snapshot.h"
#include "symbols.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHUNK (1 << 18)
#define OVERLAP 16
#define MAX_REFS 10000

void xref_free(struct refs *r)
{
    free(r->v);
    memset(r, 0, sizeof *r);
}

static void add(struct refs *r, uint64_t at, uint64_t to, int code)
{
    if (r->n == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        struct ref *v =
            cap <= MAX_REFS * 2 ? realloc(r->v, cap * sizeof *v) : NULL;
        if (!v) {
            r->truncated = 1;
            return;
        }
        r->v = v;
        r->cap = cap;
    }
    if (r->n >= MAX_REFS) {
        r->truncated = 1;
        return;
    }
    r->v[r->n++] = (struct ref){ at, to, code };
    r->ncode += code;
}

/* does the instruction at start refer into the range? */
static int refers(struct target *t, uint64_t start, uint64_t lo, uint64_t hi,
                  uint64_t *to, int *len)
{
    struct insn in;
    dis_one(t, start, &in, 1);
    *len = in.len;
    if (in.has_ref && in.ref >= lo && in.ref < hi)
        *to = in.ref;
    else if (in.has_target && in.target >= lo && in.target < hi)
        *to = in.target;
    else
        return 0;
    return 1;
}

/* The bytes at pos look like part of a reference: find the instruction. */
static void confirm(struct target *t, uint64_t pos, uint64_t lo, uint64_t hi,
                    struct refs *out)
{
    uint64_t start = 0, to;
    int len;
    struct symhit h;
    if (sym_lookup(t, pos, &h) == 0 && pos - h.start < 1 << 16) {
        /* decoding from the function's start gives the true boundaries */
        for (uint64_t a = h.start; a <= pos;) {
            struct insn in;
            dis_one(t, a, &in, 0);
            if (a + in.len > pos) {
                start = a;
                break;
            }
            a += in.len;
        }
        if (!start || !refers(t, start, lo, hi, &to, &len))
            return;
    } else {
        /* no symbol: the longest instruction that fits keeps its prefixes */
        for (int back = 11; back >= 1 && !start; back--)
            if (refers(t, pos - back, lo, hi, &to, &len) &&
                (uint64_t)len >= (uint64_t)back + 1)
                start = pos - back;
        if (!start)
            return;
    }
    for (size_t i = out->n; i-- > 0 && i + 4 > out->n;)
        if (out->v[i].at == start)
            return;
    add(out, start, to, 1);
}

static void search_code(struct target *t, const uint8_t *b, size_t n,
                        uint64_t base, size_t first, uint64_t lo, uint64_t hi,
                        struct refs *out)
{
    for (size_t i = first; i + 4 <= n && !out->truncated; i++) {
        uint32_t u;
        memcpy(&u, b + i, 4);
        uint64_t next = base + i + 4 + (int64_t)(int32_t)u;
        /* an immediate of 0, 1, 2 or 4 bytes may follow a displacement */
        int hit = (next >= lo && next < hi) || (next + 1 >= lo && next + 1 < hi)
                  || (next + 4 >= lo && next + 4 < hi) ||
                  (next + 2 >= lo && next + 2 < hi);
        hit |= u >= lo && u < hi; /* absolute, in non-PIE programs */
        if (!hit && i + 8 <= n) {
            uint64_t q;
            memcpy(&q, b + i, 8);
            hit = q >= lo && q < hi;
        }
        if (hit)
            confirm(t, base + i, lo, hi, out);
    }
}

static void search_data(const uint8_t *b, size_t n, uint64_t base,
                        uint64_t lo, uint64_t hi, struct refs *out)
{
    for (size_t i = 0; i + 8 <= n && !out->truncated; i += 8) {
        uint64_t q;
        memcpy(&q, b + i, 8);
        if (q >= lo && q < hi && !(base + i >= lo && base + i < hi))
            add(out, base + i, q, 0);
    }
}

/* Bulk read; unreadable parts are left zero. */
static void fetch(struct target *t, int mem, uint64_t addr, uint8_t *buf,
                  size_t len)
{
    static uint8_t ok[CHUNK + OVERLAP];
    if (t->copy) {
        target_read(t, addr, buf, ok, len);
        return;
    }
    memset(buf, 0, len);
    for (size_t done = 0; done < len;) {
        ssize_t got = pread(mem, buf + done, len - done, (off_t)(addr + done));
        done += got > 0 ? (size_t)got : 4096; /* skip a bad page */
    }
}

static int by_kind_then_addr(const void *a, const void *b)
{
    const struct ref *x = a, *y = b;
    if (x->code != y->code)
        return y->code - x->code;
    return (x->at > y->at) - (x->at < y->at);
}

uint64_t xref_alias(const struct target *t, uint64_t addr, int n)
{
    const struct mapping *m = target_find_map(t, addr);
    if (!m || m->name[0] != '/')
        return 0;
    uint64_t at = m->offset + (addr - m->start);
    for (size_t i = 0; i < t->nmaps; i++) {
        const struct mapping *o = &t->maps[i];
        if (o != m && !strcmp(o->name, m->name) && at >= o->offset &&
            at - o->offset < o->end - o->start && !n--)
            return o->start + (at - o->offset);
    }
    return 0;
}

int xref_find(struct target *t, uint64_t lo, uint64_t hi, struct refs *out,
              xref_progress progress, void *arg)
{
    xref_free(out);
    pid_t tid = 0;
    for (size_t i = 0; i < t->nthreads && !tid; i++)
        if (t->threads[i].stopped)
            tid = t->threads[i].tid;
    if (!tid || lo >= hi) {
        errno = ESRCH;
        return -1;
    }
    int mem = -1;
    if (!t->copy) {
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/task/%d/mem", (int)t->pid,
                 (int)tid);
        if ((mem = open(path, O_RDONLY | O_CLOEXEC)) < 0)
            return -1;
    }
    uint8_t *buf = malloc(CHUNK + OVERLAP);
    if (!buf) {
        if (mem >= 0)
            close(mem);
        return -1;
    }

    uint64_t total = 0, done = 0;
    for (size_t i = 0; i < t->nmaps; i++)
        if (mapping_readable(&t->maps[i]))
            total += t->maps[i].end - t->maps[i].start;

    for (size_t i = 0; i < t->nmaps && !out->truncated; i++) {
        const struct mapping *m = &t->maps[i];
        if (!mapping_readable(m))
            continue;
        int code = strchr(m->perms, 'x') != NULL;
        for (uint64_t a = m->start; a < m->end && !out->truncated;) {
            if (progress && progress(done, total, arg)) {
                out->truncated = 1;
                break;
            }
            if (t->copy) { /* nothing refers to anything in zero pages */
                uint64_t next = snapshot_next(t->copy, a);
                if (next > a) {
                    next = next < m->end ? next : m->end;
                    done += next - a;
                    a = next;
                    continue;
                }
            }
            size_t step = t->copy ? t->copy->page_size : CHUNK;
            if (step > m->end - a)
                step = m->end - a;
            if (code) {
                /* start a little early, for references across chunks */
                size_t before = a - m->start >= OVERLAP ? OVERLAP : 0;
                fetch(t, mem, a - before, buf, step + before);
                search_code(t, buf, step + before, a - before,
                            before ? before - 3 : 0, lo, hi, out);
            } else {
                fetch(t, mem, a, buf, step);
                search_data(buf, step, a, lo, hi, out);
            }
            a += step;
            done += step;
        }
    }
    free(buf);
    if (mem >= 0)
        close(mem);
    if (out->n)
        qsort(out->v, out->n, sizeof *out->v, by_kind_then_addr);
    return 0;
}
