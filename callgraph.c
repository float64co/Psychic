/* callgraph.c - who calls whom, and which of it is on a thread's stack now. */
#define _GNU_SOURCE
#include "callgraph.h"
#include "disasm.h"
#include "symbols.h"
#include "unwind.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CALLS 2000
#define MAX_FUNCTION (64 * 1024)
#define MAX_SLOTS 32
#define MAX_LIVE 4096

void cg_free(struct calls *c)
{
    free(c->v);
    memset(c, 0, sizeof *c);
}

int cg_function(struct target *t, uint64_t addr, uint64_t *start, char *name,
                size_t len)
{
    struct symhit h;
    if (sym_lookup(t, addr, &h) != 0)
        return -1;
    *start = h.start;
    snprintf(name, len, "%s", h.name);
    return 0;
}

static void add(struct calls *c, uint64_t func, uint64_t site,
                const char *name, int tail)
{
    for (size_t i = 0; i < c->n; i++)
        if (c->v[i].func == func)
            return;
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 16;
        struct call *v =
            cap <= MAX_CALLS ? realloc(c->v, cap * sizeof *v) : NULL;
        if (!v) {
            c->truncated = 1;
            return;
        }
        c->v = v;
        c->cap = cap;
    }
    struct call *e = &c->v[c->n++];
    *e = (struct call){ .func = func, .site = site, .tail = tail };
    snprintf(e->name, sizeof e->name, "%s", name);
}

/* If addr is an import stub, the function it currently leads to. */
static uint64_t through_stub(struct target *t, uint64_t addr)
{
    uint64_t a = addr;
    for (int i = 0; i < 2; i++) {
        struct insn in;
        dis_one(t, a, &in, 1);
        if (in.is_jump && in.has_ref && in.has_target) {
            struct symhit h;
            return sym_lookup(t, in.target, &h) == 0 && !h.offset ? in.target
                                                                  : addr;
        }
        if (strncmp(in.text, "endbr64", 7))
            break;
        a += in.len;
    }
    return addr;
}

static void call_name(struct target *t, uint64_t addr, const char *note,
                      char *out, size_t len)
{
    if (!strncmp(note, "-> ", 3))
        note += 3;
    if (!note[0]) {
        sym_describe(t, addr, out, len);
        if (!out[0])
            snprintf(out, len, "0x%" PRIx64, addr);
        note = out;
    }
    const char *bang = strchr(note, '!');
    char copy[120];
    snprintf(copy, sizeof copy, "%.119s", bang ? bang + 1 : note);
    snprintf(out, len, "%.*s", (int)sizeof copy - 1, copy);
}

void cg_callees(struct target *t, uint64_t start, struct calls *out)
{
    cg_free(out);
    struct symhit h;
    if (sym_lookup(t, start, &h) != 0 || !h.size || h.size > MAX_FUNCTION)
        return;
    uint64_t lo = h.start, hi = h.start + h.size;
    for (uint64_t a = lo; a < hi;) {
        struct insn in;
        dis_one(t, a, &in, 1);
        int leaves = in.is_jump && in.has_target &&
                     (in.target < lo || in.target >= hi);
        if (in.is_call || leaves) {
            if (in.has_target) {
                char name[120];
                call_name(t, in.target, in.note, name, sizeof name);
                add(out, through_stub(t, in.target), a, name, leaves);
            } else {
                out->indirect++;
            }
        }
        a += in.len;
    }
}

/* adds the function around each calling instruction in refs */
static void add_callers(struct target *t, const struct refs *refs,
                        struct calls *out)
{
    for (size_t i = 0; i < refs->ncode; i++) {
        uint64_t at = refs->v[i].at;
        struct insn in;
        dis_one(t, at, &in, 1);
        if (!in.is_call && !in.is_jump)
            continue;
        struct symhit h;
        if (sym_lookup(t, at, &h) != 0 || !h.size) {
            continue; /* a stub: its own callers are found separately */
        }
        /* a jump within the function is a loop, not a call */
        if (in.is_jump && in.target >= h.start && in.target < h.start + h.size)
            continue;
        add(out, h.start, at, h.name, in.is_jump);
    }
}

void cg_callers(struct target *t, uint64_t start, struct calls *out,
                xref_progress progress, void *arg)
{
    cg_free(out);
    struct refs refs = { 0 };
    if (xref_find(t, start, start + 1, &refs, progress, arg) != 0)
        return;
    out->truncated |= refs.truncated;
    add_callers(t, &refs, out);

    /* Calls from other modules go through a stub that jumps via a slot
     * holding our address: find the slots, their stubs, and those callers. */
    uint64_t slots[MAX_SLOTS];
    int nslots = 0;
    for (size_t i = refs.ncode; i < refs.n && nslots < MAX_SLOTS; i++)
        if (sym_got_name(t, refs.v[i].at))
            slots[nslots++] = refs.v[i].at;
    for (int s = 0; s < nslots; s++) {
        if (xref_find(t, slots[s], slots[s] + 8, &refs, progress, arg) != 0)
            break;
        uint64_t stubs[8];
        int nstubs = 0;
        for (size_t i = 0; i < refs.ncode && nstubs < 8; i++) {
            struct insn in;
            dis_one(t, refs.v[i].at, &in, 1);
            struct symhit h;
            if (in.is_call) { /* called through the slot directly */
                if (sym_lookup(t, in.addr, &h) == 0 && h.size)
                    add(out, h.start, in.addr, h.name, 0);
            } else if (in.is_jump) {
                uint8_t b[4], ok[4];
                target_read(t, in.addr - 4, b, ok, 4);
                int endbr = ok[0] && !memcmp(b, "\xf3\x0f\x1e\xfa", 4);
                stubs[nstubs++] = in.addr - (endbr ? 4 : 0);
            }
        }
        for (int k = 0; k < nstubs; k++) {
            struct refs calls = { 0 };
            if (xref_find(t, stubs[k], stubs[k] + 1, &calls, progress, arg) ==
                0)
                add_callers(t, &calls, out);
            xref_free(&calls);
        }
    }
    xref_free(&refs);
}

/* ---- what is on the stacks --------------------------------------------- */

static struct {
    uint64_t pc, func;
    int level;
} live[MAX_LIVE];
static int nlive;

void cg_live_reset(void)
{
    nlive = 0;
}

void cg_live_update(struct target *t, pid_t selected)
{
    nlive = 0;
    /* the selected thread first, so that the limit never cuts it off */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < t->nthreads && nlive < MAX_LIVE; i++) {
            pid_t tid = t->threads[i].tid;
            if ((tid == selected) != (pass == 0))
                continue;
            struct user_regs_struct regs;
            struct frame f[64];
            if (target_getregs(t, tid, &regs) != 0)
                continue;
            int n = unwind_stack(t, &regs, f, 64);
            for (int k = 0; k < n && nlive < MAX_LIVE; k++) {
                struct symhit h;
                uint64_t at = f[k].signal ? f[k].pc : f[k].pc - 1;
                live[nlive].pc = at;
                live[nlive].func = sym_lookup(t, at, &h) == 0 ? h.start : 0;
                live[nlive++].level = tid == selected ? 2 : 1;
            }
        }
    }
}

int cg_live_level(uint64_t func)
{
    int level = 0;
    for (int i = 0; i < nlive; i++)
        if (live[i].func == func && live[i].level > level)
            level = live[i].level;
    return level;
}

int cg_live_between(uint64_t lo, uint64_t hi)
{
    int level = 0;
    for (int i = 0; i < nlive; i++)
        if (live[i].pc >= lo && live[i].pc < hi && live[i].level > level)
            level = live[i].level;
    return level;
}
