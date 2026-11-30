/* cfg.c - the control-flow graph of one function, and its layout as text.
 *
 * Blocks are laid out in layers, top to bottom, by their longest path from the
 * entry. Forward edges run down through the gaps between layers, each on a row
 * of its own; edges that close loops go round by a margin on the left. */
#define _GNU_SOURCE
#include "cfg.h"
#include "disasm.h"
#include "symbols.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FUNCTION (64 * 1024)
#define BOX_WIDTH 46
#define GAP 3
#define MAX_CELLS (16u << 20)
#define LINE_SIZE 96

void cfg_free(struct cfg *g)
{
    free(g->b);
    free(g->cells);
    free(g->line_addr);
    memset(g, 0, sizeof *g);
}

int cfg_block_at(const struct cfg *g, uint64_t addr)
{
    for (int i = 0; i < g->n; i++)
        if (addr >= g->b[i].start && addr < g->b[i].end)
            return i;
    return -1;
}

/* ---- splitting into blocks -------------------------------------------- */

struct line {
    uint64_t addr, target;
    int len, leader;
    int is_jump, uncond, is_ret, inside; /* inside: target is in the function */
    int has_target;
};

static int line_at(const struct line *v, int n, uint64_t addr)
{
    int lo = 0, hi = n;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (v[mid].addr < addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && v[lo].addr == addr ? lo : -1;
}

/* Alignment padding that nothing leads to is not worth a box. */
static void drop_padding(struct target *t, struct cfg *g)
{
    int entered[CFG_MAX_BLOCKS] = { 1 }, moved[CFG_MAX_BLOCKS];
    for (int i = 0; i < g->n; i++)
        for (int e = 0; e < g->b[i].nsucc; e++)
            entered[g->b[i].succ[e]] = 1;

    int kept = 0;
    for (int i = 0; i < g->n; i++) {
        int padding = !entered[i];
        for (uint64_t a = g->b[i].start; padding && a < g->b[i].end;) {
            struct insn in;
            dis_one(t, a, &in, 0);
            padding = !strncmp(in.text, "nop", 3) ||
                      !strncmp(in.text, "int3", 4) ||
                      !strncmp(in.text, "cs nop", 6) ||
                      !strncmp(in.text, "data16", 6);
            a += in.len;
        }
        moved[i] = padding ? -1 : kept;
        if (!padding)
            g->b[kept++] = g->b[i];
    }
    g->n = kept;
    /* nothing kept can lead to a dropped block: those had no way in */
    for (int i = 0; i < g->n; i++)
        for (int e = 0; e < g->b[i].nsucc; e++)
            g->b[i].succ[e] = moved[g->b[i].succ[e]];
}

static int fail(char *err, size_t len, const char *why)
{
    snprintf(err, len, "%s", why);
    return -1;
}

int cfg_build(struct target *t, uint64_t addr, struct cfg *g, char *err,
              size_t errlen)
{
    cfg_free(g);
    struct symhit h;
    if (sym_lookup(t, addr, &h) != 0)
        return fail(err, errlen, "no function symbol here, so no bounds");
    if (!h.size)
        return fail(err, errlen, "this symbol has no recorded size");
    if (h.size > MAX_FUNCTION)
        return fail(err, errlen, "function too large to graph");
    g->start = h.start;
    g->end = h.start + h.size;
    snprintf(g->name, sizeof g->name, "%s", h.name);

    struct line *v = malloc(CFG_MAX_INSNS * sizeof *v);
    if (!v)
        return fail(err, errlen, "out of memory");
    int n = 0;
    for (uint64_t a = g->start; a < g->end; n++) {
        if (n == CFG_MAX_INSNS) {
            free(v);
            return fail(err, errlen, "function too large to graph");
        }
        struct insn in;
        dis_one(t, a, &in, 1);
        if (!strcmp(in.text, "??")) {
            free(v);
            return fail(err, errlen, "the code cannot be read");
        }
        v[n] = (struct line){
            .addr = a, .len = in.len, .target = in.target,
            .is_jump = in.is_jump, .is_ret = in.is_ret,
            .uncond = in.is_jump && !strncmp(in.text, "jmp", 3),
            .has_target = in.has_target,
        };
        if (!strncmp(in.text, "bnd jmp", 7) || !strncmp(in.text, "notrack jmp",
                                                        11))
            v[n].uncond = 1;
        if (!strcmp(in.text, "ud2") || !strcmp(in.text, "hlt"))
            v[n].is_ret = 2; /* control stops here */
        v[n].inside = in.is_jump && in.has_target && in.target >= g->start &&
                      in.target < g->end;
        a += in.len;
    }

    /* a block starts at the entry, at a jump target and after any jump */
    v[0].leader = 1;
    for (int i = 0; i < n; i++) {
        if (v[i].inside) {
            int k = line_at(v, n, v[i].target);
            if (k >= 0)
                v[k].leader = 1;
        }
        if ((v[i].is_jump || v[i].is_ret) && i + 1 < n)
            v[i + 1].leader = 1;
    }

    int blocks = 0;
    for (int i = 0; i < n; i++)
        blocks += v[i].leader;
    if (blocks > CFG_MAX_BLOCKS) {
        free(v);
        return fail(err, errlen, "too many blocks to graph");
    }
    g->b = calloc(blocks, sizeof *g->b);
    if (!g->b) {
        free(v);
        return fail(err, errlen, "out of memory");
    }
    for (int i = 0; i < n; i++) {
        if (v[i].leader)
            g->b[g->n++].start = v[i].addr;
        struct block *b = &g->b[g->n - 1];
        b->last = v[i].addr;
        b->end = v[i].addr + v[i].len;
        b->ninsn++;
    }

    for (int i = 0; i < g->n; i++) {
        struct block *b = &g->b[i];
        const struct line *last = &v[line_at(v, n, b->last)];
        if (last->is_ret) {
            b->returns = last->is_ret == 1;
            continue;
        }
        int next = i + 1 < g->n ? i + 1 : -1;
        if (!last->is_jump) {
            if (next >= 0) {
                b->succ[b->nsucc] = next;
                b->kind[b->nsucc++] = E_FALL;
            }
            continue;
        }
        int taken = last->inside ? cfg_block_at(g, last->target) : -1;
        if (taken >= 0 && g->b[taken].start != last->target)
            taken = -1; /* into the middle of an instruction */
        if (!last->uncond && next >= 0) {
            b->succ[b->nsucc] = next;
            b->kind[b->nsucc++] = E_FALSE;
        }
        if (taken >= 0) {
            b->succ[b->nsucc] = taken;
            b->kind[b->nsucc++] = last->uncond ? E_JUMP : E_TRUE;
        } else if (last->has_target) {
            b->leaves = last->target; /* a tail call, usually */
        } else {
            b->unknown = 1;
        }
    }
    free(v);
    drop_padding(t, g);
    return 0;
}

/* ---- layering ---------------------------------------------------------- */

/* depth first: marks edges back to a block still being visited, and records
 * the order in which blocks were finished */
static void visit(struct cfg *g, int i, int *state, int *order, int *done)
{
    state[i] = 1;
    for (int k = 0; k < g->b[i].nsucc; k++) {
        int s = g->b[i].succ[k];
        if (state[s] == 1)
            g->b[i].back[k] = 1;
        else if (!state[s])
            visit(g, s, state, order, done);
    }
    state[i] = 2;
    order[(*done)++] = i;
}

static void assign_layers(struct cfg *g)
{
    int state[CFG_MAX_BLOCKS] = { 0 }, order[CFG_MAX_BLOCKS], done = 0;
    for (int i = 0; i < g->n; i++)
        if (!state[i])
            visit(g, i, state, order, &done);

    for (int i = 0; i < g->n; i++)
        g->b[i].layer = 0;
    /* reverse finishing order is topological once back edges are ignored */
    for (int k = done - 1; k >= 0; k--) {
        const struct block *b = &g->b[order[k]];
        for (int e = 0; e < b->nsucc; e++)
            if (!b->back[e] && g->b[b->succ[e]].layer <= b->layer)
                g->b[b->succ[e]].layer = b->layer + 1;
    }
}

/* ---- layout ------------------------------------------------------------ */

/* a block, or the place where a long edge passes through a layer */
struct node {
    int block; /* -1 for a passing edge */
    int layer, x, w;
    double want;
};

/* an edge is a chain of nodes, one per layer, or a loop round the margin */
struct hop {
    int from, to; /* nodes */
    int out;      /* x offset within the source */
    int style, back, arrow;
    int track, track_in; /* rows used in the gap below and above */
};

struct plan {
    struct node *node;
    int nnode, capnode;
    struct hop *hop;
    int nhop, caphop;
};

static int add_node(struct plan *p, int block, int layer, int w)
{
    if (p->nnode == p->capnode)
        return -1;
    p->node[p->nnode] = (struct node){ block, layer, 0, w, 0 };
    return p->nnode++;
}

static void add_hop(struct plan *p, int from, int to, int out, int style,
                    int back, int arrow)
{
    if (p->nhop < p->caphop)
        p->hop[p->nhop++] =
            (struct hop){ from, to, out, style, back, arrow, 0, 0 };
}

/* one instruction as it appears in a box; step receives its length */
static void box_line(struct target *t, const struct cfg *g, uint64_t a,
                     char *out, size_t len, int *step)
{
    struct insn in;
    dis_one(t, a, &in, 1);
    *step = in.len;
    /* a symbol note without its module */
    const char *bang = strchr(in.note, '!');
    const char *note = bang ? bang + 1 : in.note;
    unsigned off = (unsigned)(a - g->start);

    char op[32];
    snprintf(op, sizeof op, "%.31s", in.text);
    char *space = strchr(op, ' ');
    if ((in.is_jump || in.is_call) && in.has_target && space) {
        *space = '\0';
        if (in.is_jump && in.target >= g->start && in.target < g->end)
            snprintf(out, len, "+%x  %s +%x", off, op,
                     (unsigned)(in.target - g->start));
        else if (note[0])
            snprintf(out, len, "+%x  %s %.44s", off, op, note);
        else
            snprintf(out, len, "+%x  %s 0x%" PRIx64, off, op, in.target);
        return;
    }
    snprintf(out, len, "+%x  %.48s%s%.32s", off, in.text,
             note[0] ? " ; " : "", note);
}

/* Fills lines and b->line_addr with the box contents: every instruction, and a
 * remark if the destination is unknown. Returns how many lines. */
static int box_text(struct target *t, const struct cfg *g, struct block *b,
                    char (*lines)[LINE_SIZE])
{
    int n = 0, step = 1;
    for (uint64_t a = b->start; a < b->end && n < b->ninsn; a += step, n++) {
        b->line_addr[n] = a;
        box_line(t, g, a, lines[n], LINE_SIZE, &step);
    }
    if (b->unknown) {
        b->line_addr[n] = b->end;
        snprintf(lines[n++], LINE_SIZE, "(destination unknown)");
    }
    b->nlines = n;
    return n;
}

int cfg_line_of(const struct block *b, uint64_t addr)
{
    if (addr < b->start || addr >= b->end)
        return -1;
    int line = -1;
    for (int i = 0; i < b->nlines && b->line_addr[i] <= addr; i++)
        line = i;
    return line;
}

static void put_char(struct cfg *g, int x, int y, char ch, int style)
{
    if (x >= 0 && x < g->width && y >= 0 && y < g->height) {
        struct cell *c = &g->cells[(size_t)y * g->width + x];
        c->ch = ch;
        c->style = (uint8_t)style;
    }
}

static void put_lines(struct cfg *g, int x, int y, int bits, int style)
{
    if (x >= 0 && x < g->width && y >= 0 && y < g->height) {
        struct cell *c = &g->cells[(size_t)y * g->width + x];
        c->lines |= (uint8_t)bits;
        c->style = (uint8_t)style;
    }
}

static void vertical(struct cfg *g, int x, int from, int to, int style)
{
    int lo = from < to ? from : to, hi = from < to ? to : from;
    for (int y = lo; y <= hi; y++)
        put_lines(g, x, y, (y > lo ? L_UP : 0) | (y < hi ? L_DOWN : 0),
                  style);
}

static void horizontal(struct cfg *g, int y, int from, int to, int style)
{
    int lo = from < to ? from : to, hi = from < to ? to : from;
    for (int x = lo; x <= hi; x++)
        put_lines(g, x, y, (x > lo ? L_LEFT : 0) | (x < hi ? L_RIGHT : 0),
                  style);
}

static int by_want(const void *a, const void *b, void *arg)
{
    const struct node *nodes = arg;
    const struct node *x = &nodes[*(const int *)a];
    const struct node *y = &nodes[*(const int *)b];
    if (x->want != y->want)
        return x->want < y->want ? -1 : 1;
    return *(const int *)a - *(const int *)b;
}

/* Orders each layer by where its parents are, then spaces it out. */
static void place(struct plan *p, int layers, int margin)
{
    int *row = malloc((size_t)p->nnode * sizeof *row);
    if (!row)
        return;
    for (int layer = 0; layer < layers; layer++) {
        int n = 0;
        for (int i = 0; i < p->nnode; i++)
            if (p->node[i].layer == layer)
                row[n++] = i;
        for (int k = 0; k < n; k++) {
            struct node *node = &p->node[row[k]];
            double sum = 0;
            int count = 0;
            for (int h = 0; h < p->nhop; h++) {
                const struct hop *hop = &p->hop[h];
                if (hop->back || hop->to != row[k])
                    continue;
                const struct node *from = &p->node[hop->from];
                sum += from->x + hop->out;
                count++;
            }
            node->want = count ? sum / count : margin + k;
        }
        qsort_r(row, n, sizeof *row, by_want, p->node);
        int next = margin;
        for (int k = 0; k < n; k++) {
            struct node *node = &p->node[row[k]];
            int x = (int)node->want - node->w / 2;
            node->x = x > next ? x : next;
            next = node->x + node->w + GAP;
        }
    }
    free(row);
}

int cfg_layout(struct target *t, struct cfg *g)
{
    free(g->cells);
    free(g->line_addr);
    g->cells = NULL;
    g->line_addr = NULL;
    if (!g->n)
        return -1;
    assign_layers(g);

    int layers = 0, nback = 0;
    long dummies = 0;
    for (int i = 0; i < g->n; i++) {
        struct block *b = &g->b[i];
        if (b->layer + 1 > layers)
            layers = b->layer + 1;
        for (int e = 0; e < b->nsucc; e++) {
            nback += b->back[e];
            if (!b->back[e])
                dummies += g->b[b->succ[e]].layer - b->layer - 1;
        }
    }
    if (dummies > 20000 || layers < 1 || layers > CFG_MAX_BLOCKS)
        return -1;

    struct plan p = { 0 };
    p.capnode = g->n + (int)dummies;
    p.caphop = 2 * g->n + (int)dummies;
    p.node = malloc((size_t)p.capnode * sizeof *p.node);
    p.hop = malloc((size_t)p.caphop * sizeof *p.hop);
    /* at most a line for each instruction and a remark for each block */
    size_t total = 0;
    for (int i = 0; i < g->n; i++)
        total += (size_t)g->b[i].ninsn + 1;
    char (*text)[LINE_SIZE] = malloc(total * sizeof *text);
    g->line_addr = malloc(total * sizeof *g->line_addr);
    size_t *first = malloc((size_t)g->n * sizeof *first);
    int *gap = calloc((size_t)layers + 1, sizeof *gap);
    int *layer_y = calloc((size_t)layers + 1, sizeof *layer_y);
    int *layer_h = calloc((size_t)layers + 1, sizeof *layer_h);
    int rc = -1;
    if (!p.node || !p.hop || !text || !g->line_addr || !first || !gap ||
        !layer_y || !layer_h)
        goto done;

    size_t used = 0;
    for (int i = 0; i < g->n; i++) {
        struct block *b = &g->b[i];
        first[i] = used;
        b->line_addr = g->line_addr + used;
        int count = box_text(t, g, b, text + used);
        used += (size_t)count;
        int width = 10;
        for (int k = 0; k < count; k++)
            if ((int)strlen(text[first[i] + k]) + 4 > width)
                width = (int)strlen(text[first[i] + k]) + 4;
        b->w = width < BOX_WIDTH ? width : BOX_WIDTH;
        b->h = count + 2;
        add_node(&p, i, b->layer, b->w); /* node i is block i */
        if (b->h > layer_h[b->layer])
            layer_h[b->layer] = b->h;
    }

    for (int i = 0; i < g->n; i++) {
        const struct block *b = &g->b[i];
        for (int e = 0; e < b->nsucc; e++) {
            int style = b->back[e]           ? S_BACK
                        : b->kind[e] == E_TRUE  ? S_TRUE
                        : b->kind[e] == E_FALSE ? S_FALSE
                                                : S_JUMP;
            /* two ways out leave from two places */
            int out = b->nsucc < 2 ? b->w / 2
                      : e == 0     ? b->w / 3
                                   : 2 * b->w / 3;
            int to = b->succ[e];
            if (b->back[e]) {
                add_hop(&p, i, to, out, style, 1, 1);
                continue;
            }
            int from = i, from_out = out;
            for (int layer = b->layer + 1; layer < g->b[to].layer; layer++) {
                int dummy = add_node(&p, -1, layer, 1);
                if (dummy < 0)
                    goto done;
                add_hop(&p, from, dummy, from_out, style, 0, 0);
                from = dummy;
                from_out = 0;
            }
            add_hop(&p, from, to, from_out, style, 0, 1);
        }
    }

    int margin = 2 * (nback < 30 ? nback : 30) + 1;
    place(&p, layers, margin);

    /* gap[k] is the space above layer k; each edge there needs its own row */
    for (int h = 0; h < p.nhop; h++) {
        struct hop *hop = &p.hop[h];
        int below = p.node[hop->from].layer + 1;
        hop->track = gap[below]++;
        if (hop->back)
            hop->track_in = gap[p.node[hop->to].layer]++;
    }
    int y = 0;
    for (int k = 0; k <= layers; k++) {
        int rows = gap[k] ? gap[k] + 2 : k && k < layers ? 1 : 0;
        gap[k] = y; /* now the first row of the gap */
        y += rows;
        if (k < layers) {
            layer_y[k] = y;
            y += layer_h[k];
        }
    }

    int width = margin;
    for (int i = 0; i < p.nnode; i++)
        if (p.node[i].x + p.node[i].w + 1 > width)
            width = p.node[i].x + p.node[i].w + 1;
    g->width = width;
    g->height = y + 1;
    if ((uint64_t)g->width * (uint64_t)g->height > MAX_CELLS)
        goto done;
    g->cells = calloc((size_t)g->width * g->height, sizeof *g->cells);
    if (!g->cells)
        goto done;

    int loops = 0;
    for (int h = 0; h < p.nhop; h++) {
        const struct hop *hop = &p.hop[h];
        const struct node *from = &p.node[hop->from], *to = &p.node[hop->to];
        int sx = from->x + hop->out, dx = to->x + to->w / 2;
        /* leave from under the box, or carry on through a passed layer */
        int sy = from->block >= 0
                     ? layer_y[from->layer] + g->b[from->block].h - 1
                     : layer_y[from->layer] + layer_h[from->layer] - 1;
        int mid = gap[from->layer + 1] + 1 + hop->track;
        int dy = layer_y[to->layer] - 1;
        if (hop->back) {
            int gx = 2 * (loops++ % 30);
            int up = gap[to->layer] + 1 + hop->track_in;
            vertical(g, sx, sy, mid, hop->style);
            horizontal(g, mid, gx, sx, hop->style);
            vertical(g, gx, up, mid, hop->style);
            horizontal(g, up, gx, dx, hop->style);
            vertical(g, dx, up, dy, hop->style);
        } else {
            vertical(g, sx, sy, mid, hop->style);
            horizontal(g, mid, sx, dx, hop->style);
            vertical(g, dx, mid, dy + (to->block < 0 ? 1 : 0), hop->style);
            if (to->block < 0) /* through the layer it only passes */
                vertical(g, dx, dy + 1, dy + layer_h[to->layer], hop->style);
        }
        if (hop->arrow)
            put_char(g, dx, dy, 'v', hop->style);
    }

    for (int i = 0; i < g->n; i++) {
        struct block *b = &g->b[i];
        b->x = p.node[i].x;
        b->y = layer_y[b->layer];
        for (int row = 0; row < b->h; row++) /* boxes cover passing lines */
            for (int col = 0; col < b->w; col++) {
                int cx = b->x + col, cy = b->y + row;
                if (cx < g->width && cy < g->height)
                    g->cells[(size_t)cy * g->width + cx] =
                        (struct cell){ 0, 0, S_TEXT };
            }
        horizontal(g, b->y, b->x, b->x + b->w - 1, S_BOX);
        horizontal(g, b->y + b->h - 1, b->x, b->x + b->w - 1, S_BOX);
        vertical(g, b->x, b->y, b->y + b->h - 1, S_BOX);
        vertical(g, b->x + b->w - 1, b->y, b->y + b->h - 1, S_BOX);
        for (int k = 0; k < b->nlines; k++) {
            const char *line = text[first[i] + k];
            for (int c = 0; line[c] && c < b->w - 4; c++)
                put_char(g, b->x + 2 + c, b->y + 1 + k, line[c], S_TEXT);
        }
    }
    rc = 0;

done:
    free(p.node);
    free(p.hop);
    free(text);
    free(first);
    free(gap);
    free(layer_y);
    free(layer_h);
    return rc;
}
