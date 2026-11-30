/* graphview.c - draws the two graphs, as a pane or the whole screen. */
#define _GNU_SOURCE
#include "graphview.h"
#include "callgraph.h"
#include "cfg.h"
#include "symbols.h"
#include "ui.h"

#include <curses.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_NODES 3000

/* ---- state ------------------------------------------------------------- */

static struct {
    struct cfg g;
    int ok;
    uint64_t failed_at; /* do not retry an address that cannot be graphed */
    char error[96];
    int ox, oy;         /* top left of what is shown */
    int selected;       /* block, from the cursor */
    int followed;       /* the block the view last scrolled to */
    uint64_t seen;      /* the cursor it last kept in sight */
    int rows, cols;     /* size of the inside of the frame */
    int fresh;          /* a new drawing: centre it */
    int dragging, grab_row, grab_col, grab_ox, grab_oy;
} flow;

/* a row of the call tree */
struct cnode {
    uint64_t func, site;
    char name[120];
    enum { N_ROOT, N_CALLER, N_CALLEE, N_HEADING, N_NOTE } kind;
    int depth, open, tail, recursive;
};

static struct {
    struct cnode *v;
    int n, cap;
    uint64_t root;
    int sel, top, rows;
} tree;

static int live_stale = 1;
static pid_t live_tid;

void graph_invalidate(void)
{
    cfg_free(&flow.g);
    flow.ok = 0;
    flow.failed_at = 0;
    flow.dragging = 0;
    tree.n = 0;
    tree.root = 0;
    live_stale = 1;
}

static void need_live(struct target *t, pid_t tid)
{
    if (live_stale || live_tid != tid) {
        cg_live_update(t, tid);
        live_tid = tid;
        live_stale = 0;
    }
}

static void frame_box(int y, int x, int h, int w, const char *title,
                      int focused)
{
    int attr = focused ? (int)(COLOR_PAIR(C_TITLE) | A_BOLD) : (int)A_NORMAL;
    for (int i = 0; i < h; i++)
        mvhline(y + i, x, ' ', w);
    attron(attr);
    mvhline(y, x + 1, ACS_HLINE, w - 2);
    mvhline(y + h - 1, x + 1, ACS_HLINE, w - 2);
    mvvline(y + 1, x, ACS_VLINE, h - 2);
    mvvline(y + 1, x + w - 1, ACS_VLINE, h - 2);
    mvaddch(y, x, ACS_ULCORNER);
    mvaddch(y, x + w - 1, ACS_URCORNER);
    mvaddch(y + h - 1, x, ACS_LLCORNER);
    mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
    mvprintw(y, x + 2, " %.*s ", w - 6, title);
    attroff(attr);
}

/* ---- control flow ------------------------------------------------------ */

static void ensure_flow(struct target *t, uint64_t cursor)
{
    if (flow.ok && cursor >= flow.g.start && cursor < flow.g.end)
        return;
    if (!flow.ok && flow.failed_at == cursor)
        return;
    flow.ok = cfg_build(t, cursor, &flow.g, flow.error, sizeof flow.error) == 0;
    if (flow.ok && cfg_layout(t, &flow.g) != 0) {
        flow.ok = 0;
        snprintf(flow.error, sizeof flow.error, "too large to draw");
    }
    flow.failed_at = flow.ok ? 0 : cursor;
    flow.followed = -1;
    flow.seen = 0;
    flow.fresh = 1;
    flow.dragging = 0;
}

static chtype line_glyph(int bits)
{
    switch (bits) {
    case L_UP: case L_DOWN: case L_UP | L_DOWN: return ACS_VLINE;
    case L_LEFT: case L_RIGHT: case L_LEFT | L_RIGHT: return ACS_HLINE;
    case L_DOWN | L_RIGHT: return ACS_ULCORNER;
    case L_DOWN | L_LEFT: return ACS_URCORNER;
    case L_UP | L_RIGHT: return ACS_LLCORNER;
    case L_UP | L_LEFT: return ACS_LRCORNER;
    case L_UP | L_DOWN | L_RIGHT: return ACS_LTEE;
    case L_UP | L_DOWN | L_LEFT: return ACS_RTEE;
    case L_DOWN | L_LEFT | L_RIGHT: return ACS_TTEE;
    case L_UP | L_LEFT | L_RIGHT: return ACS_BTEE;
    default: return ACS_PLUS;
    }
}

static int style_attr(int style)
{
    switch (style) {
    case S_TRUE: return (int)COLOR_PAIR(C_HEAP);
    case S_FALSE: return (int)COLOR_PAIR(C_CHANGED);
    case S_BACK: return (int)(COLOR_PAIR(C_STACK) | A_BOLD);
    case S_JUMP: return (int)COLOR_PAIR(C_DATA);
    default: return (int)A_NORMAL;
    }
}

/* scroll just enough to show a block, preferring its top */
static void follow(const struct block *b)
{
    if (b->x < flow.ox || b->x + b->w > flow.ox + flow.cols)
        flow.ox = b->x + b->w / 2 - flow.cols / 2;
    if (b->y < flow.oy || b->y + b->h > flow.oy + flow.rows)
        flow.oy = b->h >= flow.rows ? b->y : b->y - (flow.rows - b->h) / 3;
}

/* How far past the edges of a large drawing the view may go. */
#define MARGIN_X 4
#define MARGIN_Y 2

/* ox is the column of the drawing at the left of the pane, so it is negative
 * when the drawing starts further right. */
static int limit(int at, int content, int view, int margin)
{
    /* smaller than the pane: it moves about but stays wholly inside */
    int lo = content <= view ? content - view : -margin;
    int hi = content <= view ? 0 : content - view + margin;
    return at < lo ? lo : at > hi ? hi : at;
}

static void clamp_view(void)
{
    flow.ox = limit(flow.ox, flow.g.width, flow.cols, MARGIN_X);
    flow.oy = limit(flow.oy, flow.g.height, flow.rows, MARGIN_Y);
}

int flow_dragging(void)
{
    return flow.dragging;
}

void flow_drag(int row, int col)
{
    if (!flow.ok || !flow.dragging)
        return;
    flow.ox = flow.grab_ox - (col - flow.grab_col);
    flow.oy = flow.grab_oy - (row - flow.grab_row);
    clamp_view();
}

void flow_release(void)
{
    flow.dragging = 0;
}

void flow_draw(struct target *t, int y, int x, int h, int w, uint64_t cursor,
               pid_t tid, int focused)
{
    ensure_flow(t, cursor);
    char title[200];
    if (flow.ok)
        snprintf(title, sizeof title, "Flow: %s (%d block%s)", flow.g.name,
                 flow.g.n, flow.g.n == 1 ? "" : "s");
    else
        snprintf(title, sizeof title, "Flow");
    frame_box(y, x, h, w, title, focused);
    flow.rows = h - 2;
    flow.cols = w - 2;
    if (!flow.ok) {
        mvaddnstr(y + 1, x + 2, flow.error, w - 4);
        return;
    }
    need_live(t, tid);
    if (flow.fresh) { /* centred across, from the top */
        flow.ox = flow.g.width < flow.cols
                      ? -((flow.cols - flow.g.width) / 2) : 0;
        flow.oy = 0;
        flow.fresh = 0;
    }

    flow.selected = cfg_block_at(&flow.g, cursor);
    if (flow.selected >= 0 &&
        (flow.selected != flow.followed || cursor != flow.seen)) {
        const struct block *b = &flow.g.b[flow.selected];
        if (flow.selected != flow.followed)
            follow(b);
        /* a box can be taller than the pane: keep the cursor's line in it */
        int line = cfg_line_of(b, cursor);
        int row = b->y + 1 + line;
        if (line > 0 && (row < flow.oy || row >= flow.oy + flow.rows))
            flow.oy = row - flow.rows / 2;
        flow.followed = flow.selected;
        flow.seen = cursor;
    }
    clamp_view();

    for (int r = 0; r < flow.rows; r++) {
        int gy = flow.oy + r;
        if (gy < 0 || gy >= flow.g.height)
            continue;
        const struct cell *row = &flow.g.cells[(size_t)gy * flow.g.width];
        for (int c = 0; c < flow.cols; c++) {
            int gx = flow.ox + c;
            if (gx < 0 || gx >= flow.g.width)
                continue;
            const struct cell *cell = &row[gx];
            if (cell->ch)
                mvaddch(y + 1 + r, x + 1 + c,
                        (chtype)(unsigned char)cell->ch |
                            (chtype)style_attr(cell->style));
            else if (cell->lines)
                mvaddch(y + 1 + r, x + 1 + c,
                        line_glyph(cell->lines) |
                            (chtype)style_attr(cell->style));
        }
    }

    /* the instruction at the cursor, within its box */
    if (flow.selected >= 0) {
        const struct block *b = &flow.g.b[flow.selected];
        int line = cfg_line_of(b, cursor);
        int row = b->y + 1 + line - flow.oy;
        if (line >= 0 && row >= 0 && row < flow.rows)
            for (int c = 1; c < b->w - 1; c++) {
                int col = b->x + c - flow.ox;
                if (col < 0 || col >= flow.cols)
                    continue;
                const struct cell *cell =
                    &flow.g.cells[(size_t)(b->y + 1 + line) * flow.g.width +
                                  b->x + c];
                mvaddch(y + 1 + row, x + 1 + col,
                        (chtype)(unsigned char)(cell->ch ? cell->ch : ' ') |
                            A_REVERSE);
            }
    }

    /* the selected block and where threads are, painted over the top */
    for (int i = 0; i < flow.g.n; i++) {
        const struct block *b = &flow.g.b[i];
        int level = cg_live_between(b->start, b->end);
        if (i != flow.selected && !level)
            continue;
        int attr = i == flow.selected
                       ? (int)(COLOR_PAIR(C_STACK) | A_BOLD | A_REVERSE)
                       : (int)(COLOR_PAIR(C_CODE) | A_BOLD);
        char label[64];
        snprintf(label, sizeof label, " %s%s ",
                 level == 2 ? "> here" : level ? "o thread here" : "",
                 i == flow.selected && !level ? "selected" : "");
        int row = b->y - flow.oy;
        for (int c = 0; c < b->w; c++) { /* the top border */
            int col = b->x + c - flow.ox;
            if (row >= 0 && row < flow.rows && col >= 0 && col < flow.cols) {
                chtype ch = c == 0              ? ACS_ULCORNER
                            : c == b->w - 1     ? ACS_URCORNER
                                                : ACS_HLINE;
                if (c >= 2 && c - 2 < (int)strlen(label) && c < b->w - 1)
                    ch = (chtype)(unsigned char)label[c - 2];
                mvaddch(y + 1 + row, x + 1 + col, ch | (chtype)attr);
            }
        }
    }
}

/* the neighbouring block in the given direction, or -1 */
static int neighbour(int from, int c)
{
    const struct block *b = &flow.g.b[from];
    int best = -1, score = 0;
    for (int i = 0; i < flow.g.n; i++) {
        const struct block *o = &flow.g.b[i];
        int joined = 0, loop = 0;
        const struct block *src = c == KEY_DOWN ? b : o;
        int dst = c == KEY_DOWN ? i : from;
        if (c == KEY_DOWN || c == KEY_UP)
            for (int e = 0; e < src->nsucc; e++)
                if (src->succ[e] == dst) {
                    joined = 1;
                    loop = src->back[e];
                }
        int s;
        if (c == KEY_DOWN || c == KEY_UP) {
            if (!joined || i == from)
                continue;
            s = abs((o->x + o->w / 2) - (b->x + b->w / 2)) + loop * 100000;
        } else {
            int dx = o->x - b->x;
            if (o->layer != b->layer || (c == KEY_LEFT ? dx >= 0 : dx <= 0))
                continue;
            s = abs(dx);
        }
        if (best < 0 || s < score) {
            best = i;
            score = s;
        }
    }
    return best;
}

enum graph_result flow_key(int c, uint64_t *cursor)
{
    switch (c) {
    case 'k': c = KEY_UP; break;
    case 'j': c = KEY_DOWN; break;
    case 'h': c = KEY_LEFT; break;
    case 'l': c = KEY_RIGHT; break;
    }
    switch (c) {
    case KEY_UP: case KEY_DOWN: case KEY_LEFT: case KEY_RIGHT: {
        if (!flow.ok || flow.selected < 0)
            return GV_HANDLED;
        int to = neighbour(flow.selected, c);
        if (to >= 0) {
            flow.selected = to;
            *cursor = flow.g.b[to].start;
        }
        return GV_HANDLED;
    }
    /* scroll without moving, for graphs bigger than the pane */
    case KEY_PPAGE: flow.oy -= flow.rows / 2; clamp_view(); return GV_HANDLED;
    case KEY_NPAGE: flow.oy += flow.rows / 2; clamp_view(); return GV_HANDLED;
    case '<': flow.ox -= flow.cols / 3; clamp_view(); return GV_HANDLED;
    case '>': flow.ox += flow.cols / 3; clamp_view(); return GV_HANDLED;
    case '\n': case '\r': case KEY_ENTER: return GV_ENTER;
    }
    return GV_UNHANDLED;
}

int flow_mouse(int row, int col, int wheel, uint64_t *cursor)
{
    if (!flow.ok)
        return 0;
    if (wheel) {
        flow.oy += wheel * WHEEL_STEP;
        clamp_view();
        return 0;
    }
    int gx = flow.ox + col, gy = flow.oy + row;
    for (int i = 0; i < flow.g.n; i++) {
        const struct block *b = &flow.g.b[i];
        if (gx >= b->x && gx < b->x + b->w && gy >= b->y && gy < b->y + b->h) {
            flow.followed = i; /* already in view: do not scroll */
            int line = gy - b->y - 1;
            if (line < 0 || line >= b->nlines)
                *cursor = b->start; /* the border: the block as a whole */
            else
                *cursor = b->line_addr[line] < b->end ? b->line_addr[line]
                                                      : b->last;
            flow.seen = *cursor;
            return 1;
        }
    }
    /* the background: take hold of the drawing */
    if (row >= 0 && row < flow.rows && col >= 0 && col < flow.cols) {
        flow.dragging = 1;
        flow.grab_row = row;
        flow.grab_col = col;
        flow.grab_ox = flow.ox;
        flow.grab_oy = flow.oy;
    }
    return 0;
}

/* ---- call graph -------------------------------------------------------- */

static struct cnode *insert(int at, int count)
{
    if (tree.n + count > tree.cap) {
        int cap = tree.cap ? tree.cap : 64;
        while (cap < tree.n + count)
            cap *= 2;
        struct cnode *v =
            cap <= MAX_NODES * 2 ? realloc(tree.v, (size_t)cap * sizeof *v)
                                 : NULL;
        if (!v)
            return NULL;
        tree.v = v;
        tree.cap = cap;
    }
    memmove(tree.v + at + count, tree.v + at,
            (size_t)(tree.n - at) * sizeof *tree.v);
    memset(tree.v + at, 0, (size_t)count * sizeof *tree.v);
    tree.n += count;
    return tree.v + at;
}

struct progress_arg {
    const volatile sig_atomic_t *quit;
    struct timespec began;
};

static int cancelled(uint64_t done, uint64_t total, void *p)
{
    (void)done;
    (void)total;
    const struct progress_arg *a = p;
    if (a->quit && *a->quit)
        return 1;
    /* leave typed keys alone unless the search is making the user wait */
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double waited = (now.tv_sec - a->began.tv_sec) +
                    (now.tv_nsec - a->began.tv_nsec) / 1e9;
    if (waited < 0.4)
        return 0;
    mvaddstr(LINES - 1, 0, "Searching for callers...  (Esc cancels)");
    clrtoeol();
    refresh();
    timeout(0);
    int key = getch();
    timeout(100);
    return key == 27;
}

/* Puts the callers or callees of the node at index i beneath it. */
static void expand(struct target *t, int i,
                   const volatile sig_atomic_t *quit)
{
    struct cnode parent = tree.v[i];
    struct calls calls = { 0 };
    int up = parent.kind == N_CALLER;
    if (up) {
        struct progress_arg arg = { .quit = quit };
        clock_gettime(CLOCK_MONOTONIC, &arg.began);
        cg_callers(t, parent.func, &calls, cancelled, &arg);
    } else {
        cg_callees(t, parent.func, &calls);
    }

    int extra = calls.indirect || calls.truncated || !calls.n;
    int count = (int)calls.n + extra;
    struct cnode *n = tree.n + count <= MAX_NODES ? insert(i + 1, count) : NULL;
    if (n) {
        tree.v[i].open = 1;
        for (size_t k = 0; k < calls.n; k++) {
            struct cnode *c = &n[k];
            c->func = calls.v[k].func;
            c->site = calls.v[k].site;
            c->tail = calls.v[k].tail;
            c->kind = parent.kind;
            c->depth = parent.depth + 1;
            snprintf(c->name, sizeof c->name, "%s", calls.v[k].name);
            /* already above us in this branch? */
            for (int j = i, depth = parent.depth; j >= 0; j--)
                if (tree.v[j].depth <= depth && tree.v[j].kind != N_HEADING) {
                    c->recursive |= tree.v[j].func == c->func;
                    depth = tree.v[j].depth - 1;
                }
            c->recursive |= c->func == tree.root;
        }
        if (extra) {
            struct cnode *note = &n[calls.n];
            note->kind = N_NOTE;
            note->depth = parent.depth + 1;
            if (calls.indirect)
                snprintf(note->name, sizeof note->name,
                         "+ %d call%s through a pointer: destination unknown",
                         calls.indirect, calls.indirect == 1 ? "" : "s");
            else
                snprintf(note->name, sizeof note->name,
                         calls.truncated ? "(search incomplete)"
                         : up            ? "(no direct callers found)"
                                         : "(calls nothing)");
        }
    }
    cg_free(&calls);
}

static void collapse(int i)
{
    int end = i + 1;
    while (end < tree.n && tree.v[end].kind != N_HEADING &&
           tree.v[end].depth > tree.v[i].depth)
        end++;
    memmove(tree.v + i + 1, tree.v + end,
            (size_t)(tree.n - end) * sizeof *tree.v);
    tree.n -= end - i - 1;
    tree.v[i].open = 0;
}

/* a heading, a node standing for the root, and its first level */
static void add_side(struct target *t, int kind, const char *title,
                     uint64_t root)
{
    struct cnode *n = insert(tree.n, 2);
    if (!n)
        return;
    n[0].kind = N_HEADING;
    snprintf(n[0].name, sizeof n[0].name, "%s", title);
    n[1].kind = kind;
    n[1].func = root;
    n[1].site = root;
    char name[120] = "?";
    uint64_t start;
    cg_function(t, root, &start, name, sizeof name);
    snprintf(n[1].name, sizeof n[1].name, "%s", name);
    expand(t, tree.n - 1, NULL);
}

static void ensure_tree(struct target *t, uint64_t cursor)
{
    uint64_t start;
    char name[120];
    if (cg_function(t, cursor, &start, name, sizeof name) != 0) {
        tree.n = 0;
        tree.root = 0;
        return;
    }
    if (tree.n && tree.root == start)
        return;
    tree.n = 0;
    tree.root = start;
    add_side(t, N_CALLEE, "Calls", start);
    add_side(t, N_CALLER, "Called by", start);
    tree.sel = tree.n > 1 ? 1 : 0;
    tree.top = 0;
}

void calls_draw(struct target *t, int y, int x, int h, int w, uint64_t cursor,
                pid_t tid, int focused)
{
    ensure_tree(t, cursor);
    need_live(t, tid);
    frame_box(y, x, h, w, "Call graph   > on this thread's stack  o another's",
              focused);
    tree.rows = h - 2;
    if (!tree.n) {
        mvaddnstr(y + 1, x + 2, "no function symbol here", w - 4);
        return;
    }
    if (tree.sel >= tree.n)
        tree.sel = tree.n - 1;
    if (tree.sel < tree.top)
        tree.top = tree.sel;
    if (tree.sel >= tree.top + tree.rows)
        tree.top = tree.sel - tree.rows + 1;
    if (tree.top == 1)
        tree.top = 0;

    for (int r = 0; r < tree.rows && tree.top + r < tree.n; r++) {
        const struct cnode *c = &tree.v[tree.top + r];
        int attr = A_NORMAL;
        char line[400];
        if (c->kind == N_HEADING) {
            snprintf(line, sizeof line, "%s", c->name);
            attr = (int)(COLOR_PAIR(C_TITLE) | A_BOLD);
        } else if (c->kind == N_NOTE) {
            snprintf(line, sizeof line, "%*s%s", c->depth * 3 + 4, "", c->name);
            attr = A_DIM;
        } else {
            int level = cg_live_level(c->func);
            char mark = level == 2 ? '>' : level ? 'o' : ' ';
            snprintf(line, sizeof line, "%c %*s%c %s%s%s", mark, c->depth * 3,
                     "", c->recursive ? '@' : c->open ? '-' : '+', c->name,
                     c->tail ? "  (tail jump)" : "",
                     c->recursive && c->depth ? "  (recursion)" : "");
            if (level)
                attr = level == 2 ? (int)(COLOR_PAIR(C_CODE) | A_BOLD)
                                  : (int)COLOR_PAIR(C_CODE);
        }
        if (tree.top + r == tree.sel)
            attr |= focused ? A_REVERSE : A_UNDERLINE;
        attron(attr);
        mvaddnstr(y + 1 + r, x + 1, line, w - 2);
        attroff(attr);
    }
}

static void move_tree(int delta)
{
    int v = tree.sel + delta;
    tree.sel = v >= tree.n ? (tree.n ? tree.n - 1 : 0) : v < 0 ? 0 : v;
}

enum graph_result calls_key(struct target *t, int c, uint64_t *addr,
                            const volatile sig_atomic_t *quit)
{
    struct cnode *n = tree.sel < tree.n ? &tree.v[tree.sel] : NULL;
    int node = n && (n->kind == N_CALLER || n->kind == N_CALLEE);
    switch (c) {
    case KEY_UP: case 'k': move_tree(-1); return GV_HANDLED;
    case KEY_DOWN: case 'j': move_tree(1); return GV_HANDLED;
    case KEY_PPAGE: move_tree(-tree.rows); return GV_HANDLED;
    case KEY_NPAGE: move_tree(tree.rows); return GV_HANDLED;
    case KEY_RIGHT: case 'l': case ' ':
        if (node && !n->open && !n->recursive) {
            expand(t, tree.sel, quit);
            /* bring what appeared below the selection into view */
            if (tree.sel + 4 > tree.top + tree.rows && tree.sel + 4 > tree.rows)
                tree.top = tree.sel + 4 - tree.rows;
        }
        else if (node)
            move_tree(1);
        return GV_HANDLED;
    case KEY_LEFT: case 'h':
        if (node && n->open) {
            collapse(tree.sel);
        } else if (n) { /* out to the parent */
            int depth = n->depth;
            while (tree.sel > 0 && (tree.v[tree.sel].depth >= depth) &&
                   tree.v[tree.sel].kind != N_HEADING)
                tree.sel--;
        }
        return GV_HANDLED;
    case '\n': case '\r': case KEY_ENTER:
        if (!node)
            return GV_HANDLED;
        /* a caller: where it calls from; a callee: the function itself */
        *addr = n->kind == N_CALLER && n->depth ? n->site : n->func;
        return GV_ENTER;
    }
    return GV_UNHANDLED;
}

void calls_mouse(int row, int wheel)
{
    if (wheel) {
        long top = tree.top, sel = tree.sel;
        wheel_scroll(wheel * WHEEL_STEP, tree.n, tree.rows, &top, &sel);
        tree.top = (int)top;
        tree.sel = (int)sel;
    } else if (row >= 0 && tree.top + row < tree.n) {
        tree.sel = tree.top + row;
    }
}
