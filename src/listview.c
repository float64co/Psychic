/* listview.c - full-screen lists: references to something, and all functions. */
#define _GNU_SOURCE
#include "listview.h"
#include "disasm.h"
#include "symbols.h"
#include "ui.h"
#include "xref.h"

#include <curses.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FUNCTIONS 200000
#define DEPTH 16 /* how far back a chain of references can be retraced */

struct item {
    uint64_t addr;
    char *text;
    enum { I_HEADING, I_CODE, I_DATA } kind;
};

struct query {
    uint64_t lo, hi, target; /* offsets are shown relative to target */
    char label[96];
    size_t sel;
};

static struct {
    enum { L_REFS, L_FUNCTIONS } mode;
    struct item *items;
    size_t n, cap;
    size_t *shown; /* items passing the filter */
    size_t nshown;
    size_t sel, top;
    int rows;
    struct query stack[DEPTH];
    int depth;
    char filter[128];
    int editing;
    char note[160];
} lv;

static void clear_items(void)
{
    for (size_t i = 0; i < lv.n; i++)
        free(lv.items[i].text);
    lv.n = lv.nshown = lv.sel = lv.top = 0;
}

static void add_item(int kind, uint64_t addr, const char *text)
{
    if (lv.n == lv.cap) {
        size_t cap = lv.cap ? lv.cap * 2 : 256;
        struct item *p = cap <= MAX_FUNCTIONS * 2
                             ? realloc(lv.items, cap * sizeof *p) : NULL;
        if (!p)
            return;
        lv.items = p;
        lv.cap = cap;
    }
    char *copy = strdup(text);
    if (copy)
        lv.items[lv.n++] = (struct item){ addr, copy, kind };
}

static void apply_filter(void)
{
    free(lv.shown);
    lv.shown = malloc((lv.n ? lv.n : 1) * sizeof *lv.shown);
    lv.nshown = lv.sel = lv.top = 0;
    if (!lv.shown)
        return;
    for (size_t i = 0; i < lv.n; i++)
        if (!lv.filter[0] || strcasestr(lv.items[i].text, lv.filter))
            lv.shown[lv.nshown++] = i;
}

/* ---- references ------------------------------------------------------- */

struct progress_arg {
    const volatile sig_atomic_t *quit;
    int last;
};

static int show_progress(uint64_t done, uint64_t total, void *p)
{
    struct progress_arg *arg = p;
    int percent = total ? (int)(done * 100 / total) : 0;
    if (percent != arg->last) {
        arg->last = percent;
        move(LINES - 1, 0);
        clrtoeol();
        attron(A_BOLD);
        printw("Searching for references... %d%%  (Esc cancels)", percent);
        attroff(A_BOLD);
        refresh();
    }
    return *arg->quit || getch() == 27;
}

static void describe_ref(struct target *t, const struct ref *r,
                         uint64_t target, char *line, size_t len)
{
    char where[200];
    sym_describe(t, r->at, where, sizeof where);
    const char *name = strchr(where, '!');
    name = name ? name + 1 : where;

    if (r->code) {
        struct insn in;
        dis_one(t, r->at, &in, 0);
        const char *file;
        unsigned number;
        char source[96] = "";
        if (sym_source(t, r->at, &file, &number) == 0) {
            const char *slash = strrchr(file, '/');
            snprintf(source, sizeof source, "  %.60s:%u",
                     slash ? slash + 1 : file, number);
        }
        snprintf(line, len, "  %012" PRIx64 "  %-24s  %s%s", r->at, name,
                 in.text, source);
        return;
    }
    const struct mapping *m = target_find_map(t, r->at);
    char offset[48] = "";
    if (r->to != target)
        snprintf(offset, sizeof offset, "  (%c0x%" PRIx64 ")",
                 r->to < target ? '-' : '+',
                 r->to < target ? target - r->to : r->to - target);
    snprintf(line, len, "  %012" PRIx64 "  %-24s  holds 0x%" PRIx64 "%s", r->at,
             m && !m->name[0] ? "[anon]" : where, r->to, offset);
}

static void run_query(struct target *t, const volatile sig_atomic_t *quit)
{
    struct query *q = &lv.stack[lv.depth - 1];
    struct refs refs = { 0 };
    struct progress_arg arg = { quit, -1 };

    clear_items();
    lv.mode = L_REFS;
    lv.filter[0] = '\0';
    lv.note[0] = '\0';
    erase();
    draw_title();
    timeout(0);
    int rc = xref_find(t, q->lo, q->hi, &refs, show_progress, &arg);
    /* nothing here: perhaps code uses another mapping of the same bytes */
    uint64_t target = q->target, other;
    for (int n = 0; rc == 0 && !refs.n && !refs.truncated &&
                    (other = xref_alias(t, q->target, n)); n++) {
        rc = xref_find(t, other - (q->target - q->lo),
                       other + (q->hi - q->target), &refs, show_progress,
                       &arg);
        target = other;
    }
    timeout(100);

    if (rc != 0) {
        snprintf(lv.note, sizeof lv.note,
                 "cannot search: is the target paused?");
    } else {
        char line[512];
        snprintf(line, sizeof line, "Code that refers to it (%zu)",
                 refs.ncode);
        add_item(I_HEADING, 0, line);
        size_t i = 0;
        for (; i < refs.ncode; i++) {
            describe_ref(t, &refs.v[i], target, line, sizeof line);
            add_item(I_CODE, refs.v[i].at, line);
        }
        snprintf(line, sizeof line, "Pointers to it (%zu)",
                 refs.n - refs.ncode);
        add_item(I_HEADING, 0, line);
        for (; i < refs.n; i++) {
            describe_ref(t, &refs.v[i], target, line, sizeof line);
            add_item(I_DATA, refs.v[i].at, line);
        }
        if (refs.truncated)
            snprintf(lv.note, sizeof lv.note,
                     "search incomplete (cancelled or too many results)");
        else if (refs.n && target != q->target)
            snprintf(lv.note, sizeof lv.note,
                     "these use another copy of the same file bytes, at 0x%"
                     PRIx64, target);
        else if (!refs.n)
            snprintf(lv.note, sizeof lv.note,
                     "nothing refers to it (it may be built at run time)");
    }
    xref_free(&refs);
    apply_filter();
    lv.sel = q->sel < lv.nshown ? q->sel : 0;
    if (!lv.sel && lv.nshown > 1)
        lv.sel = 1; /* the first result, not its heading */
}

static void push_query(struct target *t, uint64_t lo, uint64_t hi,
                       uint64_t target, const char *label,
                       const volatile sig_atomic_t *quit)
{
    if (lv.depth == DEPTH) {
        memmove(lv.stack, lv.stack + 1, (DEPTH - 1) * sizeof lv.stack[0]);
        lv.depth--;
    }
    struct query *q = &lv.stack[lv.depth++];
    *q = (struct query){ .lo = lo, .hi = hi, .target = target };
    snprintf(q->label, sizeof q->label, "%s", label);
    run_query(t, quit);
}

void listview_refs(struct target *t, uint64_t addr, uint64_t len,
                   const char *label, const volatile sig_atomic_t *quit)
{
    lv.depth = 0;
    push_query(t, addr, addr + (len ? len : 1), addr, label, quit);
}

/* What refers to a word that holds a pointer? Code names a global by the
 * start of its object, and a heap structure is pointed to at its start, so
 * look a little before the word as well. */
static void follow_pointer(struct target *t, uint64_t at,
                           const volatile sig_atomic_t *quit)
{
    uint64_t lo = at >= 64 ? at - 64 : 0;
    struct symhit h;
    if (sym_lookup(t, at, &h) == 0)
        lo = h.start;
    char label[96];
    snprintf(label, sizeof label, "the pointer at 0x%" PRIx64, at);
    lv.stack[lv.depth - 1].sel = lv.sel;
    push_query(t, lo, at + 8, at, label, quit);
}

/* ---- functions -------------------------------------------------------- */

static void add_function(uint64_t addr, const char *module, const char *name,
                         void *arg)
{
    (void)arg;
    char line[512];
    snprintf(line, sizeof line, "  %012" PRIx64 "  %s!%s", addr, module, name);
    add_item(I_CODE, addr, line);
}

void listview_functions(struct target *t)
{
    clear_items();
    lv.mode = L_FUNCTIONS;
    lv.depth = 0;
    lv.note[0] = '\0';
    lv.filter[0] = '\0';
    lv.editing = 1; /* typing searches straight away */
    sym_functions(t, add_function, NULL);
    apply_filter();
}

/* ---- common ----------------------------------------------------------- */

void listview_reload(struct target *t, const volatile sig_atomic_t *quit)
{
    if (lv.mode == L_FUNCTIONS) {
        listview_functions(t);
        lv.editing = 0;
    } else if (lv.depth) {
        run_query(t, quit);
    }
}

void listview_reset(void)
{
    clear_items();
    free(lv.items);
    free(lv.shown);
    memset(&lv, 0, sizeof lv);
}

void listview_draw(const char *message)
{
    char head[256];
    if (lv.mode == L_FUNCTIONS)
        snprintf(head, sizeof head, " Functions %zu of %zu | search: %s%s",
                 lv.nshown, lv.n, lv.filter, lv.editing ? "_" : "");
    else
        snprintf(head, sizeof head, " What refers to %s%s",
                 lv.depth ? lv.stack[lv.depth - 1].label : "",
                 lv.depth > 1 ? "   (b: previous)" : "");
    attron(A_BOLD);
    mvaddnstr(2, 0, head, COLS);
    attroff(A_BOLD);

    lv.rows = LINES - 4;
    if (lv.sel < lv.top)
        lv.top = lv.sel;
    if (lv.sel >= lv.top + lv.rows)
        lv.top = lv.sel - lv.rows + 1;
    if (lv.top == 1)
        lv.top = 0; /* keep the first heading in sight */

    for (int r = 0; r < lv.rows && lv.top + r < lv.nshown; r++) {
        const struct item *it = &lv.items[lv.shown[lv.top + r]];
        int attr = it->kind == I_HEADING
                       ? (int)(COLOR_PAIR(C_TITLE) | A_BOLD) : (int)A_NORMAL;
        if (lv.top + r == lv.sel)
            attr |= A_REVERSE;
        attron(attr);
        mvaddnstr(3 + r, 0, it->text, COLS);
        attroff(attr);
    }

    const char *msg = lv.note[0] ? lv.note : message;
    int attr = msg[0] ? (int)A_BOLD : (int)A_DIM;
    attron(attr);
    mvaddnstr(LINES - 1, 0,
              msg[0] ? msg
              : lv.mode == L_FUNCTIONS
                  ? (lv.editing
                         ? "type part of a name  Enter keep  Esc clear"
                         : "/ search  Enter show code  x what refers to it  "
                           "Esc back  q quit")
                  : "Enter show  x what refers to this  b previous  Esc back"
                    "  q quit",
              COLS - 1);
    attroff(attr);
}

static void move_sel(long delta)
{
    long v = (long)lv.sel + delta;
    if (v >= (long)lv.nshown)
        v = (long)lv.nshown - 1;
    lv.sel = v > 0 ? (size_t)v : 0;
}

static const struct item *selected(void)
{
    return lv.sel < lv.nshown ? &lv.items[lv.shown[lv.sel]] : NULL;
}

enum list_result listview_key(struct target *t, int c, uint64_t *addr,
                              const volatile sig_atomic_t *quit)
{
    lv.note[0] = '\0';
    struct mouse m;
    switch (c) {
    case KEY_RESIZE: return LV_HANDLED;
    case KEY_UP: move_sel(-1); return LV_HANDLED;
    case KEY_DOWN: move_sel(1); return LV_HANDLED;
    case KEY_PPAGE: move_sel(-lv.rows); return LV_HANDLED;
    case KEY_NPAGE: move_sel(lv.rows); return LV_HANDLED;
    case KEY_HOME: lv.sel = 0; return LV_HANDLED;
    case KEY_END: move_sel((long)lv.nshown); return LV_HANDLED;
    case KEY_MOUSE:
        if (mouse_read(&m) != 0)
            return LV_HANDLED;
        if (m.wheel) {
            long top = (long)lv.top, sel = (long)lv.sel;
            wheel_scroll(m.wheel * WHEEL_STEP, (long)lv.nshown, lv.rows, &top,
                         &sel);
            lv.top = (size_t)top;
            lv.sel = (size_t)sel;
        } else if (m.y >= 3 && m.y < 3 + lv.rows &&
                   lv.top + m.y - 3 < lv.nshown) {
            lv.sel = lv.top + m.y - 3;
        }
        return LV_HANDLED;
    }

    if (lv.editing) {
        size_t n = strlen(lv.filter);
        if (c == '\n' || c == '\r' || c == KEY_ENTER) {
            lv.editing = 0;
            return LV_HANDLED;
        }
        if (c == 27) {
            lv.editing = 0;
            if (!n)
                return LV_CLOSE;
            lv.filter[0] = '\0';
        } else if (c == KEY_BACKSPACE || c == 127 || c == 8) {
            if (n)
                lv.filter[n - 1] = '\0';
        } else if (c >= 32 && c < 127 && n < sizeof lv.filter - 1) {
            lv.filter[n] = (char)c;
            lv.filter[n + 1] = '\0';
        } else {
            return LV_HANDLED;
        }
        apply_filter();
        return LV_HANDLED;
    }

    const struct item *it = selected();
    switch (c) {
    case 'k': move_sel(-1); break;
    case 'j': move_sel(1); break;
    case '/':
        if (lv.mode == L_FUNCTIONS)
            lv.editing = 1;
        break;
    case '\n': case '\r': case KEY_ENTER:
        if (!it || it->kind == I_HEADING)
            break;
        *addr = it->addr;
        if (lv.mode == L_REFS)
            lv.stack[lv.depth - 1].sel = lv.sel;
        return it->kind == I_CODE ? LV_CODE : LV_DATA;
    case 'x':
        if (!it || it->kind == I_HEADING)
            break;
        if (it->kind == I_DATA) {
            follow_pointer(t, it->addr, quit);
        } else {
            /* who calls the function this line is in */
            struct symhit h;
            uint64_t start = it->addr;
            char label[96] = "this code";
            if (sym_lookup(t, it->addr, &h) == 0) {
                start = h.start;
                snprintf(label, sizeof label, "%.40s!%.50s", h.module, h.name);
            }
            if (lv.mode == L_FUNCTIONS)
                listview_refs(t, start, 1, label, quit);
            else {
                lv.stack[lv.depth - 1].sel = lv.sel;
                push_query(t, start, start + 1, start, label, quit);
            }
        }
        break;
    case 'b': case KEY_BACKSPACE: case 127: case 8:
        if (lv.mode == L_REFS && lv.depth > 1) {
            lv.depth--;
            run_query(t, quit);
            break;
        }
        return LV_CLOSE;
    case 27:
        if (lv.mode == L_FUNCTIONS && lv.filter[0]) {
            lv.filter[0] = '\0';
            apply_filter();
            break;
        }
        return LV_CLOSE;
    case 'q': case 'c': case 'p': case 's': case 'r': case 'd': case 'T':
    case 'v': case 'V': case 'f': case 'F': case '?': case '!': case 'P':
    case 'G': case 'C':
        return LV_UNHANDLED;
    }
    return LV_HANDLED;
}
