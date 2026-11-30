/* stackview.c - the full-screen view of every thread's call stack. */
#define _GNU_SOURCE
#include "stackview.h"
#include "symbols.h"
#include "ui.h"
#include "unwind.h"

#include <curses.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FRAMES 128
#define MAX_LINES 16384

struct line {
    char text[320];
    int heading;
    pid_t tid;
    uint64_t pc;
};

static struct {
    struct line *v;
    int n, cap;
    int sel, top, page;
} sv;

static struct line *add_line(void)
{
    if (sv.n == sv.cap) {
        int cap = sv.cap ? sv.cap * 2 : 256;
        struct line *v =
            cap <= MAX_LINES ? realloc(sv.v, cap * sizeof *v) : NULL;
        if (!v)
            return NULL;
        sv.v = v;
        sv.cap = cap;
    }
    struct line *l = &sv.v[sv.n++];
    memset(l, 0, sizeof *l);
    return l;
}

static void thread_name(const struct target *t, pid_t tid, char *out,
                        size_t len)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/task/%d/comm", (int)t->pid,
             (int)tid);
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(out, (int)len, f))
            out[strcspn(out, "\n")] = '\0';
        fclose(f);
    }
}

void stackview_open(struct target *t, pid_t selected)
{
    sv.n = sv.sel = sv.top = 0;
    for (size_t i = 0; i < t->nthreads; i++) {
        pid_t tid = t->threads[i].tid;
        struct line *l = add_line();
        if (!l)
            break;
        char name[64];
        thread_name(t, tid, name, sizeof name);
        snprintf(l->text, sizeof l->text, "Thread %d  %s", (int)tid, name);
        l->heading = 1;
        l->tid = tid;

        struct user_regs_struct regs;
        struct frame frames[MAX_FRAMES];
        int n = 0;
        if (target_getregs(t, tid, &regs) == 0)
            n = unwind_stack(t, &regs, frames, MAX_FRAMES);
        if (!n && (l = add_line())) {
            snprintf(l->text, sizeof l->text, "   (not stopped)");
            l->tid = tid;
        }
        for (int k = 0; k < n; k++) {
            if (!(l = add_line()))
                break;
            /* name the call, which can be the last thing in a function */
            uint64_t pc = frames[k].pc;
            uint64_t at = frames[k].signal ? pc : pc - 1;
            char what[260];
            struct symhit h;
            if (sym_lookup(t, at, &h) == 0)
                snprintf(what, sizeof what, "%s!%s+0x%" PRIx64, h.module,
                         h.name, pc - h.start);
            else
                sym_describe(t, pc, what, sizeof what);
            snprintf(l->text, sizeof l->text, "  #%-3d %012" PRIx64 "  %c %s",
                     k, pc, frames[k].how == 'f' ? '?' : ' ', what);
            l->tid = tid;
            l->pc = pc;
            if (k == 0 && tid == selected)
                sv.sel = sv.n - 1;
        }
    }
}

void stackview_draw(const char *message)
{
    attron(A_BOLD);
    mvaddnstr(2, 0, " Call stacks, innermost first   (? = guessed from rbp)",
              COLS);
    attroff(A_BOLD);

    sv.page = LINES - 4;
    if (sv.sel < sv.top)
        sv.top = sv.sel;
    if (sv.sel >= sv.top + sv.page)
        sv.top = sv.sel - sv.page + 1;
    /* keep the heading of the first thread in sight */
    if (sv.top == 1)
        sv.top = 0;

    for (int r = 0; r < sv.page && sv.top + r < sv.n; r++) {
        const struct line *l = &sv.v[sv.top + r];
        int attr = l->heading ? (int)(COLOR_PAIR(C_TITLE) | A_BOLD)
                              : (int)A_NORMAL;
        if (sv.top + r == sv.sel)
            attr |= A_REVERSE;
        attron(attr);
        mvaddnstr(3 + r, 0, l->text, COLS);
        attroff(attr);
    }

    int attr = message[0] ? (int)A_BOLD : (int)A_DIM;
    attron(attr);
    mvaddnstr(LINES - 1, 0,
              message[0] ? message
                         : "arrows move  Enter show code  r snapshot  "
                           "v strings  T back  q quit",
              COLS - 1);
    attroff(attr);
}

int stackview_key(int c, pid_t *tid, uint64_t *pc)
{
    struct mouse m;
    switch (c) {
    case KEY_MOUSE:
        if (mouse_read(&m) != 0)
            break;
        if (m.wheel) {
            long top = sv.top, sel = sv.sel;
            wheel_scroll(m.wheel * WHEEL_STEP, sv.n, sv.page, &top, &sel);
            sv.top = (int)top;
            sv.sel = (int)sel;
        } else if (m.y >= 3 && m.y < 3 + sv.page && sv.top + m.y - 3 < sv.n) {
            sv.sel = sv.top + m.y - 3;
        }
        break;
    case KEY_UP: case 'k': sv.sel--; break;
    case KEY_DOWN: case 'j': sv.sel++; break;
    case KEY_PPAGE: sv.sel -= sv.page; break;
    case KEY_NPAGE: sv.sel += sv.page; break;
    case KEY_HOME: sv.sel = 0; break;
    case KEY_END: sv.sel = sv.n - 1; break;
    case 'T': case 'b': case 27: return 1;
    case '\n': case '\r': case KEY_ENTER:
        if (sv.sel < sv.n && sv.v[sv.sel].pc) {
            *tid = sv.v[sv.sel].tid;
            *pc = sv.v[sv.sel].pc;
            return 2;
        }
        break;
    case 'q': case 'c': case 'p': case 's': case 'r': case 'v': case 'V':
    case 'd': case 'f': case '?': case '!': case 'P': case 'F':
    case 'G': case 'C':
        return -1;
    }
    if (sv.sel >= sv.n)
        sv.sel = sv.n - 1;
    if (sv.sel < 0)
        sv.sel = 0;
    return 0;
}
