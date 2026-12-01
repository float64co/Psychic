/* psychic - a curses viewer for another process's registers and memory. */
#define _GNU_SOURCE
#include "disasm.h"
#include "stackview.h"
#include "symbols.h"
#include "fpview.h"
#include "graphview.h"
#include "listview.h"
#include "snapshot.h"
#include "strview.h"
#include "target.h"
#include "ui.h"

#include <ctype.h>
#include <curses.h>
#include <errno.h>
#include <inttypes.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef __x86_64__
#error "psychic only supports x86-64"
#endif

#define REG(n) { #n, offsetof(struct user_regs_struct, n) }
static const struct { const char *name; size_t off; } regtab[] = {
    REG(rip), REG(rsp), REG(rbp), REG(rax), REG(rbx), REG(rcx), REG(rdx),
    REG(rsi), REG(rdi), REG(r8),  REG(r9),  REG(r10), REG(r11), REG(r12),
    REG(r13), REG(r14), REG(r15), REG(eflags), REG(orig_rax),
    REG(fs_base), REG(gs_base), REG(cs), REG(ss), REG(ds), REG(es),
    REG(fs), REG(gs),
};
#define NREGS ((int)(sizeof regtab / sizeof regtab[0]))

#define REGW 30          /* register pane width */
#define MIN_COLS 80
#define MIN_LINES 18
#define SPLIT_COLS 140   /* wide enough to show a graph beside the code */
#define MAX_VIEW 4096    /* most bytes the memory pane can show */
#define HISTORY 128

enum pane { P_REGS, P_MEM, P_GRAPH, P_MAPS, P_COUNT };
enum graph_kind { G_NONE, G_FLOW, G_CALLS };
enum mem_mode { M_HEX, M_WORDS, M_CODE, M_COUNT };

static struct target tg;
static int stop_mode; /* -s: stay attached and control the target */
static volatile sig_atomic_t quit_flag;

static struct {
    enum pane focus;
    enum mem_mode mode;             /* what the memory pane shows */
    uint64_t cursor, top;
    uint64_t code_top;              /* first instruction on screen */
    uint64_t data_cursor;           /* to return to when leaving code */
    int have_data_cursor;
    uint64_t last_rip;
    int stacks;                     /* showing the call stack view */
    struct {
        uint64_t cursor;
        enum mem_mode mode;
        int from_list; /* going back returns to the list */
    } history[HISTORY];
    int nhistory;
    int reg_sel, reg_top;
    int map_sel, map_top;
    pid_t tid;

    struct user_regs_struct regs, old_regs;
    int have_regs, have_old_regs;
    struct fpregs fp, old_fp;
    int have_fp, have_old_fp;
    int floats;                     /* showing the FPU/SIMD view */

    /* memory as it was on screen when the target last ran, to mark changes */
    uint8_t view[MAX_VIEW], view_ok[MAX_VIEW];
    uint8_t old[MAX_VIEW], old_ok[MAX_VIEW];
    uint64_t view_base, old_base;
    size_t view_len, old_len;

    int mem_rows, bpr, map_rows;    /* geometry from the last draw */
    int reg_rows, maps_y;
    uint64_t code_addr[512];        /* instruction on each code row */
    int ncode_rows;
    enum graph_kind graph;          /* shown beside the code, or instead */
    int graph_x;                    /* its left column, from the last draw */
    int list;                       /* showing references or functions */
    int help;
    char tamper[2048];              /* one line per module that lies */
    int ntampered;
    int alert;                      /* the warning box is open */
    int strings;                    /* showing the strings view */
    char msg[160];
} ui;

static void on_signal(int sig)
{
    (void)sig;
    quit_flag = 1;
}

static uint64_t reg_value(const struct user_regs_struct *r, int i)
{
    uint64_t v;
    memcpy(&v, (const char *)r + regtab[i].off, sizeof v);
    return v;
}

static const char *base_name(const char *path)
{
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static void describe(uint64_t addr, char *out, size_t len)
{
    sym_describe(&tg, addr, out, len);
}

static int executable(uint64_t addr)
{
    const struct mapping *m = target_find_map(&tg, addr);
    return m && strchr(m->perms, 'x');
}

int map_color(const struct mapping *m)
{
    if (!m)
        return 0;
    if (strchr(m->perms, 'x'))
        return COLOR_PAIR(C_CODE);
    if (!strcmp(m->name, "[heap]"))
        return COLOR_PAIR(C_HEAP);
    if (!strncmp(m->name, "[stack", 6))
        return COLOR_PAIR(C_STACK);
    return COLOR_PAIR(C_DATA);
}

/* ---- state updates ---------------------------------------------------- */

static int thread_index(void)
{
    for (size_t i = 0; i < tg.nthreads; i++)
        if (tg.threads[i].tid == ui.tid)
            return (int)i;
    return -1;
}

static void refresh_state(void)
{
    if (thread_index() < 0 && tg.nthreads) {
        ui.tid = tg.threads[0].tid;
        ui.have_old_regs = ui.have_old_fp = 0;
    }
    ui.have_regs = target_getregs(&tg, ui.tid, &ui.regs) == 0;
    ui.have_fp = target_getfpregs(&tg, ui.tid, &ui.fp) == 0;
    graph_invalidate();
    if (tg.nthreads) {
        target_load_maps(&tg);
        sym_maps_changed();
    }
    if (ui.have_regs) { /* the code view follows rip as it moves */
        if (ui.mode == M_CODE && ui.cursor == ui.last_rip)
            ui.cursor = ui.regs.rip;
        ui.last_rip = ui.regs.rip;
    }
    int readable = 0;
    for (size_t i = 0; i < tg.nthreads; i++)
        readable |= tg.threads[i].stopped;
    if (readable) { /* open the warning whenever there is news */
        char found[sizeof ui.tamper];
        int n = sym_check(&tg, found, sizeof found);
        if (n && strcmp(found, ui.tamper))
            ui.alert = 1;
        memcpy(ui.tamper, found, sizeof found);
        ui.ntampered = n;
    }
    if (ui.map_sel >= (int)tg.nmaps)
        ui.map_sel = tg.nmaps ? (int)tg.nmaps - 1 : 0;
    tg.changed = 0;
}

/* remember what is visible so the next stop can highlight differences */
static void snapshot(void)
{
    if (ui.have_regs) {
        ui.old_regs = ui.regs;
        ui.have_old_regs = 1;
    }
    if (ui.have_fp) {
        ui.old_fp = ui.fp;
        ui.have_old_fp = 1;
    }
    memcpy(ui.old, ui.view, ui.view_len);
    memcpy(ui.old_ok, ui.view_ok, ui.view_len);
    ui.old_base = ui.view_base;
    ui.old_len = ui.view_len;
}

static void jump_as(uint64_t addr, enum mem_mode mode)
{
    if (ui.nhistory == HISTORY) {
        memmove(ui.history, ui.history + 1, (HISTORY - 1) * sizeof ui.history[0]);
        ui.nhistory--;
    }
    ui.history[ui.nhistory].cursor = ui.cursor;
    ui.history[ui.nhistory].from_list = 0;
    ui.history[ui.nhistory++].mode = ui.mode;
    ui.mode = mode;
    ui.cursor = mode == M_WORDS ? addr & ~(uint64_t)7 : addr;
    ui.top = addr & ~(uint64_t)7;
    ui.have_data_cursor = 0;
}

/* code is shown as code, anything else as data */
static void jump(uint64_t addr)
{
    enum mem_mode mode = ui.mode == M_CODE ? M_HEX : ui.mode;
    jump_as(addr, executable(addr) ? M_CODE : mode);
}

static void back(void)
{
    if (!ui.nhistory) {
        snprintf(ui.msg, sizeof ui.msg, "history is empty");
        return;
    }
    ui.cursor = ui.history[--ui.nhistory].cursor;
    ui.mode = ui.history[ui.nhistory].mode;
    ui.top = ui.cursor & ~(uint64_t)7;
    ui.list = ui.history[ui.nhistory].from_list;
}

static void cycle_mode(void)
{
    if (ui.mode == M_HEX) {
        ui.mode = M_WORDS;
        ui.cursor &= ~(uint64_t)7;
    } else if (ui.mode == M_WORDS) {
        ui.mode = M_CODE;
        /* disassembling data is useless: show the code being executed */
        if (!executable(ui.cursor) && ui.have_regs) {
            ui.data_cursor = ui.cursor;
            ui.have_data_cursor = 1;
            ui.cursor = ui.regs.rip;
        }
    } else {
        ui.mode = M_HEX;
        if (ui.have_data_cursor)
            ui.cursor = ui.data_cursor;
        ui.have_data_cursor = 0;
    }
    ui.top = ui.cursor & ~(uint64_t)15;
}

/* ---- address expressions ---------------------------------------------- */

/* term (('+'|'-') term)*, where a term is a register, a mapping name
 * (heap, stack, libc.so.6, ...) or a hex number. */
static int eval_address(const char *s, uint64_t *out)
{
    uint64_t total = 0;
    int sign = 1;

    for (;;) {
        char term[256];
        size_t n = 0;
        while (isspace((unsigned char)*s))
            s++;
        /* mapping names such as ld-linux-x86-64.so.2 contain '-' */
        while (*s && *s != '+' && !isspace((unsigned char)*s) &&
               n < sizeof term - 1) {
            if (*s == '-' && n) {
                char *end;
                term[n] = '\0';
                strtoull(term, &end, 16);
                int is_reg = 0;
                for (int i = 0; i < NREGS; i++)
                    is_reg |= !strcasecmp(term, regtab[i].name);
                uint64_t unused;
                if (is_reg || !*end || sym_find(&tg, term, &unused) == 0)
                    break;
            }
            term[n++] = *s++;
        }
        term[n] = '\0';
        if (!n)
            return -1;

        uint64_t v = 0;
        int found = 0;
        for (int i = 0; i < NREGS && !found; i++) {
            if (!strcasecmp(term, regtab[i].name) && ui.have_regs) {
                v = reg_value(&ui.regs, i);
                found = 1;
            }
        }
        for (size_t i = 0; i < tg.nmaps && !found; i++) {
            const char *name = base_name(tg.maps[i].name);
            size_t len = strlen(name);
            int bracketed = len == n + 2 && name[0] == '[' &&
                            !strncmp(name + 1, term, n);
            if (len && (!strcmp(name, term) || bracketed)) {
                v = tg.maps[i].start;
                found = 1;
            }
        }
        if (!found) {
            char *end;
            errno = 0;
            v = strtoull(term, &end, 16);
            if ((*end || errno) && sym_find(&tg, term, &v) != 0)
                return -1;
        }
        total += sign > 0 ? v : -v;

        while (isspace((unsigned char)*s))
            s++;
        if (!*s)
            break;
        if (*s != '+' && *s != '-')
            return -1;
        sign = *s++ == '+' ? 1 : -1;
    }
    *out = total;
    return 0;
}

/* ---- drawing ---------------------------------------------------------- */

static void put(int y, int x, int width, int attr, const char *s)
{
    if (width <= 0)
        return;
    attron(attr);
    mvaddnstr(y, x, s, width);
    attroff(attr);
}

static void frame(int y, int x, int h, int w, const char *title, int focused)
{
    int attr = focused ? COLOR_PAIR(C_TITLE) | A_BOLD : A_NORMAL;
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

static void draw_regs(int y, int h)
{
    frame(y, 0, h, REGW, "Registers", ui.focus == P_REGS);
    int rows = h - 3; /* last inner row shows the decoded flags */
    ui.reg_rows = rows;

    if (!ui.have_regs) {
        put(y + 1, 2, REGW - 4, A_DIM,
            tg.nthreads ? "(thread is running)" : "(target is gone)");
        return;
    }
    if (ui.reg_sel < ui.reg_top)
        ui.reg_top = ui.reg_sel;
    if (ui.reg_sel >= ui.reg_top + rows)
        ui.reg_top = ui.reg_sel - rows + 1;
    if (ui.reg_top > NREGS - rows)
        ui.reg_top = NREGS > rows ? NREGS - rows : 0;

    for (int row = 0; row < rows && ui.reg_top + row < NREGS; row++) {
        int i = ui.reg_top + row;
        uint64_t v = reg_value(&ui.regs, i);
        int changed = ui.have_old_regs && v != reg_value(&ui.old_regs, i);
        int attr = changed ? (int)(COLOR_PAIR(C_CHANGED) | A_BOLD)
                           : map_color(target_find_map(&tg, v));
        if (i == ui.reg_sel)
            attr |= ui.focus == P_REGS ? A_REVERSE : A_UNDERLINE;
        char line[64];
        snprintf(line, sizeof line, "%-8s %016" PRIx64 "%c", regtab[i].name, v,
                 changed ? '*' : ' ');
        put(y + 1 + row, 2, REGW - 3, attr, line);
    }

    static const struct { int bit; char c; } flags[] = {
        { 0, 'C' }, { 2, 'P' }, { 4, 'A' }, { 6, 'Z' }, { 7, 'S' },
        { 8, 'T' }, { 9, 'I' }, { 10, 'D' }, { 11, 'O' },
    };
    char line[64] = "flags ";
    size_t n = strlen(line);
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        int set = ui.regs.eflags >> flags[i].bit & 1;
        line[n++] = set ? flags[i].c : '-';
        line[n++] = ' ';
    }
    line[n] = '\0';
    put(y + h - 2, 2, REGW - 4, A_DIM, line);
}

static int byte_changed(uint64_t addr, uint8_t val)
{
    uint64_t off = addr - ui.old_base;
    return off < ui.old_len && ui.old_ok[off] && ui.old[off] != val;
}

static int byte_attr(uint64_t addr, size_t i)
{
    int attr = 0;
    if (!ui.view_ok[i] || ui.view[i] == 0)
        attr = COLOR_PAIR(C_DIM) | A_DIM;
    if (ui.view_ok[i] && byte_changed(addr, ui.view[i]))
        attr = COLOR_PAIR(C_CHANGED) | A_BOLD;
    if (ui.have_regs && addr == ui.regs.rip)
        attr = COLOR_PAIR(C_CODE) | A_BOLD | A_UNDERLINE;
    if (ui.have_regs && addr == ui.regs.rsp)
        attr = COLOR_PAIR(C_STACK) | A_BOLD | A_UNDERLINE;
    if (addr == ui.cursor)
        attr |= ui.focus == P_MEM ? A_REVERSE : A_UNDERLINE;
    return attr;
}

static void draw_hex_row(int y, int x, int w, size_t first)
{
    uint64_t addr = ui.view_base + first;
    char s[32];
    snprintf(s, sizeof s, "%012" PRIx64, addr);
    put(y, x, w, 0, s);

    int hx = x + (int)strlen(s) + 2;
    int ax = hx + ui.bpr * 3 + ui.bpr / 8;
    for (int i = 0; i < ui.bpr; i++) {
        size_t k = first + i;
        int attr = byte_attr(addr + i, k);
        if (ui.view_ok[k])
            snprintf(s, sizeof s, "%02x", ui.view[k]);
        else
            strcpy(s, "??");
        put(y, hx + i * 3 + i / 8, x + w - (hx + i * 3 + i / 8), attr, s);

        unsigned char c = ui.view[k];
        s[0] = !ui.view_ok[k] ? ' ' : isprint(c) ? c : '.';
        s[1] = '\0';
        put(y, ax + i, x + w - (ax + i), attr, s);
    }
}

static void draw_ptr_row(int y, int x, int w, size_t first)
{
    uint64_t addr = ui.view_base + first, v;
    char line[640], what[300];
    int ok = 1, changed = 0;
    for (int i = 0; i < 8; i++) {
        ok &= ui.view_ok[first + i];
        changed |= ui.view_ok[first + i] &&
                   byte_changed(addr + i, ui.view[first + i]);
    }
    memcpy(&v, ui.view + first, 8);

    const struct mapping *m = ok ? target_find_map(&tg, v) : NULL;
    what[0] = '\0';
    if (ok)
        describe(v, what, sizeof what);
    const char *mark = "";
    if (ui.have_regs && addr == ui.regs.rsp)
        mark = "<rsp>";
    else if (ui.have_regs && addr == ui.regs.rbp)
        mark = "<rbp>";
    else if (ui.have_regs && addr == ui.regs.rip)
        mark = "<rip>";

    snprintf(line, sizeof line, "%012" PRIx64 "  ", addr);
    put(y, x, w, addr == (ui.cursor & ~(uint64_t)7)
                     ? (ui.focus == P_MEM ? A_REVERSE : A_UNDERLINE) : 0, line);
    if (ok)
        snprintf(line, sizeof line, "%016" PRIx64, v);
    else
        strcpy(line, "????????????????");
    put(y, x + 14, w - 14,
        changed ? (int)(COLOR_PAIR(C_CHANGED) | A_BOLD) : map_color(m), line);

    snprintf(line, sizeof line, "%s%s%s%s", mark, *mark ? " " : "",
             *what ? "-> " : "", what);
    put(y, x + 32, w - 32, map_color(m), line);
}

/* Moves code_top so that the cursor's instruction is on screen. */
static void scroll_code(int rows)
{
    uint64_t a = ui.code_top, last_top = ui.code_top;
    struct insn in;

    if (ui.cursor >= a && ui.cursor - a < (uint64_t)rows * 32) {
        for (int i = 0; i < rows * 2 && a <= ui.cursor; i++) {
            if (a == ui.cursor) {
                /* scroll down just far enough */
                for (; i >= rows; i--) {
                    dis_one(&tg, last_top, &in, 0);
                    last_top += in.len;
                }
                ui.code_top = last_top;
                return;
            }
            dis_one(&tg, a, &in, 0);
            a += in.len;
        }
    }
    /* far away or out of step: leave some context above the cursor */
    ui.code_top = dis_back(&tg, ui.cursor, rows / 3);
}

#define MAX_CODE_ROWS 256
#define GUTTER 4 /* three lanes for jump arrows and their heads */

/* one screen line of the code view */
struct coderow {
    enum { ROW_INSN, ROW_FUNCTION, ROW_SOURCE } kind;
    uint64_t addr; /* for headings, the instruction they introduce */
    struct insn in;
    char text[256];
};

/* Lays out up to max rows starting at the instruction at top. Returns the
 * number used, and sets *has_cursor if the cursor's instruction is there. */
static int layout_code(uint64_t top, struct coderow *rows, int max,
                       int *has_cursor)
{
    const char *last_file = NULL;
    unsigned last_line = 0;
    int n = 0;
    *has_cursor = 0;

    for (uint64_t a = top; n < max;) {
        struct symhit h;
        int named = sym_lookup(&tg, a, &h) == 0;
        if (named && !h.offset) {
            rows[n].kind = ROW_FUNCTION;
            rows[n].addr = a;
            snprintf(rows[n].text, sizeof rows[n].text, "%s:", h.name);
            n++;
        }
        const char *file;
        unsigned line;
        if (n < max && sym_source(&tg, a, &file, &line) == 0 &&
            (file != last_file || line != last_line)) {
            const char *slash = strrchr(file, '/');
            char source[200] = "";
            sym_source_text(&tg, file, line, source, sizeof source);
            const char *code = source;
            while (*code == ' ')
                code++;
            rows[n].kind = ROW_SOURCE;
            rows[n].addr = a;
            snprintf(rows[n].text, sizeof rows[n].text, "%.40s:%u  %s",
                     slash ? slash + 1 : file, line, code);
            n++;
            last_file = file;
            last_line = line;
        }
        if (n >= max)
            break;
        rows[n].kind = ROW_INSN;
        rows[n].addr = a;
        dis_one(&tg, a, &rows[n].in, 1);
        *has_cursor |= a == ui.cursor;
        a += rows[n].in.len;
        n++;
    }
    return n;
}

struct gutter {
    chtype cell[MAX_CODE_ROWS][GUTTER];
    int strong[MAX_CODE_ROWS][GUTTER];
};

/* Draws jumps between visible instructions as lines in the margin, and marks
 * those that leave the screen with ^ or v. */
static void plot_jumps(const struct coderow *rows, int n, struct gutter *g)
{
    struct {
        int from, to, span;
    } jump[MAX_CODE_ROWS];
    int count = 0;
    memset(g, 0, sizeof *g);

    for (int i = 0; i < n; i++) {
        const struct insn *in = &rows[i].in;
        if (rows[i].kind != ROW_INSN || !in->is_jump || !in->has_target)
            continue;
        int to = -1;
        for (int k = 0; k < n; k++)
            if (rows[k].kind == ROW_INSN && rows[k].addr == in->target)
                to = k;
        if (to < 0) {
            g->cell[i][GUTTER - 1] = in->target < rows[i].addr ? '^' : 'v';
            continue;
        }
        jump[count].from = i;
        jump[count].to = to;
        jump[count++].span = abs(to - i);
    }

    /* short jumps get the lanes nearest the code */
    for (int i = 1; i < count; i++)
        for (int k = i; k > 0 && jump[k].span < jump[k - 1].span; k--) {
            int from = jump[k].from, to = jump[k].to, span = jump[k].span;
            jump[k] = jump[k - 1];
            jump[k - 1].from = from;
            jump[k - 1].to = to;
            jump[k - 1].span = span;
        }

    for (int j = 0; j < count; j++) {
        int from = jump[j].from, to = jump[j].to;
        int lo = from < to ? from : to, hi = from < to ? to : from;
        int lane = GUTTER - 2;
        for (; lane >= 0; lane--) {
            int clear = 1;
            for (int r = lo; r <= hi; r++)
                clear &= !g->cell[r][lane];
            if (clear)
                break;
        }
        if (lane < 0) {
            g->cell[from][GUTTER - 1] = to < from ? '^' : 'v';
            continue;
        }
        int strong = rows[from].addr == ui.cursor ||
                     rows[to].addr == ui.cursor;
        for (int r = lo; r <= hi; r++) {
            g->cell[r][lane] = r == lo && lo != hi   ? ACS_ULCORNER
                               : r == hi && lo != hi ? ACS_LLCORNER
                                                     : ACS_VLINE;
            g->strong[r][lane] = strong;
        }
        for (int end = 0; end < 2; end++) {
            int r = end ? to : from;
            for (int c = lane + 1; c < GUTTER; c++) {
                if (c == GUTTER - 1 && end)
                    g->cell[r][c] = '>';
                else if (!g->cell[r][c])
                    g->cell[r][c] = ACS_HLINE;
                g->strong[r][c] = strong;
            }
        }
    }
}

static void draw_code(int y, int x, int w, int max)
{
    static struct coderow rows[MAX_CODE_ROWS];
    static struct gutter gutter;
    if (max > MAX_CODE_ROWS)
        max = MAX_CODE_ROWS;

    scroll_code(max);
    int has_cursor = 0;
    int n = layout_code(ui.code_top, rows, max, &has_cursor);
    /* headings take room, which can push the cursor off the bottom */
    for (int i = 0; !has_cursor && i < max && ui.code_top < ui.cursor; i++) {
        struct insn in;
        dis_one(&tg, ui.code_top, &in, 0);
        ui.code_top += in.len;
        n = layout_code(ui.code_top, rows, max, &has_cursor);
    }
    if (!has_cursor) {
        ui.code_top = ui.cursor;
        n = layout_code(ui.code_top, rows, max, &has_cursor);
    }
    plot_jumps(rows, n, &gutter);
    ui.ncode_rows = n;

    for (int r = 0; r < n; r++) {
        const struct coderow *row = &rows[r];
        ui.code_addr[r] = row->addr;

        for (int c = 0; c < GUTTER; c++) {
            chtype ch = gutter.cell[r][c];
            if (!ch) /* a line passing a heading */
                continue;
            mvaddch(y + r, x + c,
                    ch | (gutter.strong[r][c]
                              ? COLOR_PAIR(C_STACK) | A_BOLD
                              : (chtype)COLOR_PAIR(C_DATA)));
        }
        int tx = x + GUTTER, tw = w - GUTTER;
        if (row->kind == ROW_FUNCTION) {
            put(y + r, tx, tw, COLOR_PAIR(C_TITLE) | A_BOLD, row->text);
            continue;
        }
        if (row->kind == ROW_SOURCE) {
            put(y + r, tx + 1, tw - 1, COLOR_PAIR(C_HEAP), row->text);
            continue;
        }

        uint64_t a = row->addr;
        int at_rip = ui.have_regs && a == ui.regs.rip;
        int attr = at_rip ? (int)(COLOR_PAIR(C_CODE) | A_BOLD) : (int)A_NORMAL;
        /* the cursor stays bright while the graph is steering it */
        if (a == ui.cursor)
            attr |= ui.focus == P_MEM ||
                            (ui.focus == P_GRAPH && ui.graph == G_FLOW)
                        ? A_REVERSE : A_UNDERLINE;

        char where[24], line[512];
        struct symhit h;
        if (w >= 70) /* wide enough for the whole address */
            snprintf(where, sizeof where, "%012" PRIx64, a);
        else if (sym_lookup(&tg, a, &h) == 0)
            snprintf(where, sizeof where, "+%-5" PRIx64, h.offset);
        else
            snprintf(where, sizeof where, "%06" PRIx64, a & 0xffffff);
        snprintf(line, sizeof line, "%c%s  %s", at_rip ? '>' : ' ', where,
                 row->in.text);
        put(y + r, tx, tw, attr, line);

        int used = (int)strlen(line) + 2;
        if (row->in.note[0] && used < tw) {
            snprintf(line, sizeof line, "; %s", row->in.note);
            if (used < 46 && 46 + 12 < tw) /* line notes up */
                used = 46;
            put(y + r, tx + used, tw - used, COLOR_PAIR(C_DATA), line);
        }
    }
}

/* below the code: the selected instruction in detail */
static void draw_code_detail(int y, int x, int w)
{
    struct insn in;
    dis_one(&tg, ui.cursor, &in, 1);
    char line[600];
    size_t n = 0;
    for (int i = 0; i < in.len && n < 64; i++)
        n += snprintf(line + n, sizeof line - n, "%02x ", in.bytes[i]);
    const char *file;
    unsigned number;
    if (sym_source(&tg, ui.cursor, &file, &number) == 0)
        snprintf(line + n, sizeof line - n, "  %s:%u", file, number);
    put(y, x, w, A_BOLD, line);
    put(y + 1, x, w, A_BOLD, in.note);

    char live[600] = "";
    if (ui.have_regs && ui.cursor == ui.regs.rip) {
        dis_live(&tg, ui.cursor, &ui.regs, live, sizeof live);
        put(y + 2, x, w, COLOR_PAIR(C_CODE), live);
        if ((int)strlen(live) > w)
            put(y + 3, x, w, COLOR_PAIR(C_CODE), live + w);
    } else {
        put(y + 2, x, w, A_DIM, "(live register values show at rip: d)");
    }
}

static void draw_mem(int y, int x, int h, int w)
{
    char title[400], what[300];
    describe(ui.cursor, what, sizeof what);
    static const char *modes[] = { "hex", "words", "code" };
    snprintf(title, sizeof title, "Memory [%s] %s", modes[ui.mode],
             *what ? what : "(unmapped)");
    frame(y, x, h, w, title, ui.focus == P_MEM);

    int inner = w - 4;
    ui.bpr = ui.mode == M_WORDS ? 8
             : (inner >= 12 + 2 + 16 * 3 + 2 + 16 ? 16 : 8);
    ui.mem_rows = h - 4; /* separator + inspector take two rows */
    if (ui.mem_rows > MAX_VIEW / ui.bpr)
        ui.mem_rows = MAX_VIEW / ui.bpr;

    /* keep the cursor on screen; unsigned arithmetic wraps cleanly */
    uint64_t span = (uint64_t)ui.mem_rows * ui.bpr;
    if (ui.mode == M_CODE) {
        int stopped = 0;
        for (size_t i = 0; i < tg.nthreads; i++)
            stopped |= tg.threads[i].stopped;
        if (!stopped) {
            put(y + 1, x + 2, inner, A_DIM,
                tg.nthreads ? "(target is running - press p to pause)"
                            : "(target is gone)");
            return;
        }
        ui.mem_rows = h - 6; /* four lines of detail */
        draw_code(y + 1, x + 2, inner, ui.mem_rows);
        draw_code_detail(y + h - 5, x + 2, inner);
        ui.view_len = 0;
        return;
    }
    uint64_t row = ui.cursor & ~(uint64_t)(ui.bpr - 1);
    ui.top &= ~(uint64_t)7;
    if (ui.cursor - ui.top >= span)
        ui.top = ui.cursor < ui.top ? row : row - span + ui.bpr;

    ui.view_base = ui.top;
    ui.view_len = span;
    target_read(&tg, ui.view_base, ui.view, ui.view_ok, ui.view_len);

    int readable = 0;
    for (size_t i = 0; i < tg.nthreads; i++)
        readable |= tg.threads[i].stopped;
    if (!readable) {
        put(y + 1, x + 2, inner, A_DIM,
            tg.nthreads ? "(target is running - press p to pause)"
                        : "(target is gone)");
        ui.view_len = 0;
        return;
    }

    for (int r = 0; r < ui.mem_rows; r++) {
        if (ui.mode == M_WORDS)
            draw_ptr_row(y + 1 + r, x + 2, inner, (size_t)r * ui.bpr);
        else
            draw_hex_row(y + 1 + r, x + 2, inner, (size_t)r * ui.bpr);
    }

    /* inspector: little-endian values starting at the cursor */
    uint8_t b[8], ok[8];
    target_read(&tg, ui.cursor, b, ok, 8);
    int n = 0;
    while (n < 8 && ok[n])
        n++;
    uint64_t q = 0;
    memcpy(&q, b, n);

    char line[256];
    size_t len = (size_t)snprintf(line, sizeof line, "@%" PRIx64, ui.cursor);
    if (n >= 1)
        len += snprintf(line + len, sizeof line - len, "  u8 %u",
                        (unsigned)(uint8_t)q);
    if (n >= 2)
        len += snprintf(line + len, sizeof line - len, "  u16 %u",
                        (unsigned)(uint16_t)q);
    if (n >= 4)
        len += snprintf(line + len, sizeof line - len, "  i32 %" PRId32,
                        (int32_t)q);
    put(y + h - 3, x + 2, inner, A_BOLD, line);

    if (n == 8) {
        describe(q, what, sizeof what);
        snprintf(title, sizeof title, "u64 0x%" PRIx64 " %s%s", q,
                 *what ? "-> " : "", what);
        put(y + h - 2, x + 2, inner, A_BOLD, title);
    }
}

static void draw_maps(int y, int h, int w)
{
    char title[64];
    snprintf(title, sizeof title, "Mappings (%zu)", tg.nmaps);
    frame(y, 0, h, w, title, ui.focus == P_MAPS);
    ui.map_rows = h - 2;

    /* follow the memory cursor unless the user is browsing this pane */
    const struct mapping *cur = target_find_map(&tg, ui.cursor);
    if (ui.focus != P_MAPS && cur)
        ui.map_sel = (int)(cur - tg.maps);

    if (ui.map_sel < ui.map_top)
        ui.map_top = ui.map_sel;
    if (ui.map_sel >= ui.map_top + ui.map_rows)
        ui.map_top = ui.map_sel - ui.map_rows + 1;

    for (int r = 0; r < ui.map_rows && ui.map_top + r < (int)tg.nmaps; r++) {
        int i = ui.map_top + r;
        const struct mapping *m = &tg.maps[i];
        int attr = map_color(m);
        if (i == ui.map_sel)
            attr |= ui.focus == P_MAPS ? A_REVERSE : A_UNDERLINE;
        char line[512];
        snprintf(line, sizeof line,
                 "%c %012" PRIx64 "-%012" PRIx64 " %s %8" PRIu64 "K  %s",
                 m == cur ? '>' : ' ', m->start, m->end, m->perms,
                 (m->end - m->start) / 1024, m->name);
        put(y + 1 + r, 1, w - 2, attr, line);
    }
}

/* white-on-black badge, then blue on white to the edge */
void draw_title(void)
{
    attron(COLOR_PAIR(C_BANNER));
    mvhline(0, 0, ' ', COLS);
    mvaddstr(0, 9, " Psychic");
    attroff(COLOR_PAIR(C_BANNER));
    put(0, 0, COLS, COLOR_PAIR(C_BRAND), " Float64 ");
}

static const char *help_lines[] = {
    "Tab / Shift-Tab   switch pane",
    "arrows hjkl PgUp  move",
    "Enter             open register value / mapping, follow pointer,",
    "                  call, jump or data reference",
    "Backspace, b      go back",
    "g                 go to: 7ffd1234, rsp+20, heap, main+1a",
    "w                 cycle hex dump / 8-byte words / disassembly",
    "d                 disassemble at rip",
    "T                 call stacks of all threads",
    "v, V              strings view (/ search, m region, u unique, +/-)",
    "w / n             in strings: readable text only / only new strings",
    "x                 what refers to this string, address or function",
    "F                 search all functions",
    "G / C             control-flow graph / call graph of this function",
    "mouse             wheel scrolls, click selects (Shift-drag: copy)",
    "f                 floating-point and SIMD registers (w: format)",
    "[ / ]             previous / next mapping",
    "r                 take a new snapshot (-s: reload)",
    "c / p / s         continue, pause, step (only with -s)",
    "t / q             next thread / detach and quit",
    "! / P             tampered ELF warnings / back to process list",
    "Numbers are hexadecimal. Red: changed since last snapshot or run.",
};

static void draw_help(void)
{
    int n = (int)(sizeof help_lines / sizeof help_lines[0]);
    int h = n + 2 > LINES ? LINES : n + 2, w = 72;
    int y = (LINES - h) / 2, x = (COLS - w) / 2;
    for (int i = 0; i < h; i++)
        mvhline(y + i, x, ' ', w);
    frame(y, x, h, w, "Help (any key closes)", 1);
    for (int i = 0; i < h - 2; i++)
        put(y + 1 + i, x + 2, w - 4, 0, help_lines[i]);
}

static void draw_alert(void)
{
    int w = COLS - 4 > 76 ? 76 : COLS - 4;
    int listed = ui.ntampered > 6 ? 6 : ui.ntampered;
    int h = listed + 11;
    int y = (LINES - h) / 2, x = (COLS - w) / 2;
    int red = (int)(COLOR_PAIR(C_CHANGED) | A_BOLD);

    for (int i = 0; i < h; i++)
        mvhline(y + i, x, ' ', w);
    attron(red);
    mvhline(y, x, '!', w);
    mvhline(y + h - 1, x, '!', w);
    attroff(red);
    put(y + 1, x + 2, w - 4, red, "WARNING: TAMPERED ELF HEADERS DETECTED");

    const char *line = ui.tamper;
    for (int i = 0; i < listed && *line; i++) {
        int n = (int)strcspn(line, "\n");
        put(y + 3 + i, x + 2, n < w - 4 ? n : w - 4, A_BOLD, line);
        line += n + (line[n] == '\n');
    }

    int at = y + 4 + listed;
    static const char *text[] = {
        "Section headers disagree with what the loader really uses.",
        "objdump, readelf and gdb (before 'run') may show false code or names.",
        "psychic reads code and imported names from memory.",
        "Other names from these files come from .symtab: do not trust them.",
    };
    for (int i = 0; i < 4; i++)
        put(at + i, x + 2, w - 4, 0, text[i]);
    put(at + 5, x + 2, w - 4, A_DIM, "Any key closes. ! shows this again.");
}

static int split_graph(void)
{
    return ui.graph != G_NONE && COLS >= SPLIT_COLS;
}

static void draw_graph(int y, int x, int h, int w)
{
    int focused = ui.focus == P_GRAPH;
    if (ui.graph == G_FLOW)
        flow_draw(&tg, y, x, h, w, ui.cursor, ui.tid, focused);
    else
        calls_draw(&tg, y, x, h, w, ui.cursor, ui.tid, focused);
}

static const char *graph_hint(void)
{
    return ui.graph == G_FLOW
               ? "arrows block  Enter code  drag, PgUp/Dn, < > move  b back  G close"
               : "right/left open/close  Enter show code  b back  C close";
}

static void draw_panes(const char *msg)
{
    int body = LINES - 3;
    int maps_h = body / 4 < 5 ? 5 : body / 4;
    int top_h = body - maps_h;
    ui.maps_y = 2 + top_h;
    if (ui.graph != G_NONE && !split_graph()) { /* the graph alone */
        ui.focus = P_GRAPH;
        draw_graph(2, 0, body, COLS);
        put(LINES - 1, 0, COLS - 1, msg[0] ? A_BOLD : A_DIM,
            msg[0] ? msg : graph_hint());
        return;
    }
    if (ui.graph == G_NONE && ui.focus == P_GRAPH)
        ui.focus = P_MEM;

    int mem_w = COLS - REGW;
    if (split_graph())
        mem_w = mem_w * 45 / 100 < 58 ? 58 : mem_w * 45 / 100;
    ui.graph_x = REGW + mem_w;
    draw_regs(2, top_h);
    draw_mem(2, REGW, top_h, mem_w);
    if (split_graph())
        draw_graph(2, ui.graph_x, top_h, COLS - ui.graph_x);
    draw_maps(2 + top_h, maps_h, COLS);

    char hint[400];
    if (!msg[0] && ui.focus == P_REGS && ui.have_regs) {
        char what[300];
        describe(reg_value(&ui.regs, ui.reg_sel), what, sizeof what);
        if (what[0]) {
            snprintf(hint, sizeof hint, "%s -> %s", regtab[ui.reg_sel].name,
                     what);
            msg = hint;
        }
    }

    if (msg[0])
        put(LINES - 1, 0, COLS - 1, A_BOLD, msg);
    else if (ui.focus == P_GRAPH)
        put(LINES - 1, 0, COLS - 1, A_DIM, graph_hint());
    else
        put(LINES - 1, 0, COLS - 1, A_DIM,
            stop_mode ? "g goto  w view  x refs  G flow  C calls  T stacks  "
                        "v strings  c/p/s  ?"
                      : "g goto  w view  x refs  G flow  C calls  T stacks  "
                        "v strings  ? help");
}

static void draw(void)
{
    erase();
    if (COLS < MIN_COLS || LINES < MIN_LINES) {
        mvprintw(0, 0, "terminal too small (need %dx%d); q quits",
                 MIN_COLS, MIN_LINES);
        refresh();
        return;
    }

    const char *state = "paused";
    int idx = thread_index();
    if (!tg.nthreads)
        state = "gone";
    else if (idx >= 0 && tg.threads[idx].group_stop)
        state = "job-stopped (needs SIGCONT)";
    else if (tg.want_run)
        state = "RUNNING";
    else if (idx >= 0 && !tg.threads[idx].stopped)
        state = "thread not stopped";

    char taken[96];
    if (tg.copy) {
        char when[16];
        strftime(when, sizeof when, "%H:%M:%S", localtime(&tg.copy->taken));
        snprintf(taken, sizeof taken, "SNAPSHOT %s (paused %.1f ms)%s", when,
                 tg.copy->paused_ms,
                 tg.copy->end != UINT64_MAX ? " PARTIAL" : "");
        state = taken;
    }

    char line[512];
    snprintf(line, sizeof line,
             " pid %d (%s)  thread %d [%d/%zu]  %s", (int)tg.pid,
             tg.comm, (int)ui.tid, idx + 1, tg.nthreads, state);

    draw_title();
    if (ui.ntampered) { /* stays up in every view */
        put(1, 0, COLS, (int)(COLOR_PAIR(C_CHANGED) | A_BOLD | A_REVERSE),
            " !ELF ");
        put(1, 6, COLS - 6, A_BOLD, line);
    } else {
        put(1, 0, COLS, A_BOLD, line);
    }

    const char *msg = ui.msg[0] ? ui.msg : tg.event;
    if (ui.list)
        listview_draw(msg);
    else if (ui.strings)
        strview_draw(msg);
    else if (ui.stacks)
        stackview_draw(msg);
    else if (ui.floats)
        fpview_draw(ui.have_fp ? &ui.fp : NULL,
                    ui.have_old_fp ? &ui.old_fp : NULL, msg);
    else
        draw_panes(msg);
    if (ui.help)
        draw_help();
    if (ui.alert)
        draw_alert();
    refresh();
}

/* ---- input ------------------------------------------------------------ */

static void prompt_goto(void)
{
    char buf[256] = "";
    size_t n = 0;

    while (!quit_flag) {
        target_poll(&tg);
        if (tg.changed)
            refresh_state();
        draw();
        move(LINES - 1, 0);
        clrtoeol();
        printw("goto: %s", buf);
        curs_set(1);
        int c = getch();
        curs_set(0);

        if (c == 27)
            return;
        if (c == '\n' || c == '\r' || c == KEY_ENTER)
            break;
        if (c == KEY_BACKSPACE || c == 127 || c == 8) {
            if (n)
                buf[--n] = '\0';
        } else if (c >= 32 && c < 127 && n < sizeof buf - 1) {
            buf[n++] = (char)c;
            buf[n] = '\0';
        }
    }
    if (!n || quit_flag)
        return;

    uint64_t addr;
    if (eval_address(buf, &addr) != 0) {
        snprintf(ui.msg, sizeof ui.msg, "cannot parse address: %.100s", buf);
        return;
    }
    jump(addr);
    ui.focus = P_MEM;
}

static void move_by(long delta) /* delta in rows */
{
    if (ui.focus == P_GRAPH)
        return;
    if (ui.focus == P_MEM && ui.mode == M_CODE) {
        if (delta < 0) {
            uint64_t to = dis_back(&tg, ui.cursor, (int)-delta);
            /* inside an instruction there is nothing to step back to */
            ui.cursor = to != ui.cursor ? to : ui.cursor - 1;
        } else {
            struct insn in;
            while (delta--) {
                dis_one(&tg, ui.cursor, &in, 0);
                ui.cursor += in.len;
            }
        }
        return;
    }
    if (ui.focus == P_MEM) {
        ui.cursor += (uint64_t)(delta * ui.bpr);
        return;
    }
    int *sel = ui.focus == P_REGS ? &ui.reg_sel : &ui.map_sel;
    int count = ui.focus == P_REGS ? NREGS : (int)tg.nmaps;
    long v = *sel + delta;
    if (v >= count)
        v = count - 1;
    if (v < 0)
        v = 0;
    *sel = (int)v;
}

int mouse_read(struct mouse *m)
{
    MEVENT e;
    if (getmouse(&e) != OK)
        return -1;
    *m = (struct mouse){ .y = e.y, .x = e.x };
    if (e.bstate & BUTTON4_PRESSED)
        m->wheel = -1;
    else if (e.bstate & BUTTON5_PRESSED)
        m->wheel = 1;
    else if (e.bstate & BUTTON1_PRESSED)
        m->click = 1;
    else if (e.bstate & BUTTON1_RELEASED)
        m->release = 1;
    else if (e.bstate & REPORT_MOUSE_POSITION)
        m->drag = 1;
    else
        return -1;
    return m->drag || m->release;
}

/* Moves the memory pane's contents and cursor together. */
static void scroll_memory(int delta)
{
    if (ui.mode != M_CODE) {
        uint64_t bytes = (uint64_t)((long)delta * ui.bpr);
        ui.top += bytes;
        ui.cursor += bytes;
        return;
    }
    if (delta < 0) {
        ui.code_top = dis_back(&tg, ui.code_top, -delta);
        ui.cursor = dis_back(&tg, ui.cursor, -delta);
        return;
    }
    while (delta--) {
        struct insn in;
        dis_one(&tg, ui.code_top, &in, 0);
        ui.code_top += in.len;
        dis_one(&tg, ui.cursor, &in, 0);
        ui.cursor += in.len;
    }
}

static void click_memory(int row, int x)
{
    if (row >= ui.mem_rows)
        return;
    if (ui.mode == M_CODE) {
        if (row < ui.ncode_rows)
            ui.cursor = ui.code_addr[row];
        return;
    }
    uint64_t start = ui.top + (uint64_t)row * ui.bpr;
    int byte = 0;
    if (ui.mode == M_HEX) { /* the layout of draw_hex_row */
        int hex = REGW + 2 + 14;
        int ascii = hex + ui.bpr * 3 + ui.bpr / 8;
        if (x >= ascii && x < ascii + ui.bpr)
            byte = x - ascii;
        else
            for (int i = 0; i < ui.bpr; i++)
                if (x >= hex + i * 3 + i / 8)
                    byte = i;
    }
    ui.cursor = start + byte;
}

/* The wheel and clicks act on whichever pane is under the pointer. */
static void mouse_panes(void)
{
    struct mouse m;
    int rc = mouse_read(&m);
    if (rc < 0)
        return;
    /* a drag of the flow graph carries on wherever the pointer goes */
    if (ui.graph == G_FLOW && flow_dragging()) {
        int left = split_graph() ? ui.graph_x : 0;
        if (m.release)
            flow_release();
        else if (m.drag)
            flow_drag(m.y - 3, m.x - left - 1);
        if (m.release || m.drag)
            return;
        flow_release(); /* the release was lost */
    }
    if (rc != 0 || m.y < 2 || m.y >= LINES - 1)
        return;
    if (ui.graph != G_NONE &&
        (!split_graph() || (m.y < ui.maps_y && m.x >= ui.graph_x))) {
        int row = m.y - 3, col = m.x - (split_graph() ? ui.graph_x : 0) - 1;
        ui.focus = P_GRAPH;
        if (ui.graph == G_FLOW) {
            /* a picked instruction is shown in the code beside the graph */
            if (flow_mouse(row, col, m.wheel, &ui.cursor))
                ui.mode = M_CODE;
        } else
            calls_mouse(row, m.wheel);
        return;
    }
    enum pane pane = m.y >= ui.maps_y ? P_MAPS : m.x < REGW ? P_REGS : P_MEM;
    /* rows inside the box, counting from zero */
    int row = m.y - (pane == P_MAPS ? ui.maps_y : 2) - 1;
    ui.focus = pane;

    if (pane == P_MEM) {
        if (m.wheel)
            scroll_memory(m.wheel * WHEEL_STEP);
        else if (row >= 0)
            click_memory(row, m.x);
        return;
    }
    int regs = pane == P_REGS;
    long count = regs ? NREGS : (long)tg.nmaps;
    long rows = regs ? ui.reg_rows : ui.map_rows;
    long top = regs ? ui.reg_top : ui.map_top;
    long sel = regs ? ui.reg_sel : ui.map_sel;
    if (m.wheel)
        wheel_scroll(m.wheel * WHEEL_STEP, count, rows, &top, &sel);
    else if (row >= 0 && row < rows && top + row < count)
        sel = top + row;
    if (regs) {
        ui.reg_top = (int)top;
        ui.reg_sel = (int)sel;
    } else {
        ui.map_top = (int)top;
        ui.map_sel = (int)sel;
    }
}

static void activate(void)
{
    if (ui.focus == P_REGS) {
        if (ui.have_regs) {
            jump(reg_value(&ui.regs, ui.reg_sel));
            ui.focus = P_MEM;
        }
    } else if (ui.focus == P_MAPS) {
        if (ui.map_sel < (int)tg.nmaps) {
            jump(tg.maps[ui.map_sel].start);
            ui.focus = P_MEM;
        }
    } else {
        uint8_t b[8], ok[8];
        uint64_t v;
        if (ui.mode == M_CODE) {
            struct insn in;
            dis_one(&tg, ui.cursor, &in, 1);
            if (in.has_target)
                jump_as(in.target, M_CODE);
            else if (in.has_ref && target_find_map(&tg, in.ref))
                jump(in.ref);
            else
                snprintf(ui.msg, sizeof ui.msg,
                         "nothing to follow in this instruction");
            return;
        }
        uint64_t at = ui.mode == M_WORDS ? ui.cursor & ~(uint64_t)7
                                         : ui.cursor;
        target_read(&tg, at, b, ok, 8);
        memcpy(&v, b, 8);
        if (memchr(ok, 0, 8))
            snprintf(ui.msg, sizeof ui.msg, "cannot read a pointer here");
        else if (!target_find_map(&tg, v))
            snprintf(ui.msg, sizeof ui.msg,
                     "0x%" PRIx64 " does not point into mapped memory", v);
        else
            jump(v);
    }
}

static void next_mapping(int dir)
{
    if (dir > 0) {
        for (size_t i = 0; i < tg.nmaps; i++)
            if (tg.maps[i].start > ui.cursor) {
                jump(tg.maps[i].start);
                return;
            }
    } else {
        for (size_t i = tg.nmaps; i-- > 0;)
            if (tg.maps[i].start < ui.cursor) {
                jump(tg.maps[i].start);
                return;
            }
    }
}

static struct timespec capture_began;

static double seconds_since(const struct timespec *then)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - then->tv_sec) + (now.tv_nsec - then->tv_nsec) / 1e9;
}

/* Has Esc been typed during a capture? This reads the terminal directly:
 * curses would also draw, and the target we hold may be what shows our output.
 * Quick captures are left alone, so that typing ahead is not lost. */
static int escape_typed(void)
{
    static double checked;
    double now = seconds_since(&capture_began);
    if (now < 0.2)
        checked = 0;
    if (now < 0.2 || now - checked < 0.05)
        return 0;
    checked = now;

    struct pollfd p = { STDIN_FILENO, POLLIN, 0 };
    char keys[64];
    /* arrows and the mouse send Esc too, followed at once by more */
    return poll(&p, 1, 0) == 1 && read(STDIN_FILENO, keys, sizeof keys) == 1 &&
           keys[0] == 27;
}

/* snapshot_take, with Esc able to abandon it */
static int capture(struct target *t, pid_t pid, char *err, size_t errlen)
{
    struct termios saved, raw;
    int terminal = tcgetattr(STDIN_FILENO, &saved) == 0;
    int screen = stdscr && !isendwin();

    if (screen) { /* said before the target is stopped */
        move(LINES - 1, 0);
        clrtoeol();
        addstr("Capturing...  (Esc cancels)");
        refresh();
    } else if (isatty(STDERR_FILENO)) {
        fputs("capturing... (Esc cancels)\r", stderr);
    }
    if (terminal) { /* deliver keys without waiting for Enter */
        raw = saved;
        raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        snapshot_on_interrupt(escape_typed);
    }
    clock_gettime(CLOCK_MONOTONIC, &capture_began);

    int rc = snapshot_take(t, pid, &quit_flag, err, errlen);

    snapshot_on_interrupt(NULL);
    if (terminal)
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    if (!screen && isatty(STDERR_FILENO))
        fputs("\033[K", stderr);
    return rc;
}

/* Attach and stay (-s), or copy the target and let go of it. */
static int open_target(struct target *t, pid_t pid, char *err, size_t errlen)
{
    if (!stop_mode)
        return capture(t, pid, err, errlen);
    if (target_attach(t, pid, err, errlen) == 0)
        return 0;
    target_detach(t);
    return -1;
}

static void pid_reused(char *err, size_t errlen, pid_t pid)
{
    snprintf(err, errlen, "process exited; pid %d is now another process",
             (int)pid);
}

static void reload(void)
{
    if (tg.copy) {
        struct target next;
        char err[320];
        int rc = -1;
        if (target_replaced(tg.pid, tg.started)) {
            pid_reused(err, sizeof err, tg.pid); /* leave it be */
        } else if ((rc = capture(&next, tg.pid, err, sizeof err)) == 0 &&
                   next.started != tg.started) { /* changed just now */
            pid_reused(err, sizeof err, tg.pid);
            target_detach(&next);
            rc = -1;
        }
        if (rc != 0) {
            snprintf(ui.msg, sizeof ui.msg, "kept old snapshot: %.130s", err);
            return;
        }
        snapshot(); /* so that differences show in red */
        target_detach(&tg);
        tg = next;
    }
    strview_stale();
    sym_maps_changed();
    refresh_state();
    if (ui.strings)
        strview_open(&tg, &quit_flag);
    if (ui.stacks)
        stackview_open(&tg, ui.tid);
    if (ui.list)
        listview_reload(&tg, &quit_flag);
}

/* Set up the view of a newly opened target, starting in the strings view. */
static void start_viewing(void)
{
    sym_free(); /* cached by path and address, which processes can share */
    strview_free();
    listview_reset();
    memset(&ui, 0, sizeof ui);

    ui.tid = tg.pid;
    ui.focus = P_MEM;
    ui.bpr = 16;
    refresh_state();
    if (ui.have_regs)
        ui.cursor = ui.regs.rsp;
    else if (tg.nmaps)
        ui.cursor = tg.maps[0].start;
    ui.top = ui.cursor & ~(uint64_t)15;

    /* v goes from here to registers and memory */
    ui.strings = 1;
    strview_open(&tg, &quit_flag);
}

/* Back to the process list. Esc there returns to the current target. */
static void choose_process(void)
{
    pid_t previous = tg.pid, selected = previous;
    uint64_t started = tg.started;
    char err[320] = "";

    /* never keep one process stopped while the user browses for another */
    if (stop_mode)
        target_detach(&tg);

    while (!quit_flag) {
        pid_t pid = pick_process(stop_mode, 1, err[0] ? err : NULL, &selected,
                                 &quit_flag);
        if (!pid)
            break;
        if (pid < 0) { /* cancelled */
            if (!stop_mode)
                return; /* the old snapshot is untouched */
            if (target_replaced(previous, started)) {
                pid_reused(err, sizeof err, previous);
                continue;
            }
            if (open_target(&tg, previous, err, sizeof err) != 0)
                continue;
            if (tg.started != started) { /* changed just now */
                pid_reused(err, sizeof err, previous);
                target_detach(&tg);
                continue;
            }
            strview_stale();
            sym_maps_changed();
            refresh_state();
            if (ui.strings)
                strview_open(&tg, &quit_flag);
            return;
        }
        struct target next;
        if (open_target(&next, pid, err, sizeof err) != 0)
            continue;
        target_detach(&tg);
        tg = next;
        start_viewing();
        return;
    }
    quit_flag = 1;
}

static void show_refs(uint64_t addr, uint64_t len, const char *label)
{
    ui.list = 1;
    ui.floats = ui.stacks = 0;
    listview_refs(&tg, addr, len, label, &quit_flag);
}

/* x in the main view: what refers to whatever is selected */
static void refs_to_selection(void)
{
    char label[400];
    if (ui.focus == P_REGS) {
        if (!ui.have_regs)
            return;
        uint64_t v = reg_value(&ui.regs, ui.reg_sel);
        snprintf(label, sizeof label, "0x%" PRIx64 " (%s)", v,
                 regtab[ui.reg_sel].name);
        show_refs(v, 1, label);
        return;
    }
    if (ui.focus == P_MAPS)
        return;
    uint64_t addr = ui.cursor, len = 1; /* the graph shows the cursor too */
    struct symhit h;
    if (ui.mode == M_CODE && sym_lookup(&tg, addr, &h) == 0) {
        addr = h.start; /* callers of the function being looked at */
        snprintf(label, sizeof label, "%s!%s", h.module, h.name);
    } else {
        if (ui.mode == M_WORDS) {
            addr &= ~(uint64_t)7;
            len = 8;
        }
        char what[300];
        describe(addr, what, sizeof what);
        snprintf(label, sizeof label, "0x%" PRIx64 " %s", addr, what);
    }
    show_refs(addr, len, label);
}

/* leave the list for the code or data it pointed to; b comes back */
static void open_from_list(uint64_t addr, enum mem_mode mode)
{
    ui.strings = ui.stacks = ui.floats = 0;
    jump_as(addr, mode);
    if (ui.nhistory)
        ui.history[ui.nhistory - 1].from_list = 1;
    ui.list = 0;
    ui.focus = P_MEM;
}

/* G and C: turn a graph on, or off again */
static void toggle_graph(enum graph_kind kind)
{
    ui.floats = ui.stacks = ui.strings = ui.list = 0;
    if (ui.graph == kind) {
        ui.graph = G_NONE;
        ui.focus = P_MEM;
        return;
    }
    ui.graph = kind;
    ui.focus = P_GRAPH;
    /* graphs are of code: if that is not what is shown, go to rip */
    if (!executable(ui.cursor) && ui.have_regs)
        jump_as(ui.regs.rip, M_CODE);
    else if (ui.mode != M_CODE && executable(ui.cursor))
        jump_as(ui.cursor, M_CODE);
}

/* Keys for the graph when it has the focus. Returns 1 if used. */
static int graph_key(int c)
{
    uint64_t addr = ui.cursor;
    enum graph_result rc = ui.graph == G_FLOW
                               ? flow_key(c, &addr)
                               : calls_key(&tg, c, &addr, &quit_flag);
    if (rc == GV_UNHANDLED) {
        if (c != 27)
            return 0;
        toggle_graph(ui.graph);
        return 1;
    }
    if (rc == GV_HANDLED) {
        if (ui.graph == G_FLOW)
            ui.cursor = addr; /* the flow selection is the cursor */
        return 1;
    }
    if (ui.graph == G_CALLS)
        jump_as(addr, M_CODE);
    if (!split_graph())
        ui.graph = G_NONE;
    if (ui.graph == G_NONE || ui.graph == G_FLOW)
        ui.focus = P_MEM;
    return 1;
}

static void handle_key(int c)
{
    ui.msg[0] = '\0';
    if (ui.alert || ui.help) { /* any key or click closes; the wheel not */
        struct mouse m;
        if (c == KEY_RESIZE ||
            (c == KEY_MOUSE && (mouse_read(&m) != 0 || !m.click)))
            return;
        if (ui.alert)
            ui.alert = 0;
        else
            ui.help = 0;
        return;
    }
    if (ui.list) {
        uint64_t addr;
        switch (listview_key(&tg, c, &addr, &quit_flag)) {
        case LV_HANDLED:
            return;
        case LV_CLOSE:
            ui.list = 0;
            return;
        case LV_CODE:
            open_from_list(addr, M_CODE);
            return;
        case LV_DATA:
            open_from_list(addr, M_WORDS);
            return;
        case LV_UNHANDLED:
            if (c != 'r' && c != '?' && c != '!' && c != 'c' && c != 'p')
                ui.list = 0;
            if (c == 'v' || c == 'V') /* from a list, v is the strings view */
                ui.strings = 0;
            break;
        }
    } else if (ui.strings) {
        uint64_t addr, len;
        switch (strview_key(c, &addr, &len)) {
        case SV_XREF: {
            char label[96];
            snprintf(label, sizeof label, "the string at 0x%" PRIx64, addr);
            show_refs(addr, len, label);
            return;
        }
        case SV_HANDLED:
            return;
        case SV_CLOSE:
            ui.strings = 0;
            return;
        case SV_JUMP:
            ui.strings = 0;
            jump_as(addr, M_HEX);
            ui.focus = P_MEM;
            return;
        case SV_UNHANDLED:
            break; /* q, c, p, r and ? work as in the main view */
        }
    }
    if (ui.stacks) {
        pid_t tid;
        uint64_t pc;
        int rc = stackview_key(c, &tid, &pc);
        if (rc == 2) { /* show that frame's code in the main view */
            if (tid != ui.tid) {
                ui.tid = tid;
                ui.have_old_regs = ui.have_old_fp = 0;
                refresh_state();
            }
            jump_as(pc, M_CODE);
            ui.focus = P_MEM;
        }
        if (rc >= 0) {
            ui.stacks = !rc;
            return;
        }
    }
    if (ui.floats) {
        int rc = fpview_key(c);
        if (rc >= 0) {
            ui.floats = !rc;
            return;
        }
    }
    if (ui.graph != G_NONE && ui.focus == P_GRAPH && !ui.floats &&
        !ui.stacks && !ui.strings && !ui.list && graph_key(c))
        return;
    if (tg.copy && (c == 'c' || c == 'p' || c == 's')) {
        snprintf(ui.msg, sizeof ui.msg,
                 "snapshot: r takes a new one; run with -s to control the "
                 "target");
        return;
    }
    switch (c) {
    case KEY_MOUSE: mouse_panes(); break;
    case 'G': toggle_graph(G_FLOW); break;
    case 'C': toggle_graph(G_CALLS); break;
    case 'x': refs_to_selection(); break;
    case 'F':
        ui.list = 1;
        ui.floats = ui.stacks = 0;
        listview_functions(&tg);
        break;
    case 'f':
        ui.stacks = 0;
        ui.floats = 1;
        break;
    case 'v': case 'V':
        ui.floats = ui.stacks = 0;
        ui.strings = 1;
        strview_open(&tg, &quit_flag);
        break;
    case 'q': quit_flag = 1; break;
    case '?': ui.help = 1; break;
    case 'P': choose_process(); break;
    case '!':
        if (ui.ntampered)
            ui.alert = 1;
        else
            snprintf(ui.msg, sizeof ui.msg,
                     "no tampered ELF headers detected");
        break;
    case '\t':
    case KEY_BTAB: {
        int step = c == '\t' ? 1 : P_COUNT - 1;
        do
            ui.focus = (ui.focus + step) % P_COUNT;
        while (ui.focus == P_GRAPH && ui.graph == G_NONE);
        break;
    }
    case KEY_UP: case 'k': move_by(-1); break;
    case KEY_DOWN: case 'j': move_by(1); break;
    case KEY_PPAGE:
        move_by(-(ui.focus == P_MAPS ? ui.map_rows : ui.mem_rows));
        break;
    case KEY_NPAGE:
        move_by(ui.focus == P_MAPS ? ui.map_rows : ui.mem_rows);
        break;
    case KEY_LEFT: case 'h':
        if (ui.focus == P_MEM && ui.mode == M_HEX)
            ui.cursor--;
        break;
    case KEY_RIGHT: case 'l':
        if (ui.focus == P_MEM && ui.mode == M_HEX)
            ui.cursor++;
        break;
    case '\n': case '\r': case KEY_ENTER: activate(); break;
    case KEY_BACKSPACE: case 127: case 8: case 'b': back(); break;
    case 'g': prompt_goto(); break;
    case 'w': cycle_mode(); break;
    case 'd':
        ui.floats = ui.stacks = ui.strings = 0;
        if (ui.have_regs) {
            jump_as(ui.regs.rip, M_CODE);
            ui.focus = P_MEM;
        } else {
            snprintf(ui.msg, sizeof ui.msg, "registers are not available");
        }
        break;
    case 'T':
        ui.floats = ui.strings = 0;
        ui.stacks = 1;
        stackview_open(&tg, ui.tid);
        break;
    case '[': next_mapping(-1); break;
    case ']': next_mapping(1); break;
    case 'c':
        if (tg.nthreads && !tg.want_run) {
            snapshot();
            strview_stale();
            target_continue(&tg);
        }
        break;
    case 'p':
        target_pause(&tg);
        break;
    case 's':
        if (tg.want_run) {
            snprintf(ui.msg, sizeof ui.msg, "pause first (p)");
        } else {
            snapshot();
            strview_stale();
            target_step(&tg, ui.tid);
        }
        break;
    case 't': {
        int i = thread_index();
        if (tg.nthreads) {
            ui.tid = tg.threads[(i + 1) % (int)tg.nthreads].tid;
            ui.have_old_regs = ui.have_old_fp = 0;
            refresh_state();
        }
        break;
    }
    case 'r': reload(); break;
    }
}

static void stop_motion_reports(void)
{
    fputs("\033[?1002l", stdout);
    fflush(stdout);
}

static int start_screen(void)
{
    setlocale(LC_CTYPE, ""); /* so that UTF-8 strings display */
    if (!initscr())
        return -1;
    cbreak();
    noecho();
    nonl();
    keypad(stdscr, TRUE);
    set_escdelay(50);
    curs_set(0);
    timeout(100);
    /* presses rather than clicks, so that they act at once */
    mmask_t mouse = mousemask(BUTTON1_PRESSED | BUTTON1_RELEASED |
                                  BUTTON4_PRESSED | BUTTON5_PRESSED |
                                  REPORT_MOUSE_POSITION,
                              NULL);
    mouseinterval(0);
    if (mouse) { /* terminfo entries rarely ask for dragging themselves */
        fputs("\033[?1002h", stdout);
        fflush(stdout);
        atexit(stop_motion_reports);
    }
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(C_TITLE, COLOR_CYAN, -1);
        init_pair(C_CHANGED, COLOR_RED, -1);
        init_pair(C_CODE, COLOR_MAGENTA, -1);
        init_pair(C_HEAP, COLOR_GREEN, -1);
        init_pair(C_STACK, COLOR_YELLOW, -1);
        init_pair(C_DATA, COLOR_CYAN, -1);
        init_pair(C_DIM, COLOR_BLUE, -1);
        init_pair(C_BRAND, COLOR_WHITE, COLOR_BLACK);
        init_pair(C_BANNER, COLOR_BLUE, COLOR_WHITE);
        init_pair(C_MATCH, COLOR_GREEN, -1); /* search matches */
    }
    return 0;
}

/* Choose and attach, staying in the list until it works or the user quits.
 * Returns 0 once attached. */
static int attach_from_list(void)
{
    char err[320] = "";
    pid_t selected = 0;
    for (;;) {
        pid_t pid = pick_process(stop_mode, 0, err[0] ? err : NULL, &selected,
                                 &quit_flag);
        if (!pid)
            return -1;
        if (open_target(&tg, pid, err, sizeof err) == 0)
            return 0;
    }
}

int main(int argc, char **argv)
{
    int arg = 1;
    if (arg < argc && !strcmp(argv[arg], "-s")) {
        stop_mode = 1;
        arg++;
    }
    char *end = NULL;
    long pid = arg < argc ? strtol(argv[arg], &end, 10) : 0;
    if (argc - arg > 1 ||
        (argc - arg == 1 && (*end || pid <= 0 || pid > 0x7fffffff))) {
        fprintf(stderr, "usage: %s [-s] [PID]\n", argv[0]);
        return 2;
    }

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGTSTP, SIG_IGN); /* don't get suspended holding the target */

    /* with a PID, attach first so that errors print on the normal screen */
    char err[320];
    if (pid && open_target(&tg, (pid_t)pid, err, sizeof err) != 0) {
        fprintf(stderr, "%s: %s\n", argv[0], err);
        return 1;
    }
    if (start_screen() != 0) {
        fprintf(stderr, "%s: cannot initialise terminal\n", argv[0]);
        target_detach(&tg);
        return 1;
    }
    if (!pid && attach_from_list() != 0) {
        endwin();
        return 0;
    }

    start_viewing();

    int dirty = 1;
    while (!quit_flag) {
        target_poll(&tg);
        if (tg.changed) {
            /* a running target with frequent signals must not reload nonstop */
            if (tg.want_run)
                tg.changed = 0;
            else
                refresh_state();
            if (tg.want_run)
                ui.have_regs = ui.have_fp = 0;
            dirty = 1;
        }
        if (dirty) {
            draw();
            dirty = 0;
        }
        int c = getch();
        if (c != ERR) {
            handle_key(c);
            dirty = 1;
        }
    }

    endwin();
    target_detach(&tg);
    strview_free();
    listview_reset();
    sym_free();
    dis_close();
    return 0;
}
