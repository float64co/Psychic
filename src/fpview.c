/* fpview.c - the full-screen floating-point and SIMD register view. */
#define _GNU_SOURCE
#include "fpview.h"
#include "ui.h"

#include <curses.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum format { F_HEX, F_FLOAT, F_DOUBLE, F_INT, F_BYTES, F_COUNT };
static const char *format_names[] = {
    "64-bit hex", "f32", "f64", "i32", "bytes"
};

#define MAX_ROWS 256

static struct {
    enum format format;
    int top, page;
    int n;
    struct {
        char text[128];
        int attr;
    } row[MAX_ROWS];
} fv;

__attribute__((format(printf, 2, 3)))
static void add(int attr, const char *fmt, ...)
{
    if (fv.n == MAX_ROWS)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(fv.row[fv.n].text, sizeof fv.row[0].text, fmt, ap);
    va_end(ap);
    fv.row[fv.n++].attr = attr;
}

/* one 128-bit slice, lowest lane first */
static void format_slice(char *out, size_t len, const uint8_t *p)
{
    uint64_t q[2];
    uint32_t d[4];
    float f[4];
    double g[2];
    memcpy(q, p, 16);
    memcpy(d, p, 16);
    memcpy(f, p, 16);
    memcpy(g, p, 16);

    switch (fv.format) {
    case F_HEX:
        snprintf(out, len, "%016" PRIx64 "  %016" PRIx64, q[0], q[1]);
        break;
    case F_FLOAT:
        snprintf(out, len, "%-14.7g %-14.7g %-14.7g %-14.7g", f[0], f[1], f[2],
                 f[3]);
        break;
    case F_DOUBLE:
        snprintf(out, len, "%-24.16g %-24.16g", g[0], g[1]);
        break;
    case F_INT:
        snprintf(out, len, "%-12" PRId32 " %-12" PRId32 " %-12" PRId32
                 " %-12" PRId32, (int32_t)d[0], (int32_t)d[1], (int32_t)d[2],
                 (int32_t)d[3]);
        break;
    default: {
        size_t n = 0;
        for (int i = 0; i < 16 && n < len; i++)
            n += snprintf(out + n, len - n, "%02x ", p[i]);
        for (int i = 0; i < 16 && n + 1 < len; i++)
            out[n++] = p[i] >= 0x20 && p[i] < 0x7f ? p[i] : '.';
        out[n < len ? n : len - 1] = '\0';
    }
    }
}

static int row_attr(int changed, int zero)
{
    if (changed)
        return (int)(COLOR_PAIR(C_CHANGED) | A_BOLD);
    return zero ? (int)A_DIM : (int)A_NORMAL;
}

static void heading(const char *text)
{
    add((int)(COLOR_PAIR(C_TITLE) | A_BOLD), "%s", text);
}

static void build(const struct fpregs *r, const struct fpregs *old)
{
    fv.n = 0;

    int top = r->fsw >> 11 & 7;
    heading("x87 / MMX");
    add(row_attr(old && (old->fcw != r->fcw || old->fsw != r->fsw), 0),
        "fcw %04x   fsw %04x (top %d)   tags %02x", r->fcw, r->fsw, top,
        r->ftw);
    for (int i = 0; i < 8; i++) {
        long double value = 0;
        uint64_t mantissa;
        uint16_t exponent;
        memcpy(&value, r->st[i], 10);
        memcpy(&mantissa, r->st[i], 8);
        memcpy(&exponent, r->st[i] + 8, 2);
        int used = r->ftw >> ((top + i) & 7) & 1;
        add(row_attr(old && memcmp(old->st[i], r->st[i], 10), !used),
            "st%d  %-26.18Lg %04x %016" PRIx64 "%s", i, value, exponent,
            mantissa, used ? "" : "  empty");
    }

    add(0, "%s", "");
    heading(r->width == 64   ? "Vector (SSE, AVX, AVX-512)"
            : r->width == 32 ? "Vector (SSE, AVX)"
                             : "Vector (SSE)");
    /* exception flags in bits 0-5, rounding control in bits 13-14 */
    static const char *rounding[] = { "nearest", "down", "up", "zero" };
    char flags[] = "------";
    for (int i = 0; i < 6; i++)
        if (r->mxcsr >> i & 1)
            flags[i] = "IDZOUP"[i];
    add(row_attr(old && old->mxcsr != r->mxcsr, 0),
        "mxcsr %08" PRIx32 "   exceptions %s   rounding %s", r->mxcsr, flags,
        rounding[r->mxcsr >> 13 & 3]);

    static const uint8_t zeros[16];
    char prefix = r->width == 64 ? 'z' : r->width == 32 ? 'y' : 'x';
    for (int i = 0; i < r->nvec; i++) {
        for (int at = 0; at < r->width; at += 16) {
            char name[16] = "", text[100];
            if (!at)
                snprintf(name, sizeof name, "%cmm%d", prefix, i);
            format_slice(text, sizeof text, r->v[i] + at);
            add(row_attr(old && memcmp(old->v[i] + at, r->v[i] + at, 16),
                         !memcmp(r->v[i] + at, zeros, 16)),
                "%-5s %3d:%-3d  %s", name, at * 8 + 127, at * 8, text);
        }
    }

    if (r->has_masks) {
        add(0, "%s", "");
        heading("Opmask");
        for (int i = 0; i < 8; i++)
            add(row_attr(old && old->k[i] != r->k[i], !r->k[i]),
                "k%d    %016" PRIx64, i, r->k[i]);
    }
}

void fpview_draw(const struct fpregs *regs, const struct fpregs *old,
                 const char *message)
{
    char head[128];
    snprintf(head, sizeof head,
             " FPU and SIMD registers | vectors as %s, low lane on the left",
             format_names[fv.format]);
    attron(A_BOLD);
    mvaddnstr(2, 0, head, COLS);
    attroff(A_BOLD);

    fv.page = LINES - 4;
    if (regs)
        build(regs, old);
    else
        fv.n = 0;
    if (fv.top > fv.n - fv.page)
        fv.top = fv.n - fv.page;
    if (fv.top < 0)
        fv.top = 0;

    for (int r = 0; r < fv.page && fv.top + r < fv.n; r++) {
        attron(fv.row[fv.top + r].attr);
        mvaddnstr(3 + r, 1, fv.row[fv.top + r].text, COLS - 1);
        attroff(fv.row[fv.top + r].attr);
    }
    if (!regs)
        mvaddstr(4, 1, "(not available: the thread is running)");

    int attr = message[0] ? (int)A_BOLD : (int)A_DIM;
    attron(attr);
    mvaddnstr(LINES - 1, 0,
              message[0] ? message
                         : "arrows scroll  w format  v strings  t thread  "
                           "r snapshot  f back  q quit",
              COLS - 1);
    attroff(attr);
}

int fpview_key(int c)
{
    struct mouse m;
    switch (c) {
    case KEY_MOUSE:
        if (mouse_read(&m) == 0)
            fv.top += m.wheel * WHEEL_STEP;
        break;
    case KEY_UP: case 'k': fv.top--; break;
    case KEY_DOWN: case 'j': fv.top++; break;
    case KEY_PPAGE: fv.top -= fv.page; break;
    case KEY_NPAGE: fv.top += fv.page; break;
    case KEY_HOME: fv.top = 0; break;
    case KEY_END: fv.top = MAX_ROWS; break; /* clamped when drawn */
    case 'w': fv.format = (fv.format + 1) % F_COUNT; break;
    case 'f': case 'b': case 27: return 1;
    case 'v': case 'V': case 'd': case 'T': case '!': case 'P': case 'F': case 'G': case 'C': case 'q': case 'c': case 'p': case 's': case 't': case 'r': case '?':
        return -1;
    }
    if (fv.top < 0)
        fv.top = 0;
    return 0;
}
