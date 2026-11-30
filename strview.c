/* strview.c - the full-screen strings view. */
#define _GNU_SOURCE
#include "strview.h"
#include "readable.h"
#include "scan.h"
#include "ui.h"

#include <curses.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define DEFAULT_MIN 4
#define REGION_W 16
#define DETAIL_H 6 /* rule, location line, four lines of text */

/* "live" is heap, stack and anonymous: what the program built as it ran */
enum region_filter {
    R_LIVE, R_ALL, R_HEAP, R_STACK, R_ANON, R_FILE, R_CODE, R_COUNT
};
static const char *region_names[] = {
    "live", "all", "heap", "stack", "anonymous", "file data", "code"
};

static struct {
    struct strings s;
    int have, stale;
    uint32_t *shown;       /* indices of the entries passing the filters */
    size_t nshown;
    uint64_t shown_bytes;  /* text size of those entries */
    size_t sel, top;
    int rows;
    int hscroll;
    int min_chars, unique, editing;
    int readable_only, new_only;
    unsigned char *readable; /* per entry */
    unsigned char *fresh;    /* per entry: not in the previous scan, or NULL */
    enum region_filter region;
    char filter[128];
    char note[160];
} sv = { .min_chars = DEFAULT_MIN, .readable_only = 1 };

static const char *text_of(const struct found *f)
{
    return sv.s.arena + f->text;
}

static enum region_filter category(const struct mapping *m)
{
    if (strchr(m->perms, 'x'))
        return R_CODE;
    if (!strcmp(m->name, "[heap]"))
        return R_HEAP;
    if (!strncmp(m->name, "[stack", 6))
        return R_STACK;
    return m->name[0] == '/' ? R_FILE : R_ANON;
}

static int in_region(const struct mapping *m)
{
    if (sv.region == R_ALL)
        return 1;
    enum region_filter c = category(m);
    if (sv.region == R_LIVE)
        return c == R_HEAP || c == R_STACK || c == R_ANON;
    return c == sv.region;
}

static const char *region_label(const struct mapping *m)
{
    if (!m->name[0])
        return "[anon]";
    const char *slash = strrchr(m->name, '/');
    return slash ? slash + 1 : m->name;
}

/* Rebuild the visible list, keeping the selection near the same address. */
static void apply_filters(void)
{
    uint64_t keep = sv.nshown ? sv.s.v[sv.shown[sv.sel]].addr : 0;

    free(sv.shown);
    sv.shown = malloc((sv.s.n ? sv.s.n : 1) * sizeof *sv.shown);
    sv.nshown = sv.sel = 0;
    sv.shown_bytes = 0;
    /* for "unique": which texts are already listed */
    unsigned char *seen = sv.unique ? calloc(sv.s.n ? sv.s.n : 1, 1) : NULL;
    if (!sv.shown) {
        free(seen);
        return;
    }
    for (size_t i = 0; i < sv.s.n; i++) {
        const struct found *f = &sv.s.v[i];
        if ((int)f->chars < sv.min_chars)
            continue;
        if (!in_region(&sv.s.regions[f->region]))
            continue;
        if (sv.readable_only && sv.readable && !sv.readable[i])
            continue;
        if (sv.new_only && !(sv.fresh && sv.fresh[i]))
            continue;
        if (sv.filter[0] && !strcasestr(text_of(f), sv.filter))
            continue;
        if (seen) {
            if (seen[f->group])
                continue;
            seen[f->group] = 1;
        }
        if (f->addr <= keep)
            sv.sel = sv.nshown;
        sv.shown[sv.nshown++] = (uint32_t)i;
        sv.shown_bytes += strlen(text_of(f));
    }
    free(seen);
}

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
        printw("Scanning %" PRIu64 " MB of memory... %d%%  (Esc cancels)",
               total >> 20, percent);
        attroff(A_BOLD);
        refresh();
    }
    return *arg->quit || getch() == 27;
}

/* Per-entry facts, worked out once so that filtering stays quick. */
static void annotate(const struct strings *before)
{
    size_t n = sv.s.n ? sv.s.n : 1;
    free(sv.readable);
    free(sv.fresh);
    sv.fresh = NULL;
    sv.readable = malloc(n);
    for (size_t i = 0; sv.readable && i < sv.s.n; i++)
        sv.readable[i] = (unsigned char)readable_text(text_of(&sv.s.v[i]));

    /* a cancelled scan would make nearly everything look new */
    if (before && !before->truncated && (sv.fresh = malloc(n)) &&
        strings_mark_new(&sv.s, before, sv.fresh) != 0) {
        free(sv.fresh);
        sv.fresh = NULL;
    }
}

static void rescan(struct target *t, const volatile sig_atomic_t *quit)
{
    if (t->want_run) {
        snprintf(sv.note, sizeof sv.note, "pause (p) before scanning");
        return;
    }
    struct progress_arg arg = { quit, -1 };
    sv.nshown = sv.sel = sv.top = 0;
    sv.shown_bytes = 0;
    sv.hscroll = 0;
    sv.note[0] = '\0';
    erase();
    draw_title();
    timeout(0);
    struct strings before = sv.s;
    int had = sv.have;
    memset(&sv.s, 0, sizeof sv.s);
    int rc = strings_scan(&sv.s, t, show_progress, &arg);
    int error = errno;
    timeout(100);

    sv.have = rc == 0;
    sv.stale = 0;
    if (rc != 0)
        snprintf(sv.note, sizeof sv.note, "cannot scan: %s", strerror(error));
    else if (sv.s.truncated)
        snprintf(sv.note, sizeof sv.note,
                 "scan incomplete (cancelled or too large); r rescans");
    annotate(had && rc == 0 ? &before : NULL);
    strings_free(&before);
    apply_filters();
}

void strview_open(struct target *t, const volatile sig_atomic_t *quit)
{
    sv.editing = 0;
    sv.note[0] = '\0';
    if (!sv.have || (sv.stale && !t->want_run))
        rescan(t, quit);
}

void strview_stale(void)
{
    sv.stale = 1;
}

void strview_free(void)
{
    strings_free(&sv.s);
    free(sv.shown);
    free(sv.readable);
    free(sv.fresh);
    sv.shown = NULL;
    sv.readable = sv.fresh = NULL;
    sv.nshown = 0;
    sv.have = 0;
    sv.new_only = 0;
    sv.hscroll = 0;
}

/* Draws text from byte offset *pos, using at most width columns, after
 * skipping the first skip columns. Advances *pos past what was consumed.
 * Occurrences of the search are highlighted over base. */
static void put_text(int y, int x, int width, int skip, const char *text,
                     size_t *pos, int base)
{
    size_t len = strlen(text), flen = strlen(sv.filter);
    int col = 0;
    mbstate_t mb = { 0 };

    /* the match that ends after *pos, which may have started before it */
    const char *match = flen ? strcasestr(text, sv.filter) : NULL;

    while (*pos < len) {
        wchar_t wc;
        size_t n = mbrtowc(&wc, text + *pos, len - *pos, &mb);
        const char *glyph = text + *pos;
        int bytes, w;
        if (n == (size_t)-1 || n == (size_t)-2 || n == 0 ||
            (w = wcwidth(wc)) < 0) {
            /* tab, or something this locale cannot show */
            memset(&mb, 0, sizeof mb);
            n = 1;
            while ((text[*pos + n] & 0xc0) == 0x80)
                n++;
            glyph = text[*pos] == '\t' ? " " : "?";
            bytes = w = 1;
        } else {
            bytes = (int)n;
        }
        if (skip >= w) {
            skip -= w;
        } else {
            if (col + w > width)
                break;
            while (match && (size_t)(match - text) + flen <= *pos)
                match = strcasestr(match + flen, sv.filter);
            int hit = match && (size_t)(match - text) <= *pos;
            /* the selected line stays plain: its bar already marks it */
            attrset(hit && !(base & A_REVERSE)
                        ? (int)(COLOR_PAIR(C_MATCH) | A_BOLD)
                        : base);
            mvaddnstr(y, x + col, glyph, bytes);
            col += w;
        }
        *pos += n;
    }
    attrset(base);
}

/* columns taken by the first bytes of text */
static int columns(const char *text, size_t bytes)
{
    mbstate_t mb = { 0 };
    int col = 0;
    for (size_t i = 0, n; i < bytes && text[i]; i += n) {
        wchar_t wc;
        int w = 1;
        n = mbrtowc(&wc, text + i, bytes - i, &mb);
        if (n == (size_t)-1 || n == (size_t)-2 || n == 0) {
            memset(&mb, 0, sizeof mb);
            n = 1;
            while ((text[i + n] & 0xc0) == 0x80)
                n++;
        } else if (wcwidth(wc) > 0) {
            w = wcwidth(wc);
        }
        col += w;
    }
    return col;
}

/* How far to scroll a row so that its first match is on screen, a third of
 * the way along; the arrow keys then move relative to that. */
static int row_skip(const char *text, int width)
{
    const char *match = sv.filter[0] ? strcasestr(text, sv.filter) : NULL;
    int skip = 0;
    if (match) {
        int at = columns(text, (size_t)(match - text));
        int end = at + columns(match, strlen(sv.filter));
        if (end > width)
            skip = at - width / 3;
    }
    skip += sv.hscroll;
    return skip > 0 ? skip : 0;
}

static void line_at(int y, int attr, const char *s)
{
    attron(attr);
    mvaddnstr(y, 0, s, COLS);
    attroff(attr);
}

static void draw_row(int y, size_t i, int show_region)
{
    const struct found *f = &sv.s.v[sv.shown[i]];
    const struct mapping *m = &sv.s.regions[f->region];
    int selected = i == sv.sel;
    int base = selected ? A_REVERSE : A_NORMAL;

    attron(base);
    mvhline(y, 0, ' ', COLS);
    mvprintw(y, 0, "%012" PRIx64, f->addr);
    attroff(base);

    /* name a region once per group so the eye can find the boundaries */
    if (show_region) {
        attron(base | map_color(m) | A_BOLD);
        mvprintw(y, 14, "%-*.*s", REGION_W, REGION_W, region_label(m));
        attroff(base | map_color(m) | A_BOLD);
    }

    int x = 14 + REGION_W + 1;
    attron(base | A_DIM);
    if (f->enc == ENC_UTF16)
        mvaddstr(y, x, "u16");
    if (sv.unique && f->count > 1)
        mvprintw(y, x + 4, "x%-5u", f->count);
    attroff(base | A_DIM);
    x += sv.unique ? 11 : 4;

    int width = COLS - x - 1;
    int skip = row_skip(text_of(f), width);
    size_t pos = 0;
    attron(base);
    if (skip) { /* say that text is hidden on the left */
        mvaddch(y, x - 1, '<');
    }
    put_text(y, x, width, skip, text_of(f), &pos, base);
    if (text_of(f)[pos])
        mvaddch(y, COLS - 1, '>');
    attrset(A_NORMAL);
}

static void draw_detail(int y)
{
    attron(COLOR_PAIR(C_TITLE) | A_BOLD);
    mvhline(y, 0, ACS_HLINE, COLS);
    mvaddstr(y, 2, " Selected string ");
    attroff(COLOR_PAIR(C_TITLE) | A_BOLD);
    if (!sv.nshown)
        return;

    const struct found *f = &sv.s.v[sv.shown[sv.sel]];
    const struct mapping *m = &sv.s.regions[f->region];
    static const char *enc[] = { "ASCII", "UTF-8", "UTF-16LE" };
    char head[512];
    snprintf(head, sizeof head,
             "0x%" PRIx64 "  %s+0x%" PRIx64 "  %s  %s, %u chars, %u cop%s",
             f->addr, region_label(m),
             f->addr - m->start + (m->name[0] == '/' ? m->offset : 0),
             m->perms, enc[f->enc], f->chars,
             f->count, f->count == 1 ? "y" : "ies");
    line_at(y + 1, A_BOLD, head);

    size_t pos = 0;
    const char *text = text_of(f);
    /* if the match is beyond what fits, start a little before it */
    const char *match = sv.filter[0] ? strcasestr(text, sv.filter) : NULL;
    if (match && columns(text, (size_t)(match - text)) >=
                     (DETAIL_H - 3) * (COLS - 4)) {
        pos = (size_t)(match - text);
        for (int back = 0; pos && back < COLS; back++)
            while (--pos && (text[pos] & 0xc0) == 0x80)
                ;
    }
    for (int r = 2; r < DETAIL_H && text[pos]; r++) {
        put_text(y + r, 0, COLS - 4, 0, text, &pos, A_NORMAL);
        if (r == DETAIL_H - 1 && text[pos])
            mvaddstr(y + r, COLS - 3, "...");
    }
}

/* bytes with an SI prefix: powers of 1000 */
static void format_size(uint64_t bytes, char *out, size_t len)
{
    static const char *unit[] = { "B", "kB", "MB", "GB", "TB" };
    double v = (double)bytes;
    int u = 0;
    /* 999.95 would print as "1000.0" */
    while (v >= 999.95 && u < 4) {
        v /= 1000;
        u++;
    }
    snprintf(out, len, u ? "%.1f %s" : "%.0f %s", v, unit[u]);
}

void strview_draw(const char *message)
{
    /* text size of what is listed and of everything extracted */
    char listed[24], all[24], size[64];
    format_size(sv.shown_bytes, listed, sizeof listed);
    /* each string in the arena is followed by a NUL */
    format_size(sv.s.used - sv.s.n, all, sizeof all);
    snprintf(size, sizeof size, " | %s of %s", listed, all);

    char head[800], counts[256], extra[256];
    snprintf(counts, sizeof counts,
             " Strings %zu of %zu | min %d | region: %s | unique: %s%s%s",
             sv.nshown, sv.s.n, sv.min_chars, region_names[sv.region],
             sv.unique ? "on" : "off",
             sv.readable_only ? " | readable" : " | all text",
             sv.new_only ? " | NEW only" : "");
    /* narrow screen: shorter labels, so the size is not cut short */
    if (strlen(counts) + strlen(size) > (size_t)COLS)
        snprintf(counts, sizeof counts, " Strings %zu of %zu | min %d | %s%s%s%s",
                 sv.nshown, sv.s.n, sv.min_chars, region_names[sv.region],
                 sv.unique ? " | uniq" : "",
                 sv.readable_only ? " | readable" : " | all text",
                 sv.new_only ? " | NEW" : "");
    snprintf(extra, sizeof extra, "%s%s%s%s",
             sv.filter[0] || sv.editing ? " | search: " : "", sv.filter,
             sv.editing ? "_" : "", sv.stale ? " | STALE (r rescans)" : "");
    /* if it cannot all fit, let the size be cut rather than the search */
    int fits = strlen(counts) + strlen(size) + strlen(extra) <= (size_t)COLS;
    snprintf(head, sizeof head, "%s%s%s", counts,
             fits || !extra[0] ? size : extra,
             fits || !extra[0] ? extra : size);
    line_at(2, A_BOLD, head);
    snprintf(head, sizeof head, "%-14s%-*s %s", "ADDRESS", REGION_W, "REGION",
             sv.unique ? "ENC COPIES STRING" : "ENC STRING");
    line_at(3, COLOR_PAIR(C_TITLE) | A_BOLD, head);


    sv.rows = LINES - 4 - DETAIL_H - 1;
    if (sv.sel < sv.top)
        sv.top = sv.sel;
    if (sv.sel >= sv.top + sv.rows)
        sv.top = sv.sel - sv.rows + 1;
    /* never scroll past the end of a list that has lines to spare above */
    if (sv.top + sv.rows > sv.nshown)
        sv.top = sv.nshown > (size_t)sv.rows ? sv.nshown - sv.rows : 0;

    for (int r = 0; r < sv.rows && sv.top + r < sv.nshown; r++) {
        size_t i = sv.top + r;
        int first = r == 0 || sv.s.v[sv.shown[i]].region !=
                                  sv.s.v[sv.shown[i - 1]].region;
        draw_row(4 + r, i, first);
    }
    if (!sv.nshown) {
        const char *why =
            !sv.have ? "  (no snapshot: r scans)"
            : sv.new_only && !sv.fresh
                ? "  (nothing to compare with yet: r refreshes, n shows all)"
            : sv.new_only
                ? "  (nothing new since the last refresh: n shows all)"
                : "  (nothing matches: m changes region, w shows all text)";
        line_at(5, A_DIM, why);
    }

    draw_detail(LINES - 1 - DETAIL_H);

    const char *msg = sv.note[0] ? sv.note : message;
    if (sv.editing)
        line_at(LINES - 1, A_BOLD, "type to search  Enter keep  Esc clear");
    else if (msg && msg[0])
        line_at(LINES - 1, A_BOLD, msg);
    else if (sv.filter[0])
        line_at(LINES - 1, A_DIM,
                "Esc reset search  / edit  m region  w text  n new  Enter go"
                "  q quit");
    else
        line_at(LINES - 1, A_DIM,
                "/ find  m region  w text  n new  x refs  r refresh  v mem"
                "  P list  ? q");
}

static void move_sel(long delta)
{
    long v = (long)sv.sel + delta;
    if (v >= (long)sv.nshown)
        v = (long)sv.nshown - 1;
    if (v < 0)
        v = 0;
    sv.sel = (size_t)v;
}

/* returns 1 if the key was cursor movement */
static int movement(int c)
{
    switch (c) {
    case KEY_UP: move_sel(-1); break;
    case KEY_DOWN: move_sel(1); break;
    case KEY_PPAGE: move_sel(-sv.rows); break;
    case KEY_NPAGE: move_sel(sv.rows); break;
    case KEY_HOME: sv.sel = 0; break;
    case KEY_END: sv.sel = sv.nshown ? sv.nshown - 1 : 0; break;
    case KEY_LEFT:
        if (sv.filter[0] ? sv.hscroll > -SCAN_MAX_BYTES : sv.hscroll >= 8)
            sv.hscroll -= 8;
        else
            sv.hscroll = 0;
        break;
    case KEY_RIGHT:
        if (sv.hscroll < SCAN_MAX_BYTES)
            sv.hscroll += 8;
        break;
    default: return 0;
    }
    return 1;
}

/* Show the whole list again, with the selected string in mid-screen so that
 * its neighbors on both sides are visible. */
static void clear_search(void)
{
    sv.filter[0] = '\0';
    sv.hscroll = 0;
    apply_filters();

    size_t half = (size_t)sv.rows / 2;
    sv.top = sv.sel > half ? sv.sel - half : 0;
    /* but do not leave blank rows at the end of the list */
    if (sv.nshown > (size_t)sv.rows && sv.top > sv.nshown - sv.rows)
        sv.top = sv.nshown - sv.rows;
}

static void mouse_list(void)
{
    struct mouse m;
    if (mouse_read(&m) != 0)
        return;
    if (m.wheel) {
        long top = (long)sv.top, sel = (long)sv.sel;
        wheel_scroll(m.wheel * WHEEL_STEP, (long)sv.nshown, sv.rows, &top,
                     &sel);
        sv.top = (size_t)top;
        sv.sel = (size_t)sel;
    } else if (m.y >= 4 && m.y < 4 + sv.rows) { /* the rows of strview_draw */
        size_t i = sv.top + (size_t)(m.y - 4);
        if (i < sv.nshown)
            sv.sel = i;
    }
}

static void edit_search(int c)
{
    size_t n = strlen(sv.filter);
    if (c == '\n' || c == '\r' || c == KEY_ENTER) {
        sv.editing = 0;
        return;
    }
    if (c == 27) {
        sv.editing = 0;
        clear_search();
        return;
    } else if (c == KEY_BACKSPACE || c == 127 || c == 8) {
        /* remove a whole UTF-8 character */
        while (n && (sv.filter[--n] & 0xc0) == 0x80)
            ;
        sv.filter[n] = '\0';
    } else if (c >= 32 && c < 256 && c != 127 && n < sizeof sv.filter - 1) {
        sv.filter[n] = (char)c;
        sv.filter[n + 1] = '\0';
    } else {
        return;
    }
    apply_filters();
}

enum strview_result strview_key(int c, uint64_t *addr, uint64_t *len)
{
    sv.note[0] = '\0';
    if (c == KEY_RESIZE || movement(c))
        return SV_HANDLED;
    if (c == KEY_MOUSE) {
        mouse_list();
        return SV_HANDLED;
    }
    if (sv.editing) {
        edit_search(c);
        return SV_HANDLED;
    }

    switch (c) {
    case 'k': move_sel(-1); break;
    case 'j': move_sel(1); break;
    case 'h': movement(KEY_LEFT); break;
    case 'l': movement(KEY_RIGHT); break;
    case '/':
        sv.editing = 1;
        sv.hscroll = 0;
        break;
    case 'w':
        sv.readable_only = !sv.readable_only;
        apply_filters();
        break;
    case 'n':
        sv.new_only = !sv.new_only;
        apply_filters();
        break;
    case 'm':
        sv.region = (sv.region + 1) % R_COUNT;
        apply_filters();
        break;
    case 'u':
        sv.unique = !sv.unique;
        apply_filters();
        break;
    case '+': case '=':
        if (sv.min_chars < 64)
            sv.min_chars++;
        apply_filters();
        break;
    case '-':
        if (sv.min_chars > SCAN_MIN_CHARS)
            sv.min_chars--;
        apply_filters();
        break;
    case '\n': case '\r': case KEY_ENTER:
        if (!sv.nshown)
            break;
        *addr = sv.s.v[sv.shown[sv.sel]].addr;
        return SV_JUMP;
    case 'x': {
        if (!sv.nshown)
            break;
        const struct found *f = &sv.s.v[sv.shown[sv.sel]];
        *addr = f->addr;
        *len = strlen(text_of(f)) * (f->enc == ENC_UTF16 ? 2 : 1);
        return SV_XREF;
    }
    case 27:
        if (sv.filter[0]) { /* first Esc clears the search */
            clear_search();
            break;
        }
        return SV_CLOSE;
    case 'v': case 'V': case 'b':
        return SV_CLOSE;
    case 'q': case 'c': case 'p': case 'r': case 'd': case 'T': case '?': case '!': case 'P': case 'F':
    case 'G': case 'C':
        return SV_UNHANDLED;
    }
    return SV_HANDLED;
}
