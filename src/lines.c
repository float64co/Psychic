/* lines.c - source line numbers from DWARF .debug_line (versions 2 to 5).
 *
 * Only the line programs are read, which need nothing else from the debug
 * information. The input is untrusted: every read is bounds-checked. */
#define _GNU_SOURCE
#include "lines.h"

#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#define MAX_SECTION ((uint64_t)256 << 20)
#define MAX_ROWS (4u << 20)
#define MAX_FILES (1u << 18)

struct row {
    uint64_t addr;
    uint32_t file;
    uint32_t line; /* 0 marks the end of a sequence */
};

struct linetable {
    struct row *rows;
    size_t n, cap;
    char **files;
    size_t nfiles, capfiles;
};

struct blob {
    uint8_t *p;
    uint64_t len;
};

struct cur {
    const uint8_t *p, *end;
    int bad;
};

static uint64_t take(struct cur *c, int n)
{
    uint64_t v = 0;
    if (c->bad || c->end - c->p < n) {
        c->bad = 1;
        return 0;
    }
    memcpy(&v, c->p, n);
    c->p += n;
    return v;
}

static uint64_t uleb(struct cur *c)
{
    uint64_t v = 0, b;
    int shift = 0;
    do {
        b = take(c, 1);
        if (shift < 64)
            v |= (b & 0x7f) << shift;
        shift += 7;
    } while (b & 0x80 && !c->bad);
    return v;
}

static int64_t sleb(struct cur *c)
{
    uint64_t v = 0, b;
    int shift = 0;
    do {
        b = take(c, 1);
        if (shift < 64)
            v |= (b & 0x7f) << shift;
        shift += 7;
    } while (b & 0x80 && !c->bad);
    if (shift < 64 && b & 0x40)
        v |= ~(uint64_t)0 << shift;
    return (int64_t)v;
}

static const char *string(struct cur *c)
{
    const char *s = (const char *)c->p;
    const uint8_t *nul = c->bad ? NULL : memchr(c->p, 0, c->end - c->p);
    if (!nul) {
        c->bad = 1;
        return "";
    }
    c->p = nul + 1;
    return s;
}

static void skip(struct cur *c, uint64_t n)
{
    if (n > (uint64_t)(c->end - c->p))
        c->bad = 1;
    else
        c->p += n;
}

/* A section's contents, decompressed if need be, with a spare NUL. */
static struct blob load_section(int fd, const Elf64_Shdr *sh)
{
    struct blob b = { NULL, 0 };
    if (sh->sh_type == SHT_NOBITS || !sh->sh_size || sh->sh_size > MAX_SECTION)
        return b;
    uint8_t *raw = malloc(sh->sh_size + 1);
    if (!raw || pread(fd, raw, sh->sh_size, (off_t)sh->sh_offset) !=
                    (ssize_t)sh->sh_size) {
        free(raw);
        return b;
    }
    if (!(sh->sh_flags & SHF_COMPRESSED)) {
        raw[sh->sh_size] = 0;
        return (struct blob){ raw, sh->sh_size };
    }

    Elf64_Chdr ch;
    if (sh->sh_size > sizeof ch) {
        memcpy(&ch, raw, sizeof ch);
        if (ch.ch_type == ELFCOMPRESS_ZLIB && ch.ch_size &&
            ch.ch_size <= MAX_SECTION && (b.p = malloc(ch.ch_size + 1))) {
            uLongf out = ch.ch_size;
            if (uncompress(b.p, &out, raw + sizeof ch,
                           sh->sh_size - sizeof ch) == Z_OK &&
                out == ch.ch_size) {
                b.len = ch.ch_size;
                b.p[b.len] = 0;
            } else {
                free(b.p);
                b.p = NULL;
            }
        }
    }
    free(raw);
    return b;
}

static uint32_t add_file(struct linetable *t, const char *dir,
                         const char *name)
{
    if (t->nfiles == t->capfiles) {
        size_t cap = t->capfiles ? t->capfiles * 2 : 64;
        char **p = cap <= MAX_FILES ? realloc(t->files, cap * sizeof *p) : NULL;
        if (!p)
            return 0;
        t->files = p;
        t->capfiles = cap;
    }
    char path[1024];
    if (name[0] == '/' || !dir || !dir[0])
        snprintf(path, sizeof path, "%s", name);
    else
        snprintf(path, sizeof path, "%s/%s", dir, name);
    for (char *c = path; *c; c++)
        if ((unsigned char)*c < 0x20 || *c == 0x7f)
            *c = '?';
    if (!(t->files[t->nfiles] = strdup(path)))
        return 0;
    return (uint32_t)t->nfiles++;
}

static void add_row(struct linetable *t, uint64_t addr, uint32_t file,
                    uint32_t line)
{
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2 : 1024;
        struct row *p =
            cap <= MAX_ROWS ? realloc(t->rows, cap * sizeof *p) : NULL;
        if (!p)
            return;
        t->rows = p;
        t->cap = cap;
    }
    t->rows[t->n++] = (struct row){ addr, file, line };
}

/* one entry of a version 5 directory or file table */
static void entry(struct cur *c, const uint8_t *format, int nformat,
                  int offset_size, const struct blob *line_str,
                  const struct blob *str, const char **path, uint64_t *dir)
{
    struct cur f = { format, c->p, 0 };
    f.end = format + 64;
    for (int i = 0; i < nformat && !c->bad; i++) {
        uint64_t content = uleb(&f), form = uleb(&f), value = 0;
        const char *s = NULL;
        switch (form) {
        case 0x08: s = string(c); break;
        case 0x0e: case 0x1f: {
            const struct blob *b = form == 0x1f ? line_str : str;
            uint64_t off = take(c, offset_size);
            s = off < b->len ? (const char *)b->p + off : "?";
            break;
        }
        case 0x0b: value = take(c, 1); break;
        case 0x05: value = take(c, 2); break;
        case 0x06: value = take(c, 4); break;
        case 0x07: value = take(c, 8); break;
        case 0x1e: skip(c, 16); break;
        case 0x0f: value = uleb(c); break;
        case 0x09: skip(c, uleb(c)); break;
        default: c->bad = 1;
        }
        if (content == 1 && s)
            *path = s;
        else if (content == 2)
            *dir = value;
    }
}

#define MAX_DIRS 4096

/* One compilation unit's line program. */
static void parse_unit(struct linetable *t, struct cur c, int offset_size,
                       const struct blob *line_str, const struct blob *str)
{
    unsigned version = (unsigned)take(&c, 2);
    if (version < 2 || version > 5)
        return;
    if (version >= 5)
        skip(&c, 2); /* address and segment selector sizes */
    uint64_t header_len = take(&c, offset_size);
    if (c.bad || header_len > (uint64_t)(c.end - c.p))
        return;
    const uint8_t *program = c.p + header_len;

    unsigned min_inst = (unsigned)take(&c, 1);
    if (version >= 4)
        skip(&c, 1); /* maximum operations per instruction */
    skip(&c, 1);     /* default is_stmt */
    int line_base = (int8_t)take(&c, 1);
    unsigned line_range = (unsigned)take(&c, 1);
    unsigned opcode_base = (unsigned)take(&c, 1);
    if (c.bad || !line_range || !opcode_base)
        return;
    const uint8_t *lengths = c.p;
    skip(&c, opcode_base - 1);

    static const char *dirs[MAX_DIRS];
    static uint32_t files[MAX_DIRS]; /* unit's file number to table index */
    size_t ndirs = 0, nfiles = 0;

    if (version < 5) {
        dirs[ndirs++] = ""; /* the compilation directory, not known here */
        while (!c.bad && c.p < c.end && *c.p) {
            const char *d = string(&c);
            if (ndirs < MAX_DIRS)
                dirs[ndirs++] = d;
        }
        skip(&c, 1);
        files[nfiles++] = 0; /* numbering starts at 1 */
        while (!c.bad && c.p < c.end && *c.p) {
            const char *name = string(&c);
            uint64_t d = uleb(&c);
            uleb(&c);
            uleb(&c);
            if (nfiles < MAX_DIRS)
                files[nfiles++] = add_file(t, d < ndirs ? dirs[d] : "", name);
        }
    } else {
        for (int pass = 0; pass < 2 && !c.bad; pass++) {
            int nformat = (int)take(&c, 1);
            uint8_t format[64] = { 0 };
            size_t used = 0;
            for (int i = 0; i < nformat * 2 && used + 10 < sizeof format; i++) {
                uint64_t v = uleb(&c);
                do {
                    format[used++] = (v & 0x7f) | (v > 0x7f ? 0x80 : 0);
                    v >>= 7;
                } while (v);
            }
            uint64_t count = uleb(&c);
            for (uint64_t i = 0; i < count && !c.bad && i < MAX_DIRS; i++) {
                const char *path = "?";
                uint64_t d = 0;
                const uint8_t *before = c.p;
                entry(&c, format, nformat, offset_size, line_str, str, &path,
                      &d);
                if (c.p == before) /* a count of entries made of nothing */
                    c.bad = 1;
                if (c.bad)
                    break;
                if (!pass)
                    dirs[ndirs++] = path;
                else
                    files[nfiles++] =
                        add_file(t, d < ndirs ? dirs[d] : "", path);
            }
        }
    }
    if (c.bad || program > c.end)
        return;
    c.p = program;

    uint64_t addr = 0, file = 1;
    uint64_t line = 1; /* unsigned: hostile advances must not overflow */
    size_t start = t->n;
    while (c.p < c.end && !c.bad) {
        unsigned op = (unsigned)take(&c, 1);
        int emit = 0;
        if (op >= opcode_base) {
            unsigned adjusted = op - opcode_base;
            addr += (uint64_t)(adjusted / line_range) * min_inst;
            line += (uint64_t)(int64_t)(line_base +
                                        (int)(adjusted % line_range));
            emit = 1;
        } else if (op == 0) {
            uint64_t len = uleb(&c);
            if (!len || len > (uint64_t)(c.end - c.p))
                break;
            const uint8_t *next = c.p + len;
            unsigned sub = (unsigned)take(&c, 1);
            if (sub == 1) { /* end of sequence */
                add_row(t, addr, 0, 0);
                /* code dropped by the linker is left at address zero */
                if (start < t->n && t->rows[start].addr == 0)
                    t->n = start;
                start = t->n;
                addr = 0;
                file = 1;
                line = 1;
            } else if (sub == 2) {
                addr = take(&c, len - 1 > 8 ? 8 : (int)(len - 1));
            }
            c.p = next;
        } else {
            switch (op) {
            case 1: emit = 1; break;
            case 2: addr += uleb(&c) * min_inst; break;
            case 3: line += (uint64_t)sleb(&c); break;
            case 4: file = uleb(&c); break;
            case 8:
                addr += (uint64_t)((255 - opcode_base) / line_range) *
                        min_inst;
                break;
            case 9: addr += take(&c, 2); break;
            default:
                for (int i = 0; i < lengths[op - 1]; i++)
                    uleb(&c);
            }
        }
        if (emit && file < nfiles && line > 0 && line < INT32_MAX)
            add_row(t, addr, files[file], (uint32_t)line);
    }
}

/* where one sequence ends and the next begins, the beginning wins */
static int by_addr(const void *a, const void *b)
{
    const struct row *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    return (x->line != 0) - (y->line != 0);
}

struct linetable *lines_load(int fd)
{
    Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof eh, 0) != sizeof eh ||
        memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_shentsize != sizeof(Elf64_Shdr) || !eh.e_shnum ||
        eh.e_shnum > 4096 || eh.e_shstrndx >= eh.e_shnum)
        return NULL;
    size_t size = (size_t)eh.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr *sh = malloc(size);
    if (!sh || pread(fd, sh, size, (off_t)eh.e_shoff) != (ssize_t)size) {
        free(sh);
        return NULL;
    }
    struct blob names = load_section(fd, &sh[eh.e_shstrndx]);
    struct blob line = { 0 }, line_str = { 0 }, str = { 0 };
    for (int i = 0; names.p && i < eh.e_shnum; i++) {
        if (sh[i].sh_name >= names.len)
            continue;
        const char *n = (const char *)names.p + sh[i].sh_name;
        struct blob *want = !strcmp(n, ".debug_line")       ? &line
                            : !strcmp(n, ".debug_line_str") ? &line_str
                            : !strcmp(n, ".debug_str")      ? &str
                                                            : NULL;
        if (want && !want->p)
            *want = load_section(fd, &sh[i]);
    }

    struct linetable *t = line.p ? calloc(1, sizeof *t) : NULL;
    if (t) {
        add_file(t, "", "?"); /* index 0 */
        struct cur c = { line.p, line.p + line.len, 0 };
        while (c.p < c.end && !c.bad) {
            uint64_t len = take(&c, 4);
            int offset_size = 4;
            if (len == 0xffffffff) {
                len = take(&c, 8);
                offset_size = 8;
            }
            if (c.bad || !len || len > (uint64_t)(c.end - c.p))
                break;
            parse_unit(t, (struct cur){ c.p, c.p + len, 0 }, offset_size,
                       &line_str, &str);
            c.p += len;
        }
        if (t->n)
            qsort(t->rows, t->n, sizeof *t->rows, by_addr);
        else {
            lines_free(t);
            t = NULL;
        }
    }
    free(sh);
    free(names.p);
    free(line.p);
    free(line_str.p);
    free(str.p);
    return t;
}

int lines_lookup(const struct linetable *t, uint64_t addr, const char **file,
                 unsigned *line)
{
    size_t lo = 0, hi = t->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->rows[mid].addr <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (!lo || !t->rows[lo - 1].line || t->rows[lo - 1].file >= t->nfiles)
        return -1;
    *file = t->files[t->rows[lo - 1].file];
    *line = t->rows[lo - 1].line;
    return 0;
}

void lines_free(struct linetable *t)
{
    if (!t)
        return;
    for (size_t i = 0; i < t->nfiles; i++)
        free(t->files[i]);
    free(t->files);
    free(t->rows);
    free(t);
}
