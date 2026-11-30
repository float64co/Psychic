/* symbols.c - names for addresses, from the ELF images the target has mapped.
 *
 * Imports and exports come from the dynamic tables in memory, found through the
 * program headers as the loader finds them. The fuller .symtab is not loaded,
 * so it is read from the file (via /proc/PID/root) once the file's headers are
 * seen to match what is mapped; the file's section headers are also checked for
 * lies. All of this is untrusted input. */
#define _GNU_SOURCE
#include "symbols.h"
#include "lines.h"

#include <elf.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_SECTION ((uint64_t)256 << 20)
#define MAX_RETAINED ((uint64_t)1 << 30) /* symbols and names, all modules */
#define PATH_SIZE 4200

/* from the C++ runtime */
extern char *__cxa_demangle(const char *name, char *out, size_t *len,
                            int *status);

struct sym {
    uint64_t addr, size;
    const char *name;
    int global;
    int guessed; /* no size recorded: this one is an upper bound */
    int dynamic; /* from the table the loader uses */
    int code;    /* a function */
    char *pretty; /* demangled form, once asked for */
};

struct reloc {
    uint64_t slot;
    const char *name;
};

struct module {
    const char *path;   /* the mapping's name */
    uint64_t held;      /* this module's share of retained */
    uint64_t base;      /* where file offset 0 is mapped */
    uint64_t lo, hi;    /* address range of the loaded image */
    int loaded, seen;
    uint64_t eh_frame_hdr;
    struct sym *syms;
    size_t nsyms, capsyms;
    struct reloc *relocs;
    size_t nrelocs, caprelocs;
    char *strtabs[4];
    int nstrtabs;
    char finding[128]; /* first way the section headers lie */
    int nfindings;
    uint64_t bias;
    char *dwarf_path;  /* the file holding line numbers, if any */
    struct linetable *lines;
    int lines_tried;
};

static struct module **mods;
static size_t nmods, capmods;
static int stale = 1;
static uint64_t retained;

/* where an ELF image is read from: a file, or the target's memory */
struct source {
    int fd;
    struct target *t;
    uint64_t base;
};

static int source_read(const struct source *s, uint64_t off, void *buf,
                       size_t len)
{
    if (s->fd >= 0)
        return pread(s->fd, buf, len, (off_t)off) == (ssize_t)len ? 0 : -1;

    uint8_t ok[4096];
    for (size_t done = 0, n; done < len; done += n) {
        n = len - done < sizeof ok ? len - done : sizeof ok;
        target_read(s->t, s->base + off + done, (uint8_t *)buf + done, ok, n);
        if (memchr(ok, 0, n))
            return -1;
    }
    return 0;
}

/* a copy of a whole section or table, with a spare NUL at the end */
static void *source_load(const struct source *s, uint64_t off, uint64_t len)
{
    if (!len || len > MAX_SECTION)
        return NULL;
    char *p = malloc(len + 1);
    if (p && source_read(s, off, p, len) != 0) {
        free(p);
        return NULL;
    }
    if (p)
        p[len] = '\0';
    return p;
}

static const char *base_name(const char *path)
{
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static void module_clear(struct module *m)
{
    for (size_t i = 0; i < m->nsyms; i++)
        if (m->syms[i].pretty != m->syms[i].name)
            free(m->syms[i].pretty);
    retained -= m->held;
    free(m->dwarf_path);
    lines_free(m->lines);
    free(m->syms);
    free(m->relocs);
    for (int i = 0; i < m->nstrtabs; i++)
        free(m->strtabs[i]);
    free(m);
}

void sym_free(void)
{
    for (size_t i = 0; i < nmods; i++)
        module_clear(mods[i]);
    free(mods);
    mods = NULL;
    nmods = capmods = 0;
    stale = 1;
}

void sym_maps_changed(void)
{
    stale = 1;
}

/* Rebuild the module list, keeping what is already loaded. */
static void sync_modules(struct target *t)
{
    if (!stale)
        return;
    stale = 0;
    for (size_t i = 0; i < nmods; i++)
        mods[i]->seen = 0;

    for (size_t i = 0; i < t->nmaps; i++) {
        const struct mapping *map = &t->maps[i];
        if (map->offset != 0 ||
            (map->name[0] != '/' && strcmp(map->name, "[vdso]")))
            continue;
        struct module *found = NULL;
        for (size_t k = 0; k < nmods && !found; k++)
            if (mods[k]->base == map->start &&
                !strcmp(mods[k]->path, map->name))
                found = mods[k];
        if (!found) {
            if (nmods == capmods) {
                size_t cap = capmods ? capmods * 2 : 32;
                struct module **p = realloc(mods, cap * sizeof *p);
                if (!p)
                    break;
                mods = p;
                capmods = cap;
            }
            if (!(found = calloc(1, sizeof *found)))
                break;
            found->path = map->name;
            found->base = map->start;
            mods[nmods++] = found;
        }
        found->seen = 1;
        if (!found->loaded) { /* provisional range until the headers are read */
            found->lo = map->start;
            found->hi = map->end;
            for (size_t k = i + 1; k < t->nmaps; k++)
                if (!strcmp(t->maps[k].name, map->name))
                    found->hi = t->maps[k].end;
        }
    }

    size_t kept = 0;
    for (size_t i = 0; i < nmods; i++) {
        if (mods[i]->seen)
            mods[kept++] = mods[i];
        else
            module_clear(mods[i]);
    }
    nmods = kept;
}

/* Counts size more bytes against the total; returns 0 if there is no room. */
static int retain(struct module *m, uint64_t size)
{
    if (size > MAX_RETAINED - retained)
        return 0;
    retained += size;
    m->held += size;
    return 1;
}

/* Takes ownership of a string table that names will point into. */
static int keep_strings(struct module *m, char *str, uint64_t size)
{
    if (m->nstrtabs == 4 || !retain(m, size)) {
        free(str);
        return 0;
    }
    m->strtabs[m->nstrtabs++] = str;
    return 1;
}

static void add_symbol(struct module *m, uint64_t addr, uint64_t size,
                       const char *name, int global, int guessed, int dynamic,
                       int code)
{
    if (m->nsyms == m->capsyms) {
        size_t cap = m->capsyms ? m->capsyms * 2 : 256;
        struct sym *p =
            cap <= 4u << 20 ? realloc(m->syms, cap * sizeof *p) : NULL;
        if (!p)
            return;
        m->syms = p;
        m->capsyms = cap;
    }
    if (!retain(m, sizeof *m->syms))
        return;
    m->syms[m->nsyms++] = (struct sym){ addr, size, name, global, guessed,
                                        dynamic, code, NULL };
}

static void add_reloc(struct module *m, uint64_t slot, const char *name)
{
    if (m->nrelocs == m->caprelocs) {
        size_t cap = m->caprelocs ? m->caprelocs * 2 : 128;
        struct reloc *p =
            cap <= 1u << 20 ? realloc(m->relocs, cap * sizeof *p) : NULL;
        if (!p)
            return;
        m->relocs = p;
        m->caprelocs = cap;
    }
    if (!retain(m, sizeof *m->relocs))
        return;
    m->relocs[m->nrelocs++] = (struct reloc){ slot, name };
}

/* The PT_LOAD segment containing [addr, addr+size), as linked, or NULL. */
static const Elf64_Phdr *segment_of(const Elf64_Phdr *ph, int nph,
                                    uint64_t addr, uint64_t size,
                                    int in_file)
{
    for (int i = 0; i < nph; i++) {
        uint64_t len = in_file ? ph[i].p_filesz : ph[i].p_memsz;
        if (ph[i].p_type == PT_LOAD && addr >= ph[i].p_vaddr &&
            addr - ph[i].p_vaddr < len &&
            size <= len - (addr - ph[i].p_vaddr))
            return &ph[i];
    }
    return NULL;
}

/* what the dynamic loader itself uses, as addresses in the target */
struct dynamic {
    uint64_t symtab, strtab, strsz, jmprel, pltrelsz, rela, relasz;
    uint64_t hash, gnu_hash;
};

static void read_dynamic(const struct source *mem, const struct module *m,
                         const Elf64_Phdr *ph, int nph, uint64_t bias,
                         struct dynamic *d)
{
    memset(d, 0, sizeof *d);
    for (int i = 0; i < nph; i++) {
        if (ph[i].p_type != PT_DYNAMIC || ph[i].p_memsz > 1 << 16)
            continue;
        uint64_t off = bias + ph[i].p_vaddr - mem->base;
        for (size_t k = 0; k < ph[i].p_memsz / sizeof(Elf64_Dyn); k++) {
            Elf64_Dyn e;
            if (source_read(mem, off + k * sizeof e, &e, sizeof e) != 0 ||
                e.d_tag == DT_NULL)
                break;
            uint64_t v = e.d_un.d_val, *address = NULL;
            switch (e.d_tag) {
            case DT_SYMTAB: address = &d->symtab; break;
            case DT_STRTAB: address = &d->strtab; break;
            case DT_JMPREL: address = &d->jmprel; break;
            case DT_RELA: address = &d->rela; break;
            case DT_HASH: address = &d->hash; break;
            case DT_GNU_HASH: address = &d->gnu_hash; break;
            case DT_STRSZ: d->strsz = v; break;
            case DT_PLTRELSZ: d->pltrelsz = v; break;
            case DT_RELASZ: d->relasz = v; break;
            }
            /* the loader relocates these in place for some objects only */
            if (address) {
                if (v < m->lo)
                    v += bias;
                *address = v >= m->lo && v < m->hi ? v : 0;
            }
        }
    }
}

#define MAX_DYNSYMS (1u << 20)

/* the dynamic symbol table has no recorded length: ask its hash table */
static size_t count_dynsyms(const struct source *mem, const struct dynamic *d)
{
    uint32_t head[4];
    if (d->hash &&
        source_read(mem, d->hash - mem->base, head, 8) == 0)
        return head[1] < MAX_DYNSYMS ? head[1] : 0;
    if (!d->gnu_hash ||
        source_read(mem, d->gnu_hash - mem->base, head, sizeof head) != 0)
        return 0;

    uint32_t nbuckets = head[0], first = head[1], last = 0;
    uint64_t buckets = d->gnu_hash - mem->base + 16 + (uint64_t)head[2] * 8;
    if (nbuckets > MAX_DYNSYMS || first > MAX_DYNSYMS)
        return 0;
    uint32_t *b = source_load(mem, buckets, (uint64_t)nbuckets * 4);
    for (uint32_t i = 0; b && i < nbuckets; i++)
        if (b[i] > last)
            last = b[i];
    free(b);
    if (last < first || last >= MAX_DYNSYMS)
        return first;
    /* walk the last chain to its end marker */
    uint64_t chain = buckets + (uint64_t)nbuckets * 4;
    for (uint32_t v = 0; last < MAX_DYNSYMS; last++)
        if (source_read(mem, chain + (uint64_t)(last - first) * 4, &v, 4) != 0
            || v & 1)
            break;
    return last + 1;
}

static void add_elf_symbol(struct module *m, const Elf64_Phdr *ph, int nph,
                           uint64_t bias, const Elf64_Sym *y, char *str,
                           uint64_t strsize, uint64_t section_end, int dynamic)
{
    int type = ELF64_ST_TYPE(y->st_info);
    if ((type != STT_FUNC && type != STT_OBJECT && type != STT_GNU_IFUNC) ||
        y->st_shndx == SHN_UNDEF || y->st_shndx == SHN_ABS || !y->st_value ||
        !y->st_name || y->st_name >= strsize)
        return;
    const Elf64_Phdr *seg = segment_of(ph, nph, y->st_value, 1, 0);
    if (!seg)
        return; /* names something that is never loaded */

    char *name = str + y->st_name;
    char *version = strchr(name, '@');
    if (version && version != name)
        *version = '\0';

    /* Hand-written assembly often records no size. Assume it runs on, but
     * never past the end of its segment (or section, if that is nearer). */
    uint64_t size = y->st_size;
    if (!size) {
        uint64_t end = seg->p_vaddr + seg->p_memsz;
        if (section_end > y->st_value && section_end < end)
            end = section_end;
        size = end - y->st_value < 4096 ? end - y->st_value : 4096;
    }
    add_symbol(m, bias + y->st_value, size, name,
               ELF64_ST_BIND(y->st_info) != STB_LOCAL, !y->st_size, dynamic,
               type != STT_OBJECT);
}

/* Imports and exports, found the way the dynamic loader finds them. Section
 * headers are not consulted, so they cannot misdirect this. */
static void load_dynamic(struct module *m, const struct source *mem,
                         const Elf64_Phdr *ph, int nph, uint64_t bias,
                         const struct dynamic *d)
{
    if (!d->symtab || !d->strtab)
        return;
    char *str = source_load(mem, d->strtab - mem->base, d->strsz);
    if (!str || !keep_strings(m, str, d->strsz))
        return;

    struct {
        uint64_t addr, size;
    } tables[2] = { { d->jmprel, d->pltrelsz }, { d->rela, d->relasz } };
    Elf64_Rela *rela[2] = { NULL, NULL };
    size_t nrela[2] = { 0, 0 };
    size_t count = count_dynsyms(mem, d);
    for (int t = 0; t < 2; t++) {
        if (!tables[t].addr)
            continue;
        rela[t] = source_load(mem, tables[t].addr - mem->base, tables[t].size);
        nrela[t] = rela[t] ? tables[t].size / sizeof(Elf64_Rela) : 0;
        /* imports are not necessarily covered by the hash table */
        for (size_t k = 0; k < nrela[t]; k++) {
            uint64_t n = ELF64_R_SYM(rela[t][k].r_info);
            if (n < MAX_DYNSYMS && n >= count)
                count = n + 1;
        }
    }

    Elf64_Sym *syms =
        source_load(mem, d->symtab - mem->base, count * sizeof *syms);
    for (size_t i = 0; syms && i < count; i++)
        add_elf_symbol(m, ph, nph, bias, &syms[i], str, d->strsz, 0, 1);
    for (int t = 0; t < 2; t++) {
        for (size_t k = 0; syms && k < nrela[t]; k++) {
            uint32_t type = ELF64_R_TYPE(rela[t][k].r_info);
            uint64_t n = ELF64_R_SYM(rela[t][k].r_info);
            if ((type == R_X86_64_JUMP_SLOT || type == R_X86_64_GLOB_DAT) &&
                n < count && syms[n].st_name && syms[n].st_name < d->strsz)
                add_reloc(m, bias + rela[t][k].r_offset,
                          str + syms[n].st_name);
        }
        free(rela[t]);
    }
    free(syms);
}

/* .symtab is never loaded, so it can only be taken on trust. */
static void load_symtab(struct module *m, const struct source *file,
                        const Elf64_Shdr *sh, size_t nsh, size_t index,
                        const Elf64_Phdr *ph, int nph, uint64_t bias)
{
    const Elf64_Shdr *st = &sh[index];
    if (st->sh_link >= nsh)
        return;
    uint64_t strsize = sh[st->sh_link].sh_size;
    char *str = source_load(file, sh[st->sh_link].sh_offset, strsize);
    Elf64_Sym *syms = source_load(file, st->sh_offset, st->sh_size);
    if (!str || !syms) {
        free(str);
        free(syms);
        return;
    }
    if (!keep_strings(m, str, strsize)) {
        free(syms);
        return;
    }
    for (size_t i = 0; i < st->sh_size / sizeof *syms; i++) {
        uint16_t x = syms[i].st_shndx;
        uint64_t end = x < nsh ? sh[x].sh_addr + sh[x].sh_size : 0;
        add_elf_symbol(m, ph, nph, bias, &syms[i], str, strsize, end, 0);
    }
    free(syms);
}

/* keeps the first problem found and counts the rest */
static void report(struct module *m, const char *section, const char *what)
{
    if (m->nfindings++)
        return;
    snprintf(m->finding, sizeof m->finding, "%.40s %s", section, what);
    for (char *c = m->finding; *c; c++)
        if (*c < 0x20 || *c > 0x7e)
            *c = '?'; /* the name comes from the file */
}

/* Section headers are what static tools believe; the loader ignores them.
 * Look for any that disagree with what actually gets loaded. */
static void check_sections(struct module *m, const struct source *file,
                           const Elf64_Ehdr *eh, const Elf64_Shdr *sh,
                           const Elf64_Phdr *ph, uint64_t bias,
                           const struct dynamic *d)
{
    char *names = NULL;
    uint64_t names_len = 0;
    if (eh->e_shstrndx < eh->e_shnum) {
        names_len = sh[eh->e_shstrndx].sh_size;
        names = source_load(file, sh[eh->e_shstrndx].sh_offset, names_len);
    }

    int rela_sections = 0, jmprel_seen = 0, rela_seen = 0;
    for (size_t i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *s = &sh[i];
        if (!(s->sh_flags & SHF_ALLOC) || !s->sh_size)
            continue;
        const char *name = names && s->sh_name < names_len && names[s->sh_name]
                               ? names + s->sh_name : "(unnamed section)";
        if (s->sh_type != SHT_NOBITS) { /* NOBITS has no bytes to lie about */
            const Elf64_Phdr *seg =
                segment_of(ph, eh->e_phnum, s->sh_addr, s->sh_size, 1);
            if (!seg || s->sh_offset - seg->p_offset !=
                            s->sh_addr - seg->p_vaddr)
                report(m, name, "header points away from the loaded bytes");
        }
        /* consistent with a segment, yet not what the loader will read */
        uint64_t at = bias + s->sh_addr;
        if (s->sh_type == SHT_DYNSYM) {
            if (d->symtab && at != d->symtab)
                report(m, name, "is not the symbol table the loader uses");
            if (d->strtab && s->sh_link < eh->e_shnum &&
                bias + sh[s->sh_link].sh_addr != d->strtab)
                report(m, name, "uses other strings than the loader");
        }
        if (s->sh_type == SHT_RELA) {
            rela_sections = 1;
            jmprel_seen |= at == d->jmprel;
            rela_seen |= at == d->rela;
        }
    }
    if (rela_sections && d->jmprel && d->pltrelsz && !jmprel_seen)
        report(m, ".rela.plt", "is not where the loader reads relocations");
    if (rela_sections && d->rela && d->relasz && !rela_seen)
        report(m, ".rela.dyn", "is not where the loader reads relocations");
    free(names);
}

/* an address has one name: the loader's own beats the unverifiable one */
static int by_addr(const void *a, const void *b)
{
    const struct sym *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
    if (x->dynamic != y->dynamic)
        return y->dynamic - x->dynamic;
    if (x->global != y->global)
        return y->global - x->global;
    int u = (x->name[0] == '_') - (y->name[0] == '_');
    return u ? u : strcmp(x->name, y->name);
}

static int by_slot(const void *a, const void *b)
{
    uint64_t x = ((const struct reloc *)a)->slot;
    uint64_t y = ((const struct reloc *)b)->slot;
    return (x > y) - (x < y);
}

static int open_image(const struct target *t, const char *path)
{
    char full[PATH_SIZE];
    size_t len = strlen(path);
    if (len > 10 && !strcmp(path + len - 10, " (deleted)"))
        /* only the executable can still be reached; headers are checked */
        snprintf(full, sizeof full, "/proc/%d/exe", (int)t->pid);
    else
        snprintf(full, sizeof full, "/proc/%d/root%s", (int)t->pid, path);

    int fd = open(full, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* the GNU build ID as hex, from the notes in memory */
static void build_id(const struct source *mem, const Elf64_Phdr *ph, int nph,
                     uint64_t bias, char *out, size_t len)
{
    out[0] = '\0';
    for (int i = 0; i < nph; i++) {
        if (ph[i].p_type != PT_NOTE || ph[i].p_filesz > 4096)
            continue;
        unsigned char *p = source_load(mem, bias + ph[i].p_vaddr - mem->base,
                                       ph[i].p_filesz);
        for (size_t at = 0; p && at + 12 <= ph[i].p_filesz;) {
            Elf64_Nhdr n;
            memcpy(&n, p + at, sizeof n);
            size_t name = at + 12, desc = name + ((n.n_namesz + 3) & ~3u);
            if (n.n_namesz > 4096 || n.n_descsz > 4096 ||
                desc + n.n_descsz > ph[i].p_filesz)
                break;
            if (n.n_type == NT_GNU_BUILD_ID && n.n_namesz == 4 &&
                !memcmp(p + name, "GNU", 4) && n.n_descsz * 2 < len) {
                for (unsigned k = 0; k < n.n_descsz; k++)
                    snprintf(out + 2 * k, 3, "%02x", p[desc + k]);
                free(p);
                return;
            }
            at = desc + ((n.n_descsz + 3) & ~3u);
        }
        free(p);
    }
}

/* Opens /usr/lib/debug/.build-id/xx/rest.debug, as the target sees it or
 * failing that as we do. The ID names the exact build. */
static int open_debug(const struct target *t, const char *id, char *path,
                      size_t len)
{
    if (strlen(id) < 4)
        return -1;
    for (int host = 0; host < 2; host++) {
        char root[32] = "";
        if (!host)
            snprintf(root, sizeof root, "/proc/%d/root", (int)t->pid);
        snprintf(path, len, "%s/usr/lib/debug/.build-id/%.2s/%s.debug", root,
                 id, id + 2);
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        struct stat st;
        if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
            return fd;
        if (fd >= 0)
            close(fd);
    }
    return -1;
}

static int has_section(const struct source *file, const Elf64_Ehdr *eh,
                       const Elf64_Shdr *sh, const char *want)
{
    if (eh->e_shstrndx >= eh->e_shnum)
        return 0;
    uint64_t len = sh[eh->e_shstrndx].sh_size;
    char *names = source_load(file, sh[eh->e_shstrndx].sh_offset, len);
    int found = 0;
    for (int i = 0; names && i < eh->e_shnum && !found; i++)
        found = sh[i].sh_name < len && sh[i].sh_type != SHT_NOBITS &&
                !strcmp(names + sh[i].sh_name, want);
    free(names);
    return found;
}

/* a stripped file's full symbols and line numbers may be kept alongside */
static void load_debug_file(struct target *t, struct module *m,
                            const char *id, const Elf64_Phdr *ph, int nph,
                            uint64_t bias)
{
    char path[512];
    struct source file = { -1, t, 0 };
    if ((file.fd = open_debug(t, id, path, sizeof path)) < 0)
        return;
    Elf64_Ehdr eh;
    Elf64_Shdr *sh = NULL;
    if (source_read(&file, 0, &eh, sizeof eh) == 0 &&
        !memcmp(eh.e_ident, ELFMAG, SELFMAG) &&
        eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_shentsize == sizeof *sh &&
        eh.e_shnum && eh.e_shnum <= 4096 &&
        (sh = source_load(&file, eh.e_shoff,
                          (uint64_t)eh.e_shnum * sizeof *sh))) {
        for (size_t i = 0; i < eh.e_shnum; i++)
            if (sh[i].sh_type == SHT_SYMTAB)
                load_symtab(m, &file, sh, eh.e_shnum, i, ph, nph, bias);
        if (!m->dwarf_path && has_section(&file, &eh, sh, ".debug_line"))
            m->dwarf_path = strdup(path);
    }
    free(sh);
    close(file.fd);
}

/* .symtab and the section checks, which need the section header table */
static void load_sections(struct target *t, struct module *m,
                          const struct source *mem, const Elf64_Ehdr *mapped,
                          const Elf64_Phdr *ph, uint64_t bias,
                          const struct dynamic *d)
{
    struct source file = *mem; /* the vDSO is its own file */
    if (strcmp(m->path, "[vdso]") && (file.fd = open_image(t, m->path)) < 0)
        return;

    Elf64_Ehdr eh;
    Elf64_Phdr *disk = NULL;
    Elf64_Shdr *sh = NULL;
    size_t phsize = (size_t)mapped->e_phnum * sizeof *disk;
    if (source_read(&file, 0, &eh, sizeof eh) != 0 ||
        memcmp(&eh, mapped, sizeof eh) || /* replaced on disk? */
        !(disk = source_load(&file, eh.e_phoff, phsize)) ||
        memcmp(disk, ph, phsize) || eh.e_shentsize != sizeof *sh ||
        !eh.e_shnum || eh.e_shnum > 4096 ||
        !(sh = source_load(&file, eh.e_shoff,
                           (uint64_t)eh.e_shnum * sizeof *sh)))
        goto done;

    check_sections(m, &file, &eh, sh, ph, bias, d);
    if (file.fd >= 0 && has_section(&file, &eh, sh, ".debug_line")) {
        char full[PATH_SIZE];
        snprintf(full, sizeof full, "/proc/%d/root%s", (int)t->pid, m->path);
        m->dwarf_path = strdup(full);
    }
    for (size_t i = 0; i < eh.e_shnum; i++)
        if (sh[i].sh_type == SHT_SYMTAB)
            load_symtab(m, &file, sh, eh.e_shnum, i, ph, eh.e_phnum, bias);

done:
    free(disk);
    free(sh);
    if (file.fd >= 0)
        close(file.fd);
}

static void load_module(struct target *t, struct module *m)
{
    struct source mem = { -1, t, m->base };
    Elf64_Ehdr eh;
    if (source_read(&mem, 0, &eh, sizeof eh) != 0)
        return; /* unreadable just now: try again later */
    m->loaded = 1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_X86_64 ||
        eh.e_phentsize != sizeof(Elf64_Phdr) || !eh.e_phnum ||
        eh.e_phnum > 512)
        return;
    Elf64_Phdr *ph =
        source_load(&mem, eh.e_phoff, (uint64_t)eh.e_phnum * sizeof *ph);
    if (!ph)
        return;

    const Elf64_Phdr *first = NULL;
    uint64_t top = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD)
            continue;
        if (!first || ph[i].p_offset < first->p_offset)
            first = &ph[i];
        if (ph[i].p_vaddr + ph[i].p_memsz > top)
            top = ph[i].p_vaddr + ph[i].p_memsz;
    }
    if (first) {
        uint64_t bias =
            m->base - ((first->p_vaddr - first->p_offset) & ~(uint64_t)0xfff);
        m->lo = m->base;
        m->hi = bias + top;
        for (int i = 0; i < eh.e_phnum; i++)
            if (ph[i].p_type == PT_GNU_EH_FRAME)
                m->eh_frame_hdr = bias + ph[i].p_vaddr;

        struct dynamic d;
        read_dynamic(&mem, m, ph, eh.e_phnum, bias, &d);
        load_dynamic(m, &mem, ph, eh.e_phnum, bias, &d);
        load_sections(t, m, &mem, &eh, ph, bias, &d);
        m->bias = bias;
        char id[128];
        build_id(&mem, ph, eh.e_phnum, bias, id, sizeof id);
        load_debug_file(t, m, id, ph, eh.e_phnum, bias);
    }
    free(ph);

    if (m->nsyms) {
        qsort(m->syms, m->nsyms, sizeof *m->syms, by_addr);
        size_t n = 1;
        for (size_t i = 1; i < m->nsyms; i++)
            if (m->syms[i].addr != m->syms[n - 1].addr)
                m->syms[n++] = m->syms[i];
        m->nsyms = n;
    }
    if (m->nrelocs)
        qsort(m->relocs, m->nrelocs, sizeof *m->relocs, by_slot);
}

int sym_check(struct target *t, char *out, size_t len)
{
    int flagged = 0;
    size_t used = 0;
    out[0] = '\0';
    sync_modules(t);
    for (size_t i = 0; i < nmods; i++) {
        struct module *m = mods[i];
        if (!m->loaded)
            load_module(t, m);
        if (!m->nfindings)
            continue;
        flagged++;
        if (used < len)
            used += snprintf(out + used, len - used,
                             m->nfindings > 1 ? "%s: %s (+%d more)\n"
                                              : "%s: %s\n",
                             base_name(m->path), m->finding,
                             m->nfindings - 1);
    }
    return flagged;
}

static struct module *module_at(struct target *t, uint64_t addr)
{
    sync_modules(t);
    for (size_t i = 0; i < nmods; i++) {
        struct module *m = mods[i];
        if (addr < m->base)
            continue;
        if (!m->loaded && addr < m->hi)
            load_module(t, m);
        if (addr >= m->lo && addr < m->hi)
            return m;
    }
    return NULL;
}

/* the name to show: demangled, without the parameter list */
static const char *pretty_name(struct sym *s)
{
    if (s->pretty)
        return s->pretty;
    s->pretty = (char *)s->name;
    if (s->name[0] != '_' || s->name[1] != 'Z' || strlen(s->name) > 1024)
        return s->pretty;
    int status;
    char *d = __cxa_demangle(s->name, NULL, NULL, &status);
    if (!d || status)
        return s->pretty;
    char *close = strrchr(d, ')');
    if (close && (!close[1] || !strcmp(close + 1, " const"))) {
        int depth = 0;
        for (char *c = close; c > d; c--) {
            depth += (*c == ')') - (*c == '(');
            if (!depth) {
                *c = '\0';
                break;
            }
        }
    }
    return s->pretty = d;
}

int sym_lookup(struct target *t, uint64_t addr, struct symhit *hit)
{
    struct module *m = module_at(t, addr);
    if (!m)
        return -1;

    size_t lo = 0, hi = m->nsyms;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (m->syms[mid].addr <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    /* look back a little: a small symbol may sit inside a larger one */
    for (int back = 0; lo > 0 && back < 8; lo--, back++) {
        struct sym *s = &m->syms[lo - 1];
        uint64_t off = addr - s->addr;
        if (off < s->size && (!s->guessed || !back)) {
            *hit = (struct symhit){ pretty_name(s), base_name(m->path), s->addr,
                                    s->guessed ? 0 : s->size, off };
            return 0;
        }
    }
    return -1;
}

int sym_find(struct target *t, const char *name, uint64_t *addr)
{
    sync_modules(t);
    for (size_t i = 0; i < nmods; i++) {
        struct module *m = mods[i];
        if (!m->loaded)
            load_module(t, m);
        int qualified = strstr(name, "::") != NULL;
        for (size_t k = 0; k < m->nsyms; k++)
            if (!strcmp(m->syms[k].name, name) ||
                (qualified && !strcmp(pretty_name(&m->syms[k]), name))) {
                *addr = m->syms[k].addr;
                return 0;
            }
    }
    return -1;
}

int sym_source(struct target *t, uint64_t addr, const char **file,
               unsigned *line)
{
    struct module *m = module_at(t, addr);
    if (!m || !m->dwarf_path)
        return -1;
    if (!m->lines_tried) {
        m->lines_tried = 1;
        int fd = open(m->dwarf_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        struct stat st;
        if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
            m->lines = lines_load(fd);
        if (fd >= 0)
            close(fd);
    }
    return m->lines ? lines_lookup(m->lines, addr - m->bias, file, line) : -1;
}

static int looks_like_source(const char *file)
{
    static const char *const kinds[] = { ".c", ".h", ".cc", ".cpp", ".cxx",
                                         ".hpp", ".rs", ".go", ".s", ".S" };
    const char *dot = strrchr(file, '.');
    for (size_t i = 0; dot && i < sizeof kinds / sizeof kinds[0]; i++)
        if (!strcmp(dot, kinds[i]))
            return 1;
    return 0;
}

/* the target's effective user and group */
static int target_ids(pid_t pid, uid_t *uid, gid_t *gid)
{
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    int found = 0;
    unsigned id;
    while (f && fgets(line, sizeof line, f)) {
        if (sscanf(line, "Uid: %*u %u", &id) == 1) {
            *uid = id;
            found |= 1;
        } else if (sscanf(line, "Gid: %*u %u", &id) == 1) {
            *gid = id;
            found |= 2;
        }
    }
    if (f)
        fclose(f);
    return found == 3 ? 0 : -1;
}

/* Opens a file with no more access than the target itself has. The path comes
 * from the target's binary and may lead through symlinks anywhere, so when we
 * are root we become its user for the open. */
static int open_as_target(const struct target *t, const char *path)
{
    uid_t uid = 0;
    gid_t gid = 0, my_gid = getegid(), groups[256];
    if (target_ids(t->pid, &uid, &gid) != 0)
        return -1;
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (geteuid() != 0 || uid == 0)
        return open(path, flags);

    int ngroups = getgroups(256, groups);
    if (ngroups < 0)
        return -1;
    int fd = -1;
    if (setgroups(0, NULL) == 0 && setegid(gid) == 0 && seteuid(uid) == 0)
        fd = open(path, flags);
    /* carrying on with the wrong identity is not an option */
    if (seteuid(0) != 0 || setegid(my_gid) != 0 ||
        setgroups((size_t)ngroups, groups) != 0)
        abort();
    return fd;
}

int sym_source_text(struct target *t, const char *file, unsigned line,
                    char *out, size_t len)
{
    /* The name comes from the binary: only open what looks like source. */
    if (!looks_like_source(file) || file[0] != '/' || !line)
        return -1;

    static char cached[PATH_SIZE];
    static char *text;
    static size_t size;
    char full[PATH_SIZE];
    snprintf(full, sizeof full, "/proc/%d/root%s", (int)t->pid, file);
    if (strcmp(full, cached)) {
        snprintf(cached, sizeof cached, "%s", full);
        free(text);
        text = NULL;
        size = 0;
        int fd = open_as_target(t, full);
        struct stat st;
        /* what was opened must look like source too, not just the link */
        char link[64], real[PATH_SIZE];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t n = fd >= 0 ? readlink(link, real, sizeof real - 1) : -1;
        if (n > 0)
            real[n] = '\0';
        if (n > 0 && looks_like_source(real) && fstat(fd, &st) == 0 &&
            S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size < 8 << 20 &&
            (text = malloc(st.st_size))) {
            ssize_t got = read(fd, text, st.st_size);
            size = got > 0 ? (size_t)got : 0;
        }
        if (fd >= 0)
            close(fd);
    }
    size_t at = 0;
    for (unsigned n = 1; at < size && n < line; at++)
        n += text[at] == '\n';
    if (at >= size)
        return -1;
    size_t o = 0;
    for (; at < size && text[at] != '\n' && o + 1 < len; at++) {
        unsigned char c = (unsigned char)text[at];
        out[o++] = c == '\t' ? ' ' : c < 0x20 || c == 0x7f ? '?' : (char)c;
    }
    out[o] = '\0';
    return 0;
}

static int module_by_base(const void *a, const void *b)
{
    uint64_t x = (*(struct module *const *)a)->base;
    uint64_t y = (*(struct module *const *)b)->base;
    return (x > y) - (x < y);
}

void sym_functions(struct target *t, sym_visit fn, void *arg)
{
    sync_modules(t);
    if (nmods)
        qsort(mods, nmods, sizeof *mods, module_by_base);
    for (size_t i = 0; i < nmods; i++) {
        struct module *m = mods[i];
        if (!m->loaded)
            load_module(t, m);
        for (size_t k = 0; k < m->nsyms; k++)
            if (m->syms[k].code)
                fn(m->syms[k].addr, base_name(m->path),
                   pretty_name(&m->syms[k]), arg);
    }
}

const char *sym_got_name(struct target *t, uint64_t slot)
{
    struct module *m = module_at(t, slot);
    if (!m || !m->nrelocs)
        return NULL;
    struct reloc key = { slot, NULL };
    const struct reloc *r =
        bsearch(&key, m->relocs, m->nrelocs, sizeof key, by_slot);
    return r ? r->name : NULL;
}

uint64_t sym_eh_frame_hdr(struct target *t, uint64_t pc)
{
    struct module *m = module_at(t, pc);
    return m ? m->eh_frame_hdr : 0;
}

void sym_describe(struct target *t, uint64_t addr, char *out, size_t len)
{
    out[0] = '\0';
    const struct mapping *map = target_find_map(t, addr);
    if (!map)
        return;

    struct symhit h;
    if (sym_lookup(t, addr, &h) == 0) {
        if (h.offset)
            snprintf(out, len, "%s!%s+0x%" PRIx64, h.module, h.name, h.offset);
        else
            snprintf(out, len, "%s!%s", h.module, h.name);
        return;
    }
    uint64_t off = addr - map->start + (map->name[0] == '/' ? map->offset : 0);
    snprintf(out, len, "%s+0x%" PRIx64,
             map->name[0] ? base_name(map->name) : "[anon]", off);
}
