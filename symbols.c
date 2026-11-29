/* symbols.c - names for addresses, from the ELF images the target has mapped.
 *
 * Symbol tables are not loaded into memory, so they are read from the files
 * (via /proc/PID/root), after checking that the file's headers still match what
 * is mapped. The vDSO has no file and is parsed straight from memory. All of
 * this is untrusted input. */
#define _GNU_SOURCE
#include "symbols.h"

#include <elf.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_SECTION ((uint64_t)256 << 20)

struct sym {
    uint64_t addr, size;
    const char *name;
    int global;
    int guessed; /* no size recorded: this one is an upper bound */
};

struct reloc {
    uint64_t slot;
    const char *name;
};

struct module {
    char path[256];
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
};

static struct module **mods;
static size_t nmods, capmods;
static int stale = 1;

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
            snprintf(found->path, sizeof found->path, "%s", map->name);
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

static void add_symbol(struct module *m, uint64_t addr, uint64_t size,
                       const char *name, int global, int guessed)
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
    m->syms[m->nsyms++] = (struct sym){ addr, size, name, global, guessed };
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
    m->relocs[m->nrelocs++] = (struct reloc){ slot, name };
}

/* Symbols of one table, plus the GOT relocations that refer to it. */
static void load_table(struct module *m, const struct source *s,
                       const Elf64_Shdr *sh, size_t nsh, size_t index,
                       uint64_t bias)
{
    const Elf64_Shdr *st = &sh[index];
    if (st->sh_link >= nsh || m->nstrtabs == 4)
        return;
    uint64_t strsize = sh[st->sh_link].sh_size;
    char *str = source_load(s, sh[st->sh_link].sh_offset, strsize);
    Elf64_Sym *syms = source_load(s, st->sh_offset, st->sh_size);
    size_t count = st->sh_size / sizeof *syms;
    if (!str || !syms) {
        free(str);
        free(syms);
        return;
    }
    m->strtabs[m->nstrtabs++] = str; /* names point into it */

    for (size_t i = 0; i < nsh; i++) {
        if (sh[i].sh_type != SHT_RELA || sh[i].sh_link != index)
            continue;
        Elf64_Rela *rela = source_load(s, sh[i].sh_offset, sh[i].sh_size);
        for (size_t k = 0; rela && k < sh[i].sh_size / sizeof *rela; k++) {
            uint32_t type = ELF64_R_TYPE(rela[k].r_info);
            uint64_t n = ELF64_R_SYM(rela[k].r_info);
            if ((type == R_X86_64_JUMP_SLOT || type == R_X86_64_GLOB_DAT) &&
                n < count && syms[n].st_name && syms[n].st_name < strsize)
                add_reloc(m, bias + rela[k].r_offset, str + syms[n].st_name);
        }
        free(rela);
    }

    for (size_t i = 0; i < count; i++) {
        const Elf64_Sym *y = &syms[i];
        int type = ELF64_ST_TYPE(y->st_info);
        if ((type != STT_FUNC && type != STT_OBJECT &&
             type != STT_GNU_IFUNC) ||
            y->st_shndx == SHN_UNDEF || y->st_shndx == SHN_ABS ||
            !y->st_value || !y->st_name || y->st_name >= strsize)
            continue;
        char *name = str + y->st_name;
        char *version = strchr(name, '@');
        if (version && version != name)
            *version = '\0';
        /* Hand-written assembly often records no size. Assume it runs on,
         * but never past the end of its section. */
        uint64_t size = y->st_size;
        if (!size && y->st_shndx < nsh) {
            uint64_t end = sh[y->st_shndx].sh_addr + sh[y->st_shndx].sh_size;
            if (end > y->st_value)
                size = end - y->st_value < 4096 ? end - y->st_value : 4096;
        }
        add_symbol(m, bias + y->st_value, size, name,
                   ELF64_ST_BIND(y->st_info) != STB_LOCAL, !y->st_size);
    }
    free(syms);
}

/* the preferred name of an address sorts first */
static int by_addr(const void *a, const void *b)
{
    const struct sym *x = a, *y = b;
    if (x->addr != y->addr)
        return x->addr < y->addr ? -1 : 1;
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
    char full[600];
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

static void load_module(struct target *t, struct module *m)
{
    struct source mem = { -1, t, m->base };
    Elf64_Ehdr mapped;
    if (source_read(&mem, 0, &mapped, sizeof mapped) != 0)
        return; /* unreadable just now: try again later */
    m->loaded = 1;
    if (memcmp(mapped.e_ident, ELFMAG, SELFMAG))
        return;

    struct source src = mem;
    int vdso = !strcmp(m->path, "[vdso]");
    if (!vdso && (src.fd = open_image(t, m->path)) < 0)
        return;

    Elf64_Ehdr eh;
    Elf64_Phdr *ph = NULL, *check = NULL;
    Elf64_Shdr *sh = NULL;
    if (source_read(&src, 0, &eh, sizeof eh) != 0 ||
        memcmp(&eh, &mapped, sizeof eh) || /* replaced on disk? */
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_X86_64 ||
        eh.e_phentsize != sizeof *ph || !eh.e_phnum || eh.e_phnum > 512)
        goto done;
    ph = source_load(&src, eh.e_phoff, (uint64_t)eh.e_phnum * sizeof *ph);
    check = source_load(&mem, eh.e_phoff, (uint64_t)eh.e_phnum * sizeof *ph);
    if (!ph || !check || memcmp(ph, check, eh.e_phnum * sizeof *ph))
        goto done;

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
    if (!first)
        goto done;
    uint64_t bias =
        m->base - ((first->p_vaddr - first->p_offset) & ~(uint64_t)0xfff);
    m->lo = m->base;
    m->hi = bias + top;
    for (int i = 0; i < eh.e_phnum; i++)
        if (ph[i].p_type == PT_GNU_EH_FRAME)
            m->eh_frame_hdr = bias + ph[i].p_vaddr;

    if (eh.e_shentsize != sizeof *sh || !eh.e_shnum || eh.e_shnum > 4096)
        goto done;
    sh = source_load(&src, eh.e_shoff, (uint64_t)eh.e_shnum * sizeof *sh);
    for (size_t i = 0; sh && i < eh.e_shnum; i++)
        if (sh[i].sh_type == SHT_SYMTAB || sh[i].sh_type == SHT_DYNSYM)
            load_table(m, &src, sh, eh.e_shnum, i, bias);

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

done:
    free(ph);
    free(check);
    free(sh);
    if (src.fd >= 0)
        close(src.fd);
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
        const struct sym *s = &m->syms[lo - 1];
        uint64_t off = addr - s->addr;
        if (off < s->size && (!s->guessed || !back)) {
            *hit = (struct symhit){ s->name, base_name(m->path), s->addr,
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
        for (size_t k = 0; k < m->nsyms; k++)
            if (!strcmp(m->syms[k].name, name)) {
                *addr = m->syms[k].addr;
                return 0;
            }
    }
    return -1;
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
