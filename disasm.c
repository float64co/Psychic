/* disasm.c - x86-64 disassembly of the target's memory, using Capstone. */
#define _GNU_SOURCE
#include "disasm.h"
#include "symbols.h"

#include <capstone/capstone.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INSN 15
#define MAX_BACK (64 * 1024) /* longest function decoded from its start */

static csh handle;
static cs_insn *ci;

static int ready(void)
{
    if (ci)
        return 1;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
        return 0;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    ci = cs_malloc(handle);
    return ci != NULL;
}

void dis_close(void)
{
    if (ci) {
        cs_free(ci, 1);
        cs_close(&handle);
        ci = NULL;
    }
}

/* number of leading readable bytes */
static size_t fetch(struct target *t, uint64_t addr, uint8_t *buf, size_t len)
{
    uint8_t ok[MAX_INSN + 1];
    target_read(t, addr, buf, ok, len);
    size_t n = 0;
    while (n < len && ok[n])
        n++;
    return n;
}

static int read_u64(struct target *t, uint64_t addr, uint64_t *v)
{
    uint8_t b[8];
    if (fetch(t, addr, b, 8) != 8)
        return -1;
    memcpy(v, b, 8);
    return 0;
}

/* Decodes into ci. Returns the length, or 0. */
static int decode(const uint8_t *bytes, size_t len, uint64_t addr)
{
    const uint8_t *p = bytes;
    uint64_t a = addr;
    return ready() && len && cs_disasm_iter(handle, &p, &len, &a, ci)
               ? ci->size : 0;
}

/* If addr is a PLT stub, the GOT slot it jumps through. */
static int plt_slot(struct target *t, uint64_t addr, uint64_t *slot)
{
    /* at most: endbr64, then an (optionally bnd) jmp [rip+d] */
    for (int i = 0; i < 2; i++) {
        uint8_t b[MAX_INSN];
        int n = decode(b, fetch(t, addr, b, sizeof b), addr);
        if (!n)
            return -1;
        if (ci->id == X86_INS_JMP) {
            const cs_x86_op *op = &ci->detail->x86.operands[0];
            if (op->type != X86_OP_MEM || op->mem.base != X86_REG_RIP)
                return -1;
            *slot = addr + n + op->mem.disp;
            return 0;
        }
        if (ci->id != X86_INS_ENDBR64)
            return -1;
        addr += n;
    }
    return -1;
}

/* "name", "name@plt" or "module+0x12" for a code or data address */
static void name_of(struct target *t, uint64_t addr, char *out, size_t len)
{
    struct symhit h;
    uint64_t slot, value;
    if (sym_lookup(t, addr, &h) == 0 && h.size) {
        sym_describe(t, addr, out, len);
        return;
    }
    if (plt_slot(t, addr, &slot) == 0) {
        const char *name = sym_got_name(t, slot);
        if (name) {
            snprintf(out, len, "%s@plt", name);
            return;
        }
        if (read_u64(t, slot, &value) == 0 && sym_lookup(t, value, &h) == 0) {
            snprintf(out, len, "%s@plt", h.name);
            return;
        }
    }
    sym_describe(t, addr, out, len);
}

/* a quoted preview, if addr holds a plausible C string */
static int string_at(struct target *t, uint64_t addr, char *out, size_t len)
{
    uint8_t b[48], ok[sizeof b];
    target_read(t, addr, b, ok, sizeof b);
    size_t n = 0;
    while (n < sizeof b && ok[n] &&
           ((b[n] >= 0x20 && b[n] < 0x7f) || b[n] == '\n' || b[n] == '\t'))
        n++;
    int ended = n < sizeof b && ok[n] && !b[n];
    if (n < 3 || (!ended && n < sizeof b))
        return -1;
    size_t o = 0;
    o += snprintf(out, len, "\"");
    for (size_t i = 0; i < n && o + 6 < len; i++) {
        if (b[i] == '\n' || b[i] == '\t')
            o += snprintf(out + o, len - o, b[i] == '\n' ? "\\n" : "\\t");
        else
            out[o++] = (char)b[i];
    }
    snprintf(out + o, len - o, ended ? "\"" : "\"...");
    return 0;
}

static void describe_data(struct target *t, uint64_t addr, char *out,
                          size_t len)
{
    struct symhit h;
    const struct mapping *m = target_find_map(t, addr);
    /* read-only data is where string literals live */
    if (m && !strchr(m->perms, 'x') && sym_lookup(t, addr, &h) != 0 &&
        string_at(t, addr, out, len) == 0)
        return;
    name_of(t, addr, out, len);
}

void dis_one(struct target *t, uint64_t addr, struct insn *out, int annotate)
{
    memset(out, 0, sizeof *out);
    out->addr = addr;

    uint8_t b[MAX_INSN];
    size_t have = fetch(t, addr, b, sizeof b);
    int n = decode(b, have, addr);
    if (!n) {
        out->len = 1;
        out->bytes[0] = b[0];
        if (have)
            snprintf(out->text, sizeof out->text, ".byte 0x%02x", b[0]);
        else
            strcpy(out->text, "??");
        return;
    }
    out->len = n;
    memcpy(out->bytes, b, n);
    snprintf(out->text, sizeof out->text, "%s%s%s", ci->mnemonic,
             ci->op_str[0] ? " " : "", ci->op_str);
    if (!annotate)
        return;

    /* copy what is needed: name_of() reuses the decoder */
    out->is_jump = cs_insn_group(handle, ci, CS_GRP_JUMP);
    out->is_call = cs_insn_group(handle, ci, CS_GRP_CALL);
    out->is_ret = cs_insn_group(handle, ci, CS_GRP_RET) ||
                  cs_insn_group(handle, ci, CS_GRP_IRET);
    int branch = out->is_jump || out->is_call;
    cs_x86 x = ci->detail->x86;

    for (int i = 0; i < x.op_count; i++) {
        const cs_x86_op *op = &x.operands[i];
        if (op->type == X86_OP_IMM && branch) {
            out->has_target = 1;
            out->target = (uint64_t)op->imm;
        } else if (op->type == X86_OP_MEM && op->mem.base == X86_REG_RIP &&
                   op->mem.index == X86_REG_INVALID) {
            out->has_ref = 1;
            out->ref = addr + n + op->mem.disp;
        } else if (op->type == X86_OP_IMM && (uint64_t)op->imm >= 0x10000 &&
                   target_find_map(t, (uint64_t)op->imm)) {
            out->has_ref = 1; /* absolute addresses in non-PIE code */
            out->ref = (uint64_t)op->imm;
        }
    }

    char what[200] = "";
    if (out->has_target) {
        name_of(t, out->target, what, sizeof what);
        if (what[0])
            snprintf(out->note, sizeof out->note, "%s", what);
    } else if (out->has_ref && branch) { /* call or jmp [rip+d] */
        const char *import = sym_got_name(t, out->ref);
        if (read_u64(t, out->ref, &out->target) == 0 &&
            target_find_map(t, out->target)) {
            out->has_target = 1;
            if (!import)
                name_of(t, out->target, what, sizeof what);
        }
        if (import || what[0])
            snprintf(out->note, sizeof out->note, "-> %s",
                     import ? import : what);
    } else if (out->has_ref) {
        const char *import = sym_got_name(t, out->ref);
        if (import)
            snprintf(out->note, sizeof out->note, "[got] %s", import);
        else if (target_find_map(t, out->ref)) {
            describe_data(t, out->ref, what, sizeof what);
            snprintf(out->note, sizeof out->note, "%s", what);
        }
    }
}

/* Decode forward from start; if that lands exactly on addr, return the start
 * of the count'th instruction before it (or start, if there are fewer). */
static int walk_to(const uint8_t *code, size_t len, uint64_t start,
                   uint64_t addr, int count, uint64_t *result)
{
    uint64_t *ring = malloc(count * sizeof *ring);
    if (!ring)
        return -1;
    uint64_t a = start;
    size_t seen = 0;
    while (a < addr) {
        size_t off = a - start;
        int n = decode(code + off, len - off, a);
        if (!n)
            break;
        ring[seen++ % count] = a;
        a += n;
    }
    int ok = a == addr && seen;
    if (ok)
        *result = seen >= (size_t)count ? ring[seen % count] : start;
    free(ring);
    return ok ? 0 : -1;
}

uint64_t dis_back(struct target *t, uint64_t addr, int count)
{
    if (count <= 0 || !addr)
        return addr;

    /* x86 cannot be decoded backwards. A function symbol gives a sure place
     * to start from; otherwise try nearby offsets until one falls in step. */
    uint64_t from = addr > (uint64_t)count * MAX_INSN + MAX_INSN
                        ? addr - count * MAX_INSN - MAX_INSN : 0;
    struct symhit h;
    int have_sym = sym_lookup(t, addr - 1, &h) == 0 &&
                   addr - h.start <= MAX_BACK;
    if (have_sym)
        from = h.start;

    size_t len = addr - from;
    uint8_t *code = malloc(len), *ok = malloc(len);
    /* If the function's own instruction boundaries miss addr, it is inside
     * an instruction: give no context rather than a made-up listing. */
    uint64_t result = have_sym ? addr : addr - 1;
    if (code && ok) {
        target_read(t, from, code, ok, len);
        size_t first = 0; /* skip anything unreadable */
        for (size_t i = 0; i < len; i++)
            if (!ok[i])
                first = i + 1;
        size_t last = have_sym ? first + 1 : len;
        for (size_t s = first; s < last && s < len; s++)
            if (walk_to(code + s, len - s, from + s, addr, count, &result) == 0)
                break;
    }
    free(code);
    free(ok);
    return result;
}

/* the value of a general register, by Capstone's name for it */
static int register_value(const struct user_regs_struct *u, const char *name,
                          uint64_t *v)
{
    static const struct {
        const char *q, *d, *w, *b;
        size_t off;
    } regs[] = {
#define R(q, d, w, b) { #q, #d, #w, #b, offsetof(struct user_regs_struct, q) }
        R(rax, eax, ax, al), R(rbx, ebx, bx, bl), R(rcx, ecx, cx, cl),
        R(rdx, edx, dx, dl), R(rsi, esi, si, sil), R(rdi, edi, di, dil),
        R(rbp, ebp, bp, bpl), R(rsp, esp, sp, spl), R(r8, r8d, r8w, r8b),
        R(r9, r9d, r9w, r9b), R(r10, r10d, r10w, r10b),
        R(r11, r11d, r11w, r11b), R(r12, r12d, r12w, r12b),
        R(r13, r13d, r13w, r13b), R(r14, r14d, r14w, r14b),
        R(r15, r15d, r15w, r15b),
#undef R
    };
    if (!name)
        return -1;
    for (size_t i = 0; i < sizeof regs / sizeof regs[0]; i++) {
        uint64_t full, mask;
        if (!strcmp(name, regs[i].q))
            mask = ~(uint64_t)0;
        else if (!strcmp(name, regs[i].d))
            mask = 0xffffffff;
        else if (!strcmp(name, regs[i].w))
            mask = 0xffff;
        else if (!strcmp(name, regs[i].b))
            mask = 0xff;
        else
            continue;
        memcpy(&full, (const char *)u + regs[i].off, 8);
        *v = full & mask;
        return 0;
    }
    return -1;
}

/* appends "-> name" or a string preview, if v is an address */
static void explain(struct target *t, uint64_t v, char *out, size_t len)
{
    char what[256] = "";
    size_t used = strlen(out);
    if (!target_find_map(t, v) || used + 4 >= len)
        return;
    if (string_at(t, v, what, sizeof what) != 0)
        name_of(t, v, what, sizeof what);
    if (what[0])
        snprintf(out + used, len - used, " %s", what);
}

__attribute__((format(printf, 3, 4)))
static void append(char *out, size_t len, const char *fmt, ...)
{
    size_t used = strlen(out);
    va_list ap;
    va_start(ap, fmt);
    if (used < len)
        vsnprintf(out + used, len - used, fmt, ap);
    va_end(ap);
}

void dis_live(struct target *t, uint64_t addr,
              const struct user_regs_struct *u, char *out, size_t len)
{
    out[0] = '\0';
    uint8_t b[MAX_INSN];
    int n = decode(b, fetch(t, addr, b, sizeof b), addr);
    if (!n)
        return;
    int call = cs_insn_group(handle, ci, CS_GRP_CALL);
    int is_lea = ci->id == X86_INS_LEA;
    cs_x86 x = ci->detail->x86;

    for (int i = 0; i < x.op_count; i++) {
        const cs_x86_op *op = &x.operands[i];
        uint64_t v;
        if (op->type == X86_OP_REG) {
            const char *name = cs_reg_name(handle, op->reg);
            if (register_value(u, name, &v) != 0)
                continue;
            append(out, len, "%s%s=0x%" PRIx64, out[0] ? "  " : "", name, v);
            explain(t, v, out, len);
        } else if (op->type == X86_OP_MEM) {
            uint64_t ea = (uint64_t)op->mem.disp, part;
            if (op->mem.base == X86_REG_RIP)
                continue; /* the note already names those */
            if (op->mem.base != X86_REG_INVALID) {
                if (register_value(u, cs_reg_name(handle, op->mem.base),
                                   &part) != 0)
                    continue;
                ea += part;
            }
            if (op->mem.index != X86_REG_INVALID) {
                if (register_value(u, cs_reg_name(handle, op->mem.index),
                                   &part) != 0)
                    continue;
                ea += part * op->mem.scale;
            }
            if (op->mem.segment == X86_REG_FS)
                ea += u->fs_base;
            else if (op->mem.segment == X86_REG_GS)
                ea += u->gs_base;
            append(out, len, "%s[0x%" PRIx64 "]", out[0] ? "  " : "", ea);
            if (is_lea) { /* lea computes the address without reading */
                explain(t, ea, out, len);
                continue;
            }
            uint8_t mem[8] = { 0 };
            size_t size = op->size <= 8 ? op->size : 8;
            if (fetch(t, ea, mem, size) == size) {
                memcpy(&v, mem, 8);
                append(out, len, "=0x%" PRIx64, v);
                if (size == 8)
                    explain(t, v, out, len);
            }
        }
    }

    if (call) { /* the first arguments, where they look like something */
        const char *names[] = { "rdi", "rsi", "rdx" };
        uint64_t args[] = { u->rdi, u->rsi, u->rdx };
        append(out, len, "%sargs:", out[0] ? "  " : "");
        for (int i = 0; i < 3; i++) {
            append(out, len, " %s=0x%" PRIx64, names[i], args[i]);
            explain(t, args[i], out, len);
        }
    }
}
