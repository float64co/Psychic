/* unwind.c - reconstruct a thread's call stack.
 *
 * Uses the DWARF call frame information in .eh_frame, which is loaded into the
 * process and so is read from the target's memory, working equally on a
 * snapshot. Code without it (JIT output, some assembly) falls back to
 * following rbp. Everything read here is untrusted. */
#define _GNU_SOURCE
#include "unwind.h"
#include "symbols.h"

#include <string.h>

#define NREG 17        /* rax..r15 and the return address, DWARF numbering */
#define REG_RBP 6
#define REG_RSP 7
#define REG_RA 16
#define MAX_ENTRY 4096 /* longest CIE or FDE handled */

/* a bounded cursor over bytes copied from the target */
struct cursor {
    const uint8_t *p, *end;
    uint64_t addr; /* target address of p */
    int bad;
};

static int read_mem(struct target *t, uint64_t addr, void *buf, size_t len)
{
    uint8_t ok[256];
    for (size_t done = 0, n; done < len; done += n) {
        n = len - done < sizeof ok ? len - done : sizeof ok;
        target_read(t, addr + done, (uint8_t *)buf + done, ok, n);
        if (memchr(ok, 0, n))
            return -1;
    }
    return 0;
}

static uint64_t take(struct cursor *c, int n)
{
    uint64_t v = 0;
    if (c->bad || c->end - c->p < n) {
        c->bad = 1;
        return 0;
    }
    memcpy(&v, c->p, n);
    c->p += n;
    c->addr += n;
    return v;
}

static uint64_t uleb(struct cursor *c)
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

static int64_t sleb(struct cursor *c)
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

static void skip(struct cursor *c, uint64_t n)
{
    if (n > (uint64_t)(c->end - c->p)) {
        c->bad = 1;
        return;
    }
    c->p += n;
    c->addr += n;
}

/* a DWARF "encoded pointer" */
static uint64_t pointer(struct target *t, struct cursor *c, int enc,
                        uint64_t datarel)
{
    uint64_t at = c->addr, v;
    switch (enc & 0x0f) {
    case 0x00: case 0x04: case 0x0c: v = take(c, 8); break;
    case 0x01: v = uleb(c); break;
    case 0x02: v = take(c, 2); break;
    case 0x03: v = take(c, 4); break;
    case 0x09: v = (uint64_t)sleb(c); break;
    case 0x0a: v = (uint64_t)(int64_t)(int16_t)take(c, 2); break;
    case 0x0b: v = (uint64_t)(int64_t)(int32_t)take(c, 4); break;
    default: c->bad = 1; return 0;
    }
    switch (enc & 0x70) {
    case 0x00: break;
    case 0x10: v += at; break;
    case 0x30: v += datarel; break;
    default: c->bad = 1; return 0;
    }
    if (enc & 0x80 && read_mem(t, v, &v, 8) != 0)
        c->bad = 1;
    return v;
}

/* Copies one CIE or FDE, leaving c positioned after the length field. */
static int load_entry(struct target *t, uint64_t addr, uint8_t *buf,
                      struct cursor *c)
{
    uint32_t len;
    if (read_mem(t, addr, &len, 4) != 0 || len < 4 || len > MAX_ENTRY ||
        read_mem(t, addr + 4, buf, len) != 0)
        return -1;
    *c = (struct cursor){ buf, buf + len, addr + 4, 0 };
    return 0;
}

enum { R_SAME, R_UNDEFINED, R_OFFSET, R_VAL_OFFSET, R_REGISTER, R_EXPR,
       R_VAL_EXPR };

struct rule {
    int how;
    int64_t value;      /* offset or register */
    const uint8_t *expr;
    size_t expr_len;
};

struct row {
    struct rule reg[NREG];
    int cfa_reg;
    int64_t cfa_off;
    const uint8_t *cfa_expr;
    size_t cfa_expr_len;
};

struct cie {
    uint64_t code_align;
    int64_t data_align;
    int ra_reg, fde_enc, has_z, signal;
};

struct fde {
    uint8_t cie_buf[MAX_ENTRY], fde_buf[MAX_ENTRY];
    struct cie cie;
    struct cursor initial, program;
    uint64_t start, range;
};

/* Binary search .eh_frame_hdr, then parse the FDE and its CIE. */
static int find_fde(struct target *t, uint64_t pc, struct fde *f)
{
    uint64_t hdr = sym_eh_frame_hdr(t, pc);
    uint8_t head[32];
    if (!hdr || read_mem(t, hdr, head, sizeof head) != 0 || head[0] != 1)
        return -1;
    struct cursor c = { head + 4, head + sizeof head, hdr + 4, 0 };
    pointer(t, &c, head[1], hdr); /* eh_frame pointer */
    uint64_t count = pointer(t, &c, head[2], hdr);
    if (c.bad || head[3] != 0x3b || !count || count > 1u << 24)
        return -1; /* only the usual datarel|sdata4 table */

    uint64_t table = c.addr, lo = 0, hi = count;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        int32_t loc;
        if (read_mem(t, table + mid * 8, &loc, 4) != 0)
            return -1;
        if (hdr + (int64_t)loc <= pc)
            lo = mid + 1;
        else
            hi = mid;
    }
    int32_t at;
    if (!lo || read_mem(t, table + (lo - 1) * 8 + 4, &at, 4) != 0)
        return -1;

    struct cursor d;
    if (load_entry(t, hdr + (int64_t)at, f->fde_buf, &d) != 0)
        return -1;
    uint64_t id_at = d.addr;
    uint32_t cie_offset = (uint32_t)take(&d, 4);
    if (!cie_offset ||
        load_entry(t, id_at - cie_offset, f->cie_buf, &c) != 0 ||
        take(&c, 4) != 0)
        return -1;

    struct cie *cie = &f->cie;
    memset(cie, 0, sizeof *cie);
    int version = (int)take(&c, 1);
    char aug[8] = "";
    for (size_t i = 0; i < sizeof aug; i++) {
        aug[i] = (char)take(&c, 1);
        if (!aug[i])
            break;
    }
    if (aug[sizeof aug - 1] || (version != 1 && version != 3))
        return -1;
    cie->code_align = uleb(&c);
    cie->data_align = sleb(&c);
    cie->ra_reg = version == 1 ? (int)take(&c, 1) : (int)uleb(&c);
    if (aug[0] == 'z') {
        cie->has_z = 1;
        uint64_t n = uleb(&c);
        struct cursor a = c;
        skip(&c, n);
        for (const char *s = aug + 1; *s && !c.bad; s++) {
            if (*s == 'R')
                cie->fde_enc = (int)take(&a, 1);
            else if (*s == 'L')
                take(&a, 1);
            else if (*s == 'P') {
                int enc = (int)take(&a, 1);
                pointer(t, &a, enc & 0x7f, 0);
            } else if (*s == 'S')
                cie->signal = 1;
        }
    } else if (aug[0]) {
        return -1;
    }
    if (c.bad || cie->ra_reg != REG_RA)
        return -1;
    f->initial = c;

    f->start = pointer(t, &d, cie->fde_enc, hdr);
    f->range = pointer(t, &d, cie->fde_enc & 0x0f, 0);
    if (cie->has_z) {
        uint64_t n = uleb(&d);
        skip(&d, n);
    }
    if (d.bad || pc < f->start || pc - f->start >= f->range)
        return -1;
    f->program = d;
    return 0;
}

/* a factored offset; wraps, so that no input can overflow */
static int64_t factored(uint64_t value, int64_t factor)
{
    return (int64_t)(value * (uint64_t)factor);
}

/* Runs CFA instructions until the row for pc is complete. */
static int run(struct target *t, const struct fde *f, struct cursor c,
               uint64_t loc, uint64_t pc, struct row *row,
               const struct row *initial)
{
    struct row saved[8];
    int depth = 0;
    const struct cie *cie = &f->cie;

    while (c.p < c.end && !c.bad && loc <= pc) {
        int op = (int)take(&c, 1);
        uint64_t reg = op & 0x3f, n;
        struct rule r = { 0 };

        switch (op >> 6) {
        case 1: loc += reg * cie->code_align; continue;
        case 2:
            r.how = R_OFFSET;
            r.value = factored(uleb(&c), cie->data_align);
            goto set;
        case 3:
            if (reg < NREG && initial)
                row->reg[reg] = initial->reg[reg];
            continue;
        }

        switch (op) {
        case 0x00: continue; /* nop */
        case 0x01: loc = pointer(t, &c, cie->fde_enc, 0); continue;
        case 0x02: loc += take(&c, 1) * cie->code_align; continue;
        case 0x03: loc += take(&c, 2) * cie->code_align; continue;
        case 0x04: loc += take(&c, 4) * cie->code_align; continue;
        case 0x05: case 0x11: case 0x14: case 0x15:
            reg = uleb(&c);
            r.how = op >= 0x14 ? R_VAL_OFFSET : R_OFFSET;
            r.value = factored(op == 0x05 || op == 0x14 ? uleb(&c)
                                                        : (uint64_t)sleb(&c),
                               cie->data_align);
            goto set;
        case 0x06:
            reg = uleb(&c);
            if (reg < NREG && initial)
                row->reg[reg] = initial->reg[reg];
            continue;
        case 0x07: reg = uleb(&c); r.how = R_UNDEFINED; goto set;
        case 0x08: reg = uleb(&c); r.how = R_SAME; goto set;
        case 0x09:
            reg = uleb(&c);
            r.how = R_REGISTER;
            r.value = (int64_t)uleb(&c);
            goto set;
        case 0x0a:
            if (depth == 8)
                return -1;
            saved[depth++] = *row;
            continue;
        case 0x0b:
            if (!depth)
                return -1;
            *row = saved[--depth];
            continue;
        case 0x0c: case 0x12:
            row->cfa_reg = (int)uleb(&c);
            row->cfa_off = op == 0x0c
                               ? (int64_t)uleb(&c)
                               : factored((uint64_t)sleb(&c), cie->data_align);
            row->cfa_expr = NULL;
            continue;
        case 0x0d: row->cfa_reg = (int)uleb(&c); continue;
        case 0x0e: row->cfa_off = (int64_t)uleb(&c); continue;
        case 0x13:
            row->cfa_off = factored((uint64_t)sleb(&c), cie->data_align);
            continue;
        case 0x0f:
            n = uleb(&c);
            row->cfa_expr = c.p;
            row->cfa_expr_len = n;
            skip(&c, n);
            continue;
        case 0x10: case 0x16:
            reg = uleb(&c);
            n = uleb(&c);
            r.how = op == 0x10 ? R_EXPR : R_VAL_EXPR;
            r.expr = c.p;
            r.expr_len = n;
            skip(&c, n);
            goto set;
        case 0x2e: uleb(&c); continue; /* GNU_args_size */
        default: return -1;
        }
set:
        if (reg < NREG)
            row->reg[reg] = r;
    }
    return c.bad ? -1 : 0;
}

/* The few DWARF expression operators that PLT and signal frames use. */
static int evaluate(struct target *t, const uint8_t *p, size_t len,
                    const uint64_t *regs, const uint64_t *push, uint64_t *out)
{
    struct cursor c = { p, p + len, 0, 0 };
    uint64_t s[16], a, b;
    int n = 0;
    if (push)
        s[n++] = *push;

    for (int steps = 0; c.p < c.end && !c.bad && steps < 256; steps++) {
        int op = (int)take(&c, 1);
        if (n >= 15)
            return -1;
        if (op >= 0x30 && op <= 0x4f) { s[n++] = op - 0x30; continue; }
        if (op >= 0x70 && op <= 0x8f) {
            int64_t off = sleb(&c);
            if (op - 0x70 >= NREG)
                return -1;
            s[n++] = regs[op - 0x70] + off;
            continue;
        }
        switch (op) {
        case 0x08: s[n++] = take(&c, 1); continue;
        case 0x09: s[n++] = (int64_t)(int8_t)take(&c, 1); continue;
        case 0x0a: s[n++] = take(&c, 2); continue;
        case 0x0b: s[n++] = (int64_t)(int16_t)take(&c, 2); continue;
        case 0x0c: s[n++] = take(&c, 4); continue;
        case 0x0d: s[n++] = (int64_t)(int32_t)take(&c, 4); continue;
        case 0x0e: case 0x0f: s[n++] = take(&c, 8); continue;
        case 0x10: s[n++] = uleb(&c); continue;
        case 0x11: s[n++] = (uint64_t)sleb(&c); continue;
        }
        if (!n)
            return -1;
        if (op == 0x06) { /* deref */
            if (read_mem(t, s[n - 1], &s[n - 1], 8) != 0)
                return -1;
            continue;
        }
        if (op == 0x23) { s[n - 1] += uleb(&c); continue; }
        if (op == 0x12) { s[n] = s[n - 1]; n++; continue; }
        if (op == 0x13) { n--; continue; }
        if (n < 2)
            return -1;
        b = s[--n];
        a = s[n - 1];
        switch (op) {
        case 0x1a: a &= b; break;
        case 0x1c: a -= b; break;
        case 0x1e: a *= b; break;
        case 0x21: a |= b; break;
        case 0x22: a += b; break;
        case 0x24: a = b < 64 ? a << b : 0; break;
        case 0x25: a = b < 64 ? a >> b : 0; break;
        case 0x29: a = a == b; break;
        case 0x2a: a = (int64_t)a >= (int64_t)b; break;
        case 0x2b: a = (int64_t)a > (int64_t)b; break;
        case 0x2c: a = (int64_t)a <= (int64_t)b; break;
        case 0x2d: a = (int64_t)a < (int64_t)b; break;
        case 0x2e: a = a != b; break;
        default: return -1;
        }
        s[n - 1] = a;
    }
    if (c.bad || !n)
        return -1;
    *out = s[n - 1];
    return 0;
}

/* One step outwards using unwind tables. 0: done, 1: end of stack, -1: no
 * usable information. */
static int step_cfi(struct target *t, uint64_t pc, uint64_t *regs,
                    int *signal)
{
    static struct fde f;
    if (find_fde(t, pc, &f) != 0)
        return -1;

    struct row row, initial;
    memset(&row, 0, sizeof row);
    row.cfa_reg = REG_RSP;
    row.cfa_off = 8;
    if (run(t, &f, f.initial, 0, UINT64_MAX - 1, &row, NULL) != 0)
        return -1;
    initial = row;
    if (run(t, &f, f.program, f.start, pc, &row, &initial) != 0)
        return -1;

    uint64_t cfa;
    if (row.cfa_expr) {
        if (evaluate(t, row.cfa_expr, row.cfa_expr_len, regs, NULL, &cfa) != 0)
            return -1;
    } else if (row.cfa_reg >= 0 && row.cfa_reg < NREG) {
        cfa = regs[row.cfa_reg] + row.cfa_off;
    } else {
        return -1;
    }
    if (row.reg[REG_RA].how == R_UNDEFINED)
        return 1; /* outermost frame */

    uint64_t next[NREG];
    memcpy(next, regs, sizeof next);
    next[REG_RSP] = cfa;
    for (int i = 0; i < NREG; i++) {
        const struct rule *r = &row.reg[i];
        uint64_t v;
        switch (r->how) {
        case R_OFFSET:
            if (read_mem(t, cfa + r->value, &next[i], 8) != 0)
                return -1;
            break;
        case R_VAL_OFFSET: next[i] = cfa + r->value; break;
        case R_REGISTER:
            if (r->value >= 0 && r->value < NREG)
                next[i] = regs[r->value];
            break;
        case R_EXPR: case R_VAL_EXPR:
            if (evaluate(t, r->expr, r->expr_len, regs, &cfa, &v) != 0)
                return -1;
            if (r->how == R_EXPR && read_mem(t, v, &v, 8) != 0)
                return -1;
            next[i] = v;
            break;
        }
    }
    memcpy(regs, next, sizeof next);
    *signal = f.cie.signal;
    return 0;
}

static int executable(const struct target *t, uint64_t addr)
{
    const struct mapping *m = target_find_map(t, addr);
    return m && strchr(m->perms, 'x');
}

int unwind_stack(struct target *t, const struct user_regs_struct *u,
                 struct frame *out, int max)
{
    uint64_t r[NREG] = {
        u->rax, u->rdx, u->rcx, u->rbx, u->rsi, u->rdi, u->rbp, u->rsp,
        u->r8, u->r9, u->r10, u->r11, u->r12, u->r13, u->r14, u->r15, u->rip,
    };
    if (max <= 0)
        return 0;
    out[0] = (struct frame){ u->rip, u->rsp, 'r', 1 };

    int n = 1;
    while (n < max) {
        uint64_t pc = r[REG_RA], sp = r[REG_RSP];
        /* a return address may be just past the end of its function */
        uint64_t at = out[n - 1].signal ? pc : pc - 1;
        int signal = 0;
        int rc = step_cfi(t, at, r, &signal);
        char how = 'c';
        if (rc == 1)
            break;
        if (rc != 0) {
            uint64_t pair[2];
            how = 'f';
            if (n == 1 && !executable(t, pc)) {
                /* jumped to a bad address: the caller is still on top */
                if (read_mem(t, sp, pair, 8) != 0)
                    break;
                r[REG_RA] = pair[0];
                r[REG_RSP] = sp + 8;
            } else {
                uint64_t bp = r[REG_RBP];
                if (bp < sp || bp & 7 || read_mem(t, bp, pair, 16) != 0)
                    break;
                r[REG_RBP] = pair[0];
                r[REG_RA] = pair[1];
                r[REG_RSP] = bp + 16;
            }
        }
        /* stop on nonsense, or if nothing moved */
        if (!executable(t, r[REG_RA]) || (r[REG_RSP] <= sp && !signal))
            break;
        /* the frame just left was a signal trampoline: pc is exact */
        out[n++] = (struct frame){ r[REG_RA], r[REG_RSP], how, (char)signal };
    }
    return n;
}
