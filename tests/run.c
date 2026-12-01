/* Tests for everything below the curses interface. Each target is a child of
 * this program, so tracing works even where Yama restricts ptrace.
 *
 * usage: run BUILD_DIRECTORY */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <elf.h>
#include <unistd.h>

#include "callgraph.h"
#include "cfg.h"
#include "disasm.h"
#include "lines.h"
#include "readable.h"
#include "scan.h"
#include "snapshot.h"
#include "symbols.h"
#include "unwind.h"
#include "xref.h"

static int failures, checks;

/* a local variable below is also called link */
static int link_file(const char *from, const char *to)
{
    return link(from, to);
}
static const char *dir;
static volatile sig_atomic_t never_cancel;

#define CHECK(cond, ...) check(!!(cond), __LINE__, __VA_ARGS__)

__attribute__((format(printf, 3, 4)))
static void check(int ok, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    checks++;
    if (!ok) {
        failures++;
        printf("  FAIL (run.c:%d): ", line);
        vprintf(fmt, ap);
        printf("\n");
    }
    va_end(ap);
}

struct child {
    pid_t pid;
    uint64_t addr; /* what it printed after "ready" */
};

static struct child spawn(const char *name)
{
    char path[4096], line[128] = "";
    snprintf(path, sizeof path, "%s/%s", dir, name);
    int fd[2];
    if (pipe(fd) != 0) {
        perror("pipe");
        exit(2);
    }
    pid_t pid = fork();
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL); /* never outlive the tests */
        dup2(fd[1], 1);
        close(fd[0]);
        close(fd[1]);
        execl(path, name, (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    FILE *f = fdopen(fd[0], "r");
    if (!f || !fgets(line, sizeof line, f) || strncmp(line, "ready ", 6)) {
        fprintf(stderr, "cannot start %s\n", path);
        exit(2);
    }
    fclose(f);
    usleep(50000);
    return (struct child){ pid, strtoull(line + 6, NULL, 16) };
}

static void reap(struct child c)
{
    kill(c.pid, SIGKILL);
    waitpid(c.pid, NULL, 0);
}

/* TracerPid of the process, or -1 if it is gone */
static int tracer_of(pid_t pid)
{
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    int tracer = -1;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "TracerPid: %d", &tracer) == 1)
            break;
    if (f)
        fclose(f);
    return tracer;
}

static uint64_t read_u64(struct target *t, uint64_t addr)
{
    uint8_t b[8], ok[8];
    uint64_t v = 0;
    target_read(t, addr, b, ok, 8);
    CHECK(!memchr(ok, 0, 8), "cannot read %" PRIx64, addr);
    memcpy(&v, b, 8);
    return v;
}

static int take(struct target *t, pid_t pid)
{
    char err[320];
    int rc = snapshot_take(t, pid, &never_cancel, err, sizeof err);
    CHECK(rc == 0, "snapshot: %s", err);
    return rc;
}

static void test_snapshot(void)
{
    puts("snapshot");
    struct child c = spawn("t_state");
    struct target a, b;
    if (take(&a, c.pid) == 0) {
        CHECK(a.nthreads == 4, "threads: %zu", a.nthreads);
        CHECK(tracer_of(c.pid) == 0, "still traced after a snapshot");
        uint64_t first = read_u64(&a, c.addr);
        usleep(50000);
        CHECK(read_u64(&a, c.addr) == first, "snapshot changed by itself");
        if (take(&b, c.pid) == 0) {
            CHECK(read_u64(&b, c.addr) > first, "target did not keep running");
            target_detach(&b);
        }
        target_detach(&a);
    }
    reap(c);
}

static void test_process_identity(void)
{
    puts("process identity");
    struct child c = spawn("t_spin");
    struct target t;
    if (take(&t, c.pid) == 0) {
        CHECK(t.started != 0, "no start time");
        CHECK(!target_replaced(c.pid, t.started), "same process");
        CHECK(target_replaced(c.pid, t.started + 1), "another start time");
        target_detach(&t);
    }
    reap(c);
    CHECK(!target_replaced(c.pid, 1), "no process at all");

    /* A zombie has to be someone else's child, or we would reap it. */
    int fd[2];
    if (pipe(fd) != 0) {
        perror("pipe");
        exit(2);
    }
    pid_t parent = fork();
    if (parent == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        siginfo_t si;
        waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT);
        if (write(fd[1], &pid, sizeof pid) == sizeof pid)
            pause();
        _exit(0);
    }
    close(fd[1]);
    pid_t zombie = 0;
    if (read(fd[0], &zombie, sizeof zombie) == sizeof zombie) {
        char err[320] = "";
        CHECK(snapshot_take(&t, zombie, &never_cancel, err, sizeof err) != 0,
              "snapshot of a zombie");
        CHECK(strstr(err, "has exited"), "zombie: %s", err);
    } else {
        CHECK(0, "no zombie");
    }
    close(fd[0]);
    reap((struct child){ parent, 0 });
}

static void test_stop_mode(void)
{
    puts("stop mode");
    struct child c = spawn("t_state");
    struct target t;
    char err[320];
    if (target_attach(&t, c.pid, err, sizeof err) == 0) {
        CHECK(tracer_of(c.pid) == getpid(), "not traced after attach");
        uint64_t first = read_u64(&t, c.addr);
        usleep(30000);
        CHECK(read_u64(&t, c.addr) == first, "ran while paused");
        target_continue(&t);
        usleep(50000);
        target_poll(&t);
        target_pause(&t);
        CHECK(read_u64(&t, c.addr) > first, "did not run when continued");
        target_detach(&t);
        CHECK(tracer_of(c.pid) == 0, "still traced after detach");
    } else {
        CHECK(0, "attach: %s", err);
    }
    reap(c);

    c = spawn("t_spin");
    if (target_attach(&t, c.pid, err, sizeof err) == 0) {
        struct user_regs_struct before, after;
        CHECK(target_getregs(&t, c.pid, &before) == 0, "registers");
        target_step(&t, c.pid);
        CHECK(target_getregs(&t, c.pid, &after) == 0, "registers after step");
        CHECK(before.rip != after.rip, "single step did not move rip");
        target_detach(&t);
    } else {
        CHECK(0, "attach: %s", err);
    }
    CHECK(tracer_of(c.pid) == 0, "still traced after detach");
    reap(c);
}

static void test_fpregs(void)
{
    puts("floating point and SIMD registers");
    struct child c = spawn("t_spin");
    struct target t;
    if (take(&t, c.pid) == 0) {
        struct fpregs r;
        CHECK(target_getfpregs(&t, c.pid, &r) == 0, "cannot read");
        float f[4];
        memcpy(f, r.v[0], sizeof f);
        CHECK(f[0] == 1.5f && f[1] == 2.5f && f[2] == 3.5f && f[3] == 4.5f,
              "xmm0 = %g %g %g %g", f[0], f[1], f[2], f[3]);
        uint64_t q;
        memcpy(&q, r.v[2], 8);
        CHECK(q == 1, "xmm2 = %" PRIu64, q);
        long double st0 = 0;
        memcpy(&st0, r.st[0], 10);
        CHECK(st0 > 3.14159L && st0 < 3.1416L, "st0 = %Lg", st0);
        target_detach(&t);
    }
    reap(c);
}

/* number of strings equal to text with the given encoding */
static int count_strings(const struct strings *s, const char *text, int enc)
{
    int n = 0;
    for (size_t i = 0; i < s->n; i++)
        n += s->v[i].enc == enc && !strcmp(s->arena + s->v[i].text, text);
    return n;
}

static void test_strings(void)
{
    puts("strings");
    struct child c = spawn("t_state");
    struct target t;
    struct strings s = { 0 };
    if (take(&t, c.pid) == 0) {
        CHECK(strings_scan(&s, &t, NULL, NULL) == 0, "scan failed");
        CHECK(count_strings(&s, "zzq-ascii-marker", ENC_ASCII) == 1, "ascii");
        CHECK(count_strings(&s, "zzq-utf8 caf\xc3\xa9", ENC_UTF8) == 1, "utf-8");
        CHECK(count_strings(&s, "zzq-wide-marker", ENC_UTF16) == 1, "utf-16");
        CHECK(count_strings(&s, "zzq-dupe", ENC_ASCII) == 3, "duplicates");
        int grouped = 0, longest = 0, unsorted = 0;
        for (size_t i = 0; i < s.n; i++) {
            const char *text = s.arena + s.v[i].text;
            if (!strcmp(text, "zzq-dupe"))
                grouped += s.v[i].count == 3;
            if (!strncmp(text, "zzq-long-", 9) &&
                (int)strlen(text) > longest)
                longest = (int)strlen(text);
            if (i)
                unsorted += s.v[i - 1].addr > s.v[i].addr;
        }
        CHECK(!unsorted, "%d strings out of address order", unsorted);
        CHECK(grouped == 3, "copy count");
        CHECK(longest == SCAN_MAX_BYTES - 1, "long string piece: %d", longest);
        strings_free(&s);
        target_detach(&t);
    }
    reap(c);
}

static void test_new_strings(void)
{
    puts("new strings");
    struct child c = spawn("t_state");
    struct target t;
    struct strings before = { 0 }, after = { 0 };
    if (take(&t, c.pid) == 0) {
        CHECK(strings_scan(&before, &t, NULL, NULL) == 0, "first scan");
        target_detach(&t);
    }
    kill(c.pid, SIGUSR2);
    usleep(100000);
    if (take(&t, c.pid) == 0) {
        CHECK(strings_scan(&after, &t, NULL, NULL) == 0, "second scan");
        unsigned char *flags = calloc(after.n + 1, 1);
        CHECK(flags && strings_mark_new(&after, &before, flags) == 0, "mark");
        int appeared = 0, old_marked = 0;
        for (size_t i = 0; flags && i < after.n; i++) {
            const char *text = after.arena + after.v[i].text;
            if (!strcmp(text, "zzq-appeared-later"))
                appeared += flags[i];
            if (!strcmp(text, "zzq-ascii-marker") ||
                !strcmp(text, "zzq-dupe"))
                old_marked += flags[i];
        }
        CHECK(appeared == 1, "new string not marked: %d", appeared);
        CHECK(old_marked == 0, "%d old strings marked new", old_marked);
        free(flags);
        target_detach(&t);
    }
    strings_free(&before);
    strings_free(&after);
    reap(c);
}

static void test_readable(void)
{
    puts("readable text");
    static const char *const yes[] = {
        "hello", "ok then", "The quick brown fox.", "get three or they might",
        "https://example.com/a?b=1", "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "HOME=/home/someone", "<alice> hi all", "192.168.100.1",
        "pthread_mutex_lock", "getElementById", "Error: file not found",
        "password", "{\"name\": \"value\"}", "caf\xc3\xa9 au lait",
        "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e",
        "\xd0\xbf\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82",
    };
    static const char *const no[] = {
        "9*3$\"", "`Kv&", "c ,w_", "AVAUATUSH", "[]A\\A]A^A_", "H;t$",
        "u+UH", "dX.IV", "qZxK", "x\xc3\x89H\xc3\xa0", "$$$$$$", "....",
        "!!@#^~`|",
    };
    for (size_t i = 0; i < sizeof yes / sizeof yes[0]; i++)
        CHECK(readable_text(yes[i]), "should be readable: %s", yes[i]);
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++)
        CHECK(!readable_text(no[i]), "should be noise: %s", no[i]);
}

/* the name of the function an address lies in, or "" */
static const char *function_at(struct target *t, uint64_t addr)
{
    struct symhit h;
    return sym_lookup(t, addr, &h) == 0 ? h.name : "";
}

static void test_references(void)
{
    puts("references");
    struct child c = spawn("t_ref");
    struct target t;
    if (take(&t, c.pid) == 0) {
        struct refs r = { 0 };
        uint64_t lit = 0, global = 0, node = 0, use = 0;
        CHECK(!sym_find(&t, "literal", &lit) &&
                  !sym_find(&t, "global_ptr", &global) &&
                  !sym_find(&t, "node", &node) &&
                  !sym_find(&t, "use_literal", &use),
              "symbols not found");

        /* a literal is referred to by code */
        CHECK(xref_find(&t, lit, lit + 24, &r, NULL, NULL) == 0, "search");
        int by_use = 0;
        for (size_t i = 0; i < r.ncode; i++)
            by_use += !strcmp(function_at(&t, r.v[i].at), "use_literal");
        CHECK(by_use == 1, "literal: %d of %zu refs in use_literal", by_use,
              r.ncode);

        /* a heap string by pointers: a global and a struct field */
        uint64_t text = read_u64(&t, global);
        CHECK(xref_find(&t, text, text + 15, &r, NULL, NULL) == 0, "search");
        uint64_t obj = read_u64(&t, node);
        int from_global = 0, from_field = 0;
        for (size_t i = r.ncode; i < r.n; i++) {
            from_global += r.v[i].at == global;
            from_field += r.v[i].at == obj + 24;
        }
        CHECK(from_global == 1 && from_field == 1,
              "heap string: global %d, field %d", from_global, from_field);

        /* and the global is used by main */
        CHECK(xref_find(&t, global, global + 8, &r, NULL, NULL) == 0, "search");
        int by_main = 0;
        for (size_t i = 0; i < r.ncode; i++)
            by_main += !strcmp(function_at(&t, r.v[i].at), "main");
        CHECK(by_main >= 1, "global not seen used by main");

        /* callers */
        CHECK(xref_find(&t, use, use + 1, &r, NULL, NULL) == 0, "search");
        int calls = 0;
        for (size_t i = 0; i < r.ncode; i++) {
            struct insn in;
            dis_one(&t, r.v[i].at, &in, 1);
            calls += in.is_call && !strcmp(function_at(&t, r.v[i].at), "main");
        }
        CHECK(calls == 2, "calls to use_literal from main: %d", calls);

        /* operand values for a call, given its registers */
        for (size_t i = 0; i < r.ncode; i++) {
            struct user_regs_struct regs = { 0 };
            char live[600];
            regs.rdi = lit;
            dis_live(&t, r.v[i].at, &regs, live, sizeof live);
            CHECK(strstr(live, "args:") && strstr(live, "zzq-literal"),
                  "live values: %s", live);
        }
        xref_free(&r);
        target_detach(&t);
    }
    sym_free();

    /* stop mode reads the target's memory by another route */
    char err[320];
    if (target_attach(&t, c.pid, err, sizeof err) == 0) {
        struct refs r = { 0 };
        uint64_t lit = 0;
        CHECK(!sym_find(&t, "literal", &lit), "literal");
        CHECK(xref_find(&t, lit, lit + 24, &r, NULL, NULL) == 0 &&
                  r.ncode == 1, "stop mode search: %zu", r.ncode);
        xref_free(&r);
        target_detach(&t);
    } else {
        CHECK(0, "attach: %s", err);
    }
    sym_free();
    reap(c);
}

static void test_debug_info(void)
{
    puts("source lines and names");
    /* the three common layouts of line information */
    static const char *const builds[] = { "t_ref", "t_ref.dwarf4", "t_ref.gz" };
    unsigned mark = 0, number = 0;
    FILE *f = fopen("tests/t_ref.c", "r");
    char text[256];
    while (f && fgets(text, sizeof text, f)) {
        number++;
        if (strstr(text, "/* MARK */"))
            mark = number;
    }
    if (f)
        fclose(f);
    CHECK(mark, "no marked line");

    for (size_t k = 0; k < sizeof builds / sizeof builds[0]; k++) {
        struct child c = spawn(builds[k]);
        struct target t;
        if (take(&t, c.pid) == 0) {
            uint64_t use = 0;
            CHECK(!sym_find(&t, "use_literal", &use), "use_literal");
            struct symhit h;
            int found = 0;
            if (sym_lookup(&t, use, &h) == 0)
                for (uint64_t a = use; a < use + h.size;) {
                    const char *file;
                    unsigned line;
                    if (!sym_source(&t, a, &file, &line) && line == mark &&
                        strstr(file, "t_ref.c")) {
                        char source[200] = "";
                        sym_source_text(&t, file, line, source,
                                        sizeof source);
                        found |= !!strstr(source, "sink = literal");
                    }
                    struct insn in;
                    dis_one(&t, a, &in, 0);
                    a += in.len;
                }
            CHECK(found, "%s: marked line or its text not found", builds[k]);

            uint64_t hello = 0;
            CHECK(!sym_find(&t, "zzq::Widget::hello", &hello) &&
                      !strcmp(function_at(&t, hello), "zzq::Widget::hello"),
                  "demangled name: %s", function_at(&t, hello));
            target_detach(&t);
        }
        sym_free();
        reap(c);
    }
}

/* boxes must lie inside the drawing and not overlap one another */
static int layout_faults(const struct cfg *g)
{
    int faults = 0;
    for (int i = 0; i < g->n; i++) {
        const struct block *a = &g->b[i];
        faults += a->x < 0 || a->y < 0 || a->x + a->w > g->width ||
                  a->y + a->h > g->height;
        for (int k = i + 1; k < g->n; k++) {
            const struct block *b = &g->b[k];
            faults += a->x < b->x + b->w && b->x < a->x + a->w &&
                      a->y < b->y + b->h && b->y < a->y + a->h;
        }
        /* every edge has an arrow into the top of its destination */
        for (int e = 0; e < a->nsucc; e++) {
            const struct block *to = &g->b[a->succ[e]];
            int x = to->x + to->w / 2, y = to->y - 1;
            faults += y < 0 || g->cells[(size_t)y * g->width + x].ch != 'v';
        }
    }
    return faults;
}

static void test_control_flow(void)
{
    puts("control flow graph");
    struct child c = spawn("t_graph");
    struct target t;
    if (take(&t, c.pid) == 0) {
        struct cfg g = { 0 };
        char err[96];
        uint64_t a = 0;
        CHECK(!sym_find(&t, "zzq_flow", &a), "zzq_flow");
        CHECK(!cfg_build(&t, a + 3, &g, err, sizeof err), "build: %s", err);
        CHECK(g.n == 5 && g.start == a, "%d blocks", g.n);
        if (g.n == 5) {
            CHECK(g.b[0].nsucc == 2 && g.b[0].succ[0] == 1 &&
                      g.b[0].kind[0] == E_FALSE && g.b[0].succ[1] == 2 &&
                      g.b[0].kind[1] == E_TRUE, "the branch");
            CHECK(g.b[1].nsucc == 1 && g.b[1].succ[0] == 3 &&
                      g.b[1].kind[0] == E_JUMP, "the jump");
            CHECK(g.b[2].nsucc == 1 && g.b[2].succ[0] == 3 &&
                      g.b[2].kind[0] == E_FALL, "falling through");
            CHECK(g.b[3].nsucc == 2 && g.b[3].succ[1] == 3, "the loop");
            CHECK(g.b[4].returns && !g.b[4].nsucc, "the return");
            CHECK(!cfg_layout(&t, &g), "layout");
            CHECK(g.b[3].back[1] && !g.b[3].back[0], "loop edge not marked");
            CHECK(g.b[0].layer == 0 && g.b[1].layer == 1 &&
                      g.b[2].layer == 1 && g.b[3].layer == 2 &&
                      g.b[4].layer == 3, "layers");
            CHECK(g.cells && !layout_faults(&g), "%d layout faults",
                  layout_faults(&g));
            CHECK(cfg_block_at(&g, g.b[3].start + 1) == 3, "block_at");
            /* every line of a box leads back to its own instruction */
            int wrong = 0;
            for (int i = 0; i < g.n; i++) {
                const struct block *b = &g.b[i];
                wrong += b->nlines != b->ninsn || b->line_addr[0] != b->start;
                for (int k = 0; k < b->nlines; k++)
                    wrong += cfg_line_of(b, b->line_addr[k]) != k;
                wrong += cfg_line_of(b, b->end) != -1;
            }
            CHECK(!wrong, "%d box lines map wrongly", wrong);
        }
        CHECK(!sym_find(&t, "zzq_long", &a), "zzq_long");
        CHECK(!cfg_build(&t, a, &g, err, sizeof err) && !cfg_layout(&t, &g),
              "long block");
        CHECK(g.n == 1 && g.b[0].nlines == 201 && g.b[0].h == 203 &&
                  g.b[0].line_addr[150] == a + 450 &&
                  cfg_line_of(&g.b[0], a + 450) == 150,
              "long block: %d lines", g.n ? g.b[0].nlines : -1);

        CHECK(!sym_find(&t, "zzq_indirect", &a), "zzq_indirect");
        CHECK(!cfg_build(&t, a, &g, err, sizeof err), "build: %s", err);
        CHECK(g.n == 2 && g.b[0].unknown && !g.b[0].nsucc,
              "indirect jump: %d blocks", g.n);

        /* real code, with whatever shapes it has */
        static const char *const names[] = { "vfprintf", "malloc", "free",
                                             "memcpy", "strlen", "fflush",
                                             "_IO_do_write", "__libc_start_main" };
        int built = 0;
        for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
            if (sym_find(&t, names[i], &a) ||
                cfg_build(&t, a, &g, err, sizeof err) || cfg_layout(&t, &g))
                continue;
            built++;
            CHECK(!layout_faults(&g), "%s: %d layout faults", names[i],
                  layout_faults(&g));
        }
        CHECK(built >= 3, "only %d library functions graphed", built);
        cfg_free(&g);
        target_detach(&t);
    }
    sym_free();
    reap(c);
}

static int has_call(const struct calls *calls, const char *name)
{
    int n = 0;
    for (size_t i = 0; i < calls->n; i++)
        n += !strcmp(calls->v[i].name, name);
    return n;
}

static void test_call_graph(void)
{
    puts("call graph");
    struct child c = spawn("t_graph");
    struct target t;
    if (take(&t, c.pid) == 0) {
        struct calls calls = { 0 };
        uint64_t top = 0, middle = 0, leaf = 0, other = 0, puts_at = 0;
        CHECK(!sym_find(&t, "top", &top) && !sym_find(&t, "middle", &middle) &&
                  !sym_find(&t, "leaf", &leaf) &&
                  !sym_find(&t, "other", &other), "symbols");

        cg_callees(&t, top, &calls);
        CHECK(has_call(&calls, "zzq_flow") && has_call(&calls, "other") &&
                  has_call(&calls, "middle") && has_call(&calls, "leaf") &&
                  has_call(&calls, "puts@plt"), "callees of top");
        CHECK(calls.indirect == 1, "indirect calls: %d", calls.indirect);
        /* an import leads on to the library function itself */
        for (size_t i = 0; i < calls.n; i++)
            if (!strcmp(calls.v[i].name, "puts@plt"))
                puts_at = calls.v[i].func;
        struct symhit h;
        CHECK(puts_at && !sym_lookup(&t, puts_at, &h) &&
                  strstr(h.module, "libc"), "puts@plt not followed");

        cg_callers(&t, leaf, &calls, NULL, NULL);
        CHECK(calls.n == 2 && has_call(&calls, "middle") &&
                  has_call(&calls, "top"), "callers of leaf: %zu", calls.n);
        /* callers in another module, found through the import stub */
        cg_callers(&t, puts_at, &calls, NULL, NULL);
        CHECK(has_call(&calls, "top"), "callers of puts miss top");

        cg_live_update(&t, c.pid);
        CHECK(cg_live_level(leaf) == 2 && cg_live_level(middle) == 2 &&
                  cg_live_level(top) == 2, "live stack");
        CHECK(!cg_live_level(other), "other is not on the stack");
        cg_live_reset();
        cg_free(&calls);
        target_detach(&t);
    }
    sym_free();
    reap(c);
}

static int interrupt_now(void)
{
    return 1;
}

static void test_unreadable_memory(void)
{
    puts("unreadable memory and interrupting");
    struct child c = spawn("t_eof");
    struct target t;
    if (take(&t, c.pid) == 0) {
        /* 64 GB cannot be read: it must be noted briefly and cheaply */
        CHECK(t.copy->paused_ms < 2000, "held %.0f ms", t.copy->paused_ms);
        CHECK(t.copy->nbad < 16 && t.copy->n < 100000, "%zu ranges, %zu pages",
              t.copy->nbad, t.copy->n);
        CHECK(t.copy->end == UINT64_MAX, "partial");
        uint8_t b[8], ok[8];
        target_read(&t, c.addr, b, ok, 8);
        CHECK(ok[0] && !memcmp(b, "zzq-star", 8), "first page");
        target_read(&t, c.addr + 4096, b, ok, 8);
        CHECK(!ok[0], "past the end of the file reads as data");
        target_read(&t, c.addr + ((uint64_t)32 << 30), b, ok, 8);
        CHECK(!ok[0], "far past the end reads as data");
        struct strings s = { 0 };
        CHECK(strings_scan(&s, &t, NULL, NULL) == 0, "scan");
        CHECK(count_strings(&s, "zzq-start-of-mapping", ENC_ASCII) == 1,
              "string on the readable page");
        strings_free(&s);
        target_detach(&t);
    }

    char err[320] = "";
    snapshot_on_interrupt(interrupt_now);
    int rc = snapshot_take(&t, c.pid, &never_cancel, err, sizeof err);
    snapshot_on_interrupt(NULL);
    CHECK(rc != 0 && strstr(err, "interrupted"), "interrupt: %d %s", rc, err);
    CHECK(tracer_of(c.pid) == 0, "still traced after interrupting");
    if (rc == 0)
        target_detach(&t);
    reap(c);
}

/* a line table consisting of the given .debug_line bytes */
static struct linetable *lines_from(const void *data, size_t len)
{
    static const char names[] = "\0.shstrtab\0.debug_line";
    Elf64_Ehdr eh = { .e_ident = { 0x7f, 'E', 'L', 'F', ELFCLASS64 },
                      .e_shentsize = sizeof(Elf64_Shdr), .e_shnum = 3,
                      .e_shstrndx = 1, .e_shoff = sizeof eh };
    Elf64_Shdr sh[3] = { { 0 } };
    sh[1] = (Elf64_Shdr){ .sh_name = 1, .sh_type = SHT_STRTAB,
                          .sh_offset = sizeof eh + sizeof sh,
                          .sh_size = sizeof names };
    sh[2] = (Elf64_Shdr){ .sh_name = 11, .sh_type = SHT_PROGBITS,
                          .sh_offset = sh[1].sh_offset + sizeof names,
                          .sh_size = len };
    int fd = memfd_create("lines", 0);
    struct linetable *t = NULL;
    if (fd >= 0 && write(fd, &eh, sizeof eh) == sizeof eh &&
        write(fd, sh, sizeof sh) == sizeof sh &&
        write(fd, names, sizeof names) == sizeof names &&
        write(fd, data, len) == (ssize_t)len)
        t = lines_load(fd);
    if (fd >= 0)
        close(fd);
    return t;
}

static void test_hostile_lines(void)
{
    puts("hostile line tables");
    /* advance_line by the largest value, twice (the sanitizer judges) */
    static const uint8_t overflow[] = {
        50, 0, 0, 0, 4, 0, 20, 0, 0, 0, 1, 1, 1, 0xfb, 14, 13,
        0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0,
        3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        1, 0x13,
    };
    lines_free(lines_from(overflow, sizeof overflow));

    /* 20000 units each claiming 4096 files made of no bytes at all */
    static const uint8_t unit[] = {
        20, 0, 0, 0, 5, 0, 8, 0, 12, 0, 0, 0, 1, 1, 1, 0xfb, 14, 1,
        0, 0x80, 0x20, 0, 0x80, 0x20,
    };
    size_t count = 20000, size = count * sizeof unit;
    uint8_t *many = malloc(size);
    for (size_t i = 0; many && i < count; i++)
        memcpy(many + i * sizeof unit, unit, sizeof unit);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    if (many)
        lines_free(lines_from(many, size));
    clock_gettime(CLOCK_MONOTONIC, &b);
    double took = (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9;
    CHECK(took < 0.5, "empty entries took %.2f s", took);
    free(many);
}

static void test_source_files(void)
{
    puts("source files and long paths");
    struct target self = { .pid = getpid() };
    char root[4096], real[4200], link[4200], other[4200], out[64];
    if (!realpath(dir, root))
        return;
    snprintf(real, sizeof real, "%s/zzq-source.c", root);
    snprintf(other, sizeof other, "%s/zzq-private", root);
    snprintf(link, sizeof link, "%s/zzq-link.c", root);
    unlink(link);
    FILE *f = fopen(real, "w");
    if (f) {
        fputs("int zzq;\n", f);
        fclose(f);
    }
    f = fopen(other, "w");
    if (f) {
        fputs("not source\n", f);
        fclose(f);
    }
    CHECK(sym_source_text(&self, real, 1, out, sizeof out) == 0 &&
              !strcmp(out, "int zzq;"), "real source");
    CHECK(symlink(other, link) == 0, "symlink");
    CHECK(sym_source_text(&self, link, 1, out, sizeof out) != 0,
          "a link named .c showed another file: %s", out);

    /* a program whose path is far longer than 255 characters */
    char part[201], deep[8192], from[8192];
    memset(part, 'a', 200);
    part[200] = '\0';
    snprintf(deep, sizeof deep, "%s/%s", root, part);
    mkdir(deep, 0700);
    snprintf(deep, sizeof deep, "%s/%s/%s", root, part, part);
    mkdir(deep, 0700);
    snprintf(deep, sizeof deep, "%s/%s/%s/t_state", root, part, part);
    snprintf(from, sizeof from, "%s/t_state", root);
    unlink(deep);
    CHECK(link_file(from, deep) == 0, "hard link");
    char relative[512];
    snprintf(relative, sizeof relative, "%s/%s/t_state", part, part);
    struct child c = spawn(relative);
    struct target t;
    if (take(&t, c.pid) == 0) {
        uint64_t a = 0;
        CHECK(!sym_find(&t, "middle", &a), "no symbols with a long path");
        const struct mapping *m = target_find_map(&t, a);
        CHECK(m && strlen(m->name) > 400, "mapping name was cut short");
        target_detach(&t);
    }
    sym_free();
    reap(c);
}

/* the names in want appear in the thread's stack, in this order */
static int stack_has(struct target *t, pid_t tid, const char *const *want)
{
    struct user_regs_struct regs;
    struct frame f[64];
    if (target_getregs(t, tid, &regs) != 0)
        return 0;
    int n = unwind_stack(t, &regs, f, 64);
    for (int i = 0; i < n && *want; i++) {
        struct symhit h;
        uint64_t at = f[i].signal ? f[i].pc : f[i].pc - 1;
        if (sym_lookup(t, at, &h) == 0 && !strcmp(h.name, *want))
            want++;
    }
    return !*want;
}

static void test_stacks(void)
{
    puts("call stacks");
    static const char *const chains[][8] = {
        { "leaf_sleep", "middle", "middle", "middle", "middle", "main" },
        { "locker", "t_lock" },
        { "in_handler", "handler", "t_signal" }, /* across a signal frame */
    };
    struct child c = spawn("t_state");
    struct target t;
    if (take(&t, c.pid) == 0) {
        for (size_t k = 0; k < sizeof chains / sizeof chains[0]; k++) {
            int found = 0;
            for (size_t i = 0; i < t.nthreads; i++)
                found |= stack_has(&t, t.threads[i].tid, chains[k]);
            CHECK(found, "no thread has the stack ending in %s", chains[k][0]);
        }
        target_detach(&t);
    }
    sym_free();
    reap(c);
}

/* the "@plt" names annotating the calls in payload(), space separated */
static void plt_calls(struct target *t, char *out, size_t len)
{
    uint64_t a;
    size_t used = 0;
    out[0] = '\0';
    if (sym_find(t, "payload", &a) != 0)
        return;
    struct symhit h;
    if (sym_lookup(t, a, &h) != 0)
        return;
    for (uint64_t p = a; p < a + h.size;) {
        struct insn in;
        dis_one(t, p, &in, 1);
        if (strstr(in.note, "@plt") && used < len)
            used += snprintf(out + used, len - used, "%s ", in.note);
        p += in.len;
    }
}

static void test_disassembly(void)
{
    puts("symbols and disassembly");
    struct child c = spawn("t_state");
    struct target t;
    if (take(&t, c.pid) == 0) {
        uint64_t a, got;
        CHECK(sym_find(&t, "middle", &a) == 0, "middle not found");
        CHECK(sym_find(&t, "nonexistent_zzq", &got) != 0, "found nonsense");
        char what[256];
        sym_describe(&t, a + 4, what, sizeof what);
        CHECK(!strcmp(what, "t_state!middle+0x4"), "describe: %s", what);

        /* backwards must retrace forwards */
        struct symhit h;
        uint64_t at[512];
        int n = 0, wrong = 0;
        if (sym_lookup(&t, a, &h) == 0)
            for (uint64_t p = a; p < a + h.size && n < 512;) {
                struct insn in;
                dis_one(&t, p, &in, 0);
                at[n++] = p;
                p += in.len;
            }
        for (int i = 1; i < n; i++) {
            wrong += dis_back(&t, at[i], 1) != at[i - 1];
            if (i >= 5)
                wrong += dis_back(&t, at[i], 5) != at[i - 5];
        }
        CHECK(n > 5 && !wrong, "%d of %d backward steps wrong", wrong, n);
        target_detach(&t);
    }
    sym_free();
    reap(c);
}

static void test_tampered_elf(void)
{
    puts("tampered ELF headers");
    static const struct {
        const char *name, *finding;
    } cases[] = {
        { "t_elf", NULL },
        { "t_elf.text", ".text header points away" },
        { "t_elf.dynsym", ".dynsym header points away" },
        { "t_elf.moved", ".dynsym is not the symbol table" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct child c = spawn(cases[i].name);
        struct target t;
        if (take(&t, c.pid) == 0) {
            char found[2048], calls[2048];
            int n = sym_check(&t, found, sizeof found);
            if (cases[i].finding)
                CHECK(n == 1 && strstr(found, cases[i].finding),
                      "%s: flagged %d: %s", cases[i].name, n, found);
            else /* also shows the system libraries raise no false alarm */
                CHECK(n == 0, "false alarm: %s", found);
            /* whatever the headers claim, names must be the loader's */
            plt_calls(&t, calls, sizeof calls);
            const char *puts1 = strstr(calls, "puts@plt");
            const char *fflush1 = strstr(calls, "fflush@plt");
            const char *pause1 = strstr(calls, "pause@plt");
            CHECK(puts1 && fflush1 && pause1 && puts1 < fflush1 &&
                      fflush1 < pause1,
                  "%s: calls named %s", cases[i].name, calls);
            target_detach(&t);
        }
        sym_free();
        reap(c);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s BUILD_DIRECTORY\n", argv[0]);
        return 2;
    }
    dir = argv[1];
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(120); /* a hang is a failure */

    test_snapshot();
    test_process_identity();
    test_stop_mode();
    test_fpregs();
    test_strings();
    test_new_strings();
    test_readable();
    test_stacks();
    test_references();
    test_debug_info();
    test_disassembly();
    test_tampered_elf();
    test_unreadable_memory();
    test_hostile_lines();
    test_source_files();
    test_control_flow();
    test_call_graph();

    dis_close();
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
