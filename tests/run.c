/* Tests for everything below the curses interface. Each target is a child of
 * this program, so tracing works even where Yama restricts ptrace.
 *
 * usage: run BUILD_DIRECTORY */
#define _GNU_SOURCE
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "disasm.h"
#include "readable.h"
#include "scan.h"
#include "snapshot.h"
#include "symbols.h"
#include "unwind.h"
#include "xref.h"

static int failures, checks;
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

    dis_close();
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
