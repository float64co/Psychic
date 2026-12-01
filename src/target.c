/* target.c - ptrace control of one process (all of its threads). */
#define _GNU_SOURCE
#include "target.h"
#include "snapshot.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TRACE_OPTS (PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC)
#define STOP_TIMEOUT_MS 1000

static void msleep(int ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

struct thread *target_thread(struct target *t, pid_t tid)
{
    for (size_t i = 0; i < t->nthreads; i++)
        if (t->threads[i].tid == tid)
            return &t->threads[i];
    return NULL;
}

static struct thread *add_thread(struct target *t, pid_t tid)
{
    if (t->nthreads == t->capthreads) {
        size_t cap = t->capthreads ? t->capthreads * 2 : 16;
        struct thread *p = realloc(t->threads, cap * sizeof *p);
        if (!p)
            return NULL;
        t->threads = p;
        t->capthreads = cap;
    }
    struct thread *th = &t->threads[t->nthreads++];
    memset(th, 0, sizeof *th);
    th->tid = tid;
    return th;
}

static void remove_thread(struct target *t, struct thread *th)
{
    size_t i = th - t->threads;
    memmove(th, th + 1, (t->nthreads - i - 1) * sizeof *th);
    t->nthreads--;
}

static void resume_thread(struct thread *th)
{
    long rc;
    th->stepping = 0;
    if (th->group_stop && !th->pending_sig)
        rc = ptrace(PTRACE_LISTEN, th->tid, 0, 0); /* stay job-stopped */
    else
        rc = ptrace(PTRACE_CONT, th->tid, 0, (void *)(long)th->pending_sig);
    if (rc == 0) {
        th->stopped = 0;
        th->pending_sig = 0;
    }
}

static int is_stop_signal(int sig)
{
    return sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU;
}

static int is_fault_signal(int sig)
{
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE ||
           sig == SIGABRT || sig == SIGTRAP;
}

static void handle_event(struct target *t, pid_t tid, int status)
{
    struct thread *th = target_thread(t, tid);

    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        if (!th)
            return;
        remove_thread(t, th);
        t->changed = 1;
        if (t->nthreads == 0) {
            if (WIFEXITED(status))
                snprintf(t->event, sizeof t->event, "process exited, status %d",
                         WEXITSTATUS(status));
            else
                snprintf(t->event, sizeof t->event, "process killed by %s",
                         strsignal(WTERMSIG(status)));
        }
        return;
    }
    if (!WIFSTOPPED(status))
        return;

    if (!th && !(th = add_thread(t, tid))) {
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return;
    }
    th->stopped = 1;
    t->changed = 1;

    int sig = WSTOPSIG(status);
    int event = status >> 16;

    if (event == PTRACE_EVENT_STOP) {
        th->group_stop = is_stop_signal(sig);
    } else if (event == PTRACE_EVENT_EXEC) {
        /* every other thread is gone, and the survivor now has tid == pid */
        struct thread keep = *th;
        keep.pending_sig = keep.group_stop = 0;
        t->threads[0] = keep;
        t->nthreads = 1;
        th = &t->threads[0];
        snprintf(t->event, sizeof t->event, "target called exec()");
    } else if (event == 0) { /* signal-delivery-stop */
        siginfo_t si;
        int from_step = th->stepping && sig == SIGTRAP &&
                        ptrace(PTRACE_GETSIGINFO, tid, 0, &si) == 0 &&
                        si.si_code > 0;
        th->stepping = 0;
        if (!from_step) {
            th->pending_sig = sig;
            snprintf(t->event, sizeof t->event, "thread %d got %s", (int)tid,
                     strsignal(sig));
            if (t->want_run && is_fault_signal(sig)) {
                t->want_run = 0;
                t->fault = 1;
            }
        }
    }

    if (t->want_run)
        resume_thread(th);
}

static void drain_events(struct target *t)
{
    int status;
    pid_t tid;
    /* bounded so a signal storm cannot starve the UI */
    for (int i = 0; i < 256; i++) {
        tid = waitpid(-1, &status, __WALL | WNOHANG);
        if (tid <= 0)
            break;
        handle_event(t, tid, status);
    }
}

static int all_stopped(const struct target *t)
{
    for (size_t i = 0; i < t->nthreads; i++)
        if (!t->threads[i].stopped)
            return 0;
    return 1;
}

void target_pause(struct target *t)
{
    if (t->copy)
        return;
    t->want_run = 0;
    t->changed = 1;
    for (size_t i = 0; i < t->nthreads; i++)
        if (!t->threads[i].stopped)
            ptrace(PTRACE_INTERRUPT, t->threads[i].tid, 0, 0);

    /* A thread in uninterruptible sleep may not stop promptly; don't hang. */
    for (int ms = 0; ms < STOP_TIMEOUT_MS; ms++) {
        drain_events(t);
        if (all_stopped(t))
            break;
        msleep(1);
    }
}

void target_poll(struct target *t)
{
    if (t->copy) {
        snapshot_release();
        return;
    }
    drain_events(t);
    if (t->fault) {
        t->fault = 0;
        target_pause(t);
    }
}

void target_continue(struct target *t)
{
    if (t->copy)
        return;
    t->want_run = 1;
    t->changed = 1;
    t->event[0] = '\0';
    for (size_t i = 0; i < t->nthreads; i++)
        if (t->threads[i].stopped)
            resume_thread(&t->threads[i]);
}

void target_step(struct target *t, pid_t tid)
{
    struct thread *th = target_thread(t, tid);
    if (t->copy || !th || !th->stopped || th->group_stop)
        return;
    t->event[0] = '\0';
    if (ptrace(PTRACE_SINGLESTEP, tid, 0, (void *)(long)th->pending_sig) != 0) {
        snprintf(t->event, sizeof t->event, "step failed: %s", strerror(errno));
        return;
    }
    th->stepping = 1;
    th->stopped = 0;
    th->pending_sig = 0;
    t->changed = 1;

    for (int ms = 0; ms < 200; ms++) {
        drain_events(t);
        th = target_thread(t, tid);
        if (!th || th->stopped)
            return;
        msleep(1);
    }
    snprintf(t->event, sizeof t->event,
             "step still in progress (blocking syscall?); p interrupts");
}

/* Returns the number of newly attached threads, or -1 with errno set if the
 * process could not be attached at all. */
static int seize_new_threads(struct target *t)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/task", (int)t->pid);
    DIR *d = opendir(path);
    if (!d)
        return -1;

    int added = 0, first_errno = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
        pid_t tid = atoi(de->d_name);
        if (tid <= 0 || target_thread(t, tid))
            continue;
        if (ptrace(PTRACE_SEIZE, tid, 0, (void *)(long)TRACE_OPTS) != 0) {
            if (!first_errno)
                first_errno = errno;
            continue;
        }
        if (!add_thread(t, tid)) {
            ptrace(PTRACE_DETACH, tid, 0, 0);
            continue;
        }
        added++;
    }
    closedir(d);
    if (t->nthreads == 0) {
        errno = first_errno ? first_errno : ESRCH;
        return -1;
    }
    return added;
}

/* State, thread count and start time, from /proc/PID/stat. */
static int process_stat(pid_t pid, char *state, long *threads,
                        uint64_t *started)
{
    char path[64], line[1024];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    size_t n = fread(line, 1, sizeof line - 1, f);
    fclose(f);
    line[n] = '\0';
    /* the name before these may itself hold spaces and parentheses */
    const char *p = strrchr(line, ')');
    if (!p || sscanf(p + 1,
                     " %c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u "
                     "%*d %*d %*d %*d %ld %*d %" SCNu64,
                     state, threads, started) != 3)
        return -1;
    return 0;
}

int target_replaced(pid_t pid, uint64_t started)
{
    char state;
    long threads;
    uint64_t now;
    return process_stat(pid, &state, &threads, &now) == 0 && now != started;
}

/* Exited, but not yet reaped. A main thread that has exited ahead of the
 * others looks the same except for the thread count. */
static int is_zombie(pid_t pid)
{
    char state;
    long threads;
    uint64_t started;
    return process_stat(pid, &state, &threads, &started) == 0 &&
           (state == 'Z' || state == 'X') && threads <= 1;
}

/* If given a thread id, attach to the whole process it belongs to. */
static pid_t thread_group_of(pid_t pid)
{
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    int tgid = -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "Tgid: %d", &tgid) == 1)
            break;
    fclose(f);
    return tgid;
}

int target_attach(struct target *t, pid_t pid, char *err, size_t errlen)
{
    memset(t, 0, sizeof *t);

    pid_t tgid = thread_group_of(pid);
    if (tgid <= 0) {
        snprintf(err, errlen, "no such process: %d", (int)pid);
        return -1;
    }
    if (tgid == getpid()) {
        snprintf(err, errlen, "cannot trace myself");
        return -1;
    }
    t->pid = tgid;

    /* Repeat until a pass finds nothing new, to catch racing thread creation. */
    for (int pass = 0; pass < 8; pass++) {
        int n = seize_new_threads(t);
        if (n < 0 && is_zombie(tgid)) {
            snprintf(err, errlen, "process %d has exited (zombie)", (int)tgid);
            return -1;
        }
        if (n < 0) {
            snprintf(err, errlen, "cannot attach to %d: %s%s", (int)tgid,
                     strerror(errno),
                     errno == EPERM
                         ? "\n(need the same user or root; check "
                           "/proc/sys/kernel/yama/ptrace_scope; a process can "
                           "only have one tracer)"
                         : "");
            return -1;
        }
        target_pause(t);
        if (n == 0)
            break;
    }
    if (t->nthreads == 0) {
        snprintf(err, errlen, "process %d exited during attach", (int)tgid);
        return -1;
    }

    char state;
    long threads;
    process_stat(tgid, &state, &threads, &t->started);

    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", (int)tgid);
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(t->comm, sizeof t->comm, f))
            t->comm[strcspn(t->comm, "\n")] = '\0';
        fclose(f);
    }
    target_load_maps(t);
    return 0;
}

void target_detach(struct target *t)
{
    if (t->copy) { /* nothing is traced */
        snapshot_free(t->copy);
        t->copy = NULL;
        t->nthreads = 0;
    }
    if (t->nthreads)
        target_pause(t); /* PTRACE_DETACH requires a ptrace-stop */
    for (size_t i = 0; i < t->nthreads; i++)
        if (t->threads[i].stopped)
            ptrace(PTRACE_DETACH, t->threads[i].tid, 0,
                   (void *)(long)t->threads[i].pending_sig);
    /* anything that would not stop is detached by the kernel when we exit */
    free(t->threads);
    free(t->maps);
    t->threads = NULL;
    t->maps = NULL;
    t->nthreads = t->nmaps = 0;
}

int target_getregs(struct target *t, pid_t tid, struct user_regs_struct *r)
{
    struct thread *th = target_thread(t, tid);
    if (!th || !th->stopped)
        return -1;
    if (t->copy) {
        *r = th->regs;
        return th->no_regs ? -1 : 0;
    }
    return ptrace(PTRACE_GETREGS, tid, 0, r) == 0 ? 0 : -1;
}

int target_getfpregs(struct target *t, pid_t tid, struct fpregs *r)
{
    struct thread *th = target_thread(t, tid);
    if (!th || !th->stopped)
        return -1;
    if (t->copy) {
        *r = th->fp;
        return th->no_fp ? -1 : 0;
    }
    return fpregs_read(tid, r);
}

void target_read(struct target *t, uint64_t addr, uint8_t *buf, uint8_t *ok,
                 size_t len)
{
    if (t->copy) {
        snapshot_read(t, addr, buf, ok, len);
        return;
    }
    memset(buf, 0, len);
    memset(ok, 0, len);

    pid_t tid = 0;
    for (size_t i = 0; i < t->nthreads && !tid; i++)
        if (t->threads[i].stopped)
            tid = t->threads[i].tid; /* threads share the address space */
    if (!tid)
        return;

    size_t done = 0;
    while (done < len) {
        uint64_t a = addr + done;
        uint64_t word_addr = a & ~(uint64_t)7;
        size_t skip = a - word_addr;
        size_t n = 8 - skip;
        if (n > len - done)
            n = len - done;

        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tid, (void *)word_addr, 0);
        if (!(word == -1 && errno)) {
            memcpy(buf + done, (uint8_t *)&word + skip, n);
            memset(ok + done, 1, n);
        }
        done += n;
    }
}

/* One copy of each distinct name, kept for the life of the program, so that
 * mappings can be copied freely. */
static const char *intern(const char *name)
{
    static char **pool;
    static size_t n, cap;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(pool[mid], name);
        if (!c)
            return pool[mid];
        if (c < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (n == cap) {
        size_t more = cap ? cap * 2 : 64;
        char **p = realloc(pool, more * sizeof *p);
        if (!p)
            return "";
        pool = p;
        cap = more;
    }
    char *copy = strdup(name);
    if (!copy)
        return "";
    memmove(pool + lo + 1, pool + lo, (n - lo) * sizeof *pool);
    pool[lo] = copy;
    n++;
    return copy;
}

void target_load_maps(struct target *t)
{
    char path[64], *line = NULL;
    size_t size = 0;
    if (t->copy)
        return; /* the maps are part of the snapshot */
    /* use a live tid: /proc/pid/maps is empty once the main thread exits */
    pid_t tid = t->nthreads ? t->threads[t->nthreads - 1].tid : t->pid;
    snprintf(path, sizeof path, "/proc/%d/task/%d/maps", (int)t->pid, (int)tid);
    FILE *f = fopen(path, "r");
    t->nmaps = 0;
    if (!f)
        return;

    while (getline(&line, &size, f) > 0) {
        struct mapping m = { .name = "" };
        int name_at = 0;
        if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %4s %" SCNx64 " %*s %*s %n",
                   &m.start, &m.end, m.perms, &m.offset, &name_at) < 4)
            continue;
        line[strcspn(line, "\n")] = '\0';
        if (name_at)
            m.name = intern(line + name_at);
        if (t->nmaps == t->capmaps) {
            size_t cap = t->capmaps ? t->capmaps * 2 : 64;
            struct mapping *p = realloc(t->maps, cap * sizeof *p);
            if (!p)
                break;
            t->maps = p;
            t->capmaps = cap;
        }
        t->maps[t->nmaps++] = m;
    }
    free(line);
    fclose(f);
}

int mapping_readable(const struct mapping *m)
{
    if (m->perms[0] != 'r' || !strncmp(m->name, "[vvar", 5) ||
        !strcmp(m->name, "[vsyscall]"))
        return 0;
    /* reading a device mapping can have side effects */
    if (!strncmp(m->name, "/dev/", 5) && strncmp(m->name, "/dev/shm/", 9) &&
        strncmp(m->name, "/dev/zero", 9))
        return 0;
    return 1;
}

const struct mapping *target_find_map(const struct target *t, uint64_t addr)
{
    for (size_t i = 0; i < t->nmaps; i++)
        if (addr >= t->maps[i].start && addr < t->maps[i].end)
            return &t->maps[i];
    return NULL;
}
