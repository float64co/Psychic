/* target.h - ptrace control of one process (all of its threads). */
#ifndef TARGET_H
#define TARGET_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/user.h>

#include "fpregs.h"

struct thread {
    pid_t tid;
    int stopped;      /* in a ptrace-stop: registers/memory are readable */
    int group_stop;   /* job-control stopped (SIGSTOP and friends) */
    int pending_sig;  /* signal to deliver when next resumed */
    int stepping;
    struct user_regs_struct regs; /* saved copy, snapshots only */
    int no_regs;
    struct fpregs fp; /* saved copy, snapshots only */
    int no_fp;
};

struct mapping {
    uint64_t start, end, offset;
    char perms[5];
    const char *name; /* never NULL; shared, and valid for the whole run */
};

struct target {
    pid_t pid;
    char comm[64];
    uint64_t started; /* tells apart processes that reuse a pid */

    struct thread *threads;
    size_t nthreads, capthreads;

    struct mapping *maps;
    size_t nmaps, capmaps;

    int want_run;     /* user asked for the target to be running */
    int fault;        /* a fatal-looking signal arrived while running */
    int changed;      /* something happened; redraw and reload */
    char event[160];  /* last notable event, for the status line */

    /* Non-NULL for a snapshot: nothing is traced and reads come from here. */
    struct memcopy *copy;
};

int  target_attach(struct target *t, pid_t pid, char *err, size_t errlen);
void target_detach(struct target *t);
/* Nonzero if pid now belongs to a process other than the one that started at
 * the given time. Zero if it is the same one, or there is none. */
int  target_replaced(pid_t pid, uint64_t started);

void target_poll(struct target *t);     /* process pending wait events */
void target_pause(struct target *t);
void target_continue(struct target *t);
void target_step(struct target *t, pid_t tid);

struct thread *target_thread(struct target *t, pid_t tid);
int    target_getregs(struct target *t, pid_t tid, struct user_regs_struct *r);
int    target_getfpregs(struct target *t, pid_t tid, struct fpregs *r);
/* Reads len bytes via PTRACE_PEEKDATA. ok[i] says whether buf[i] is valid. */
void   target_read(struct target *t, uint64_t addr, uint8_t *buf, uint8_t *ok,
                   size_t len);
void   target_load_maps(struct target *t);
const struct mapping *target_find_map(const struct target *t, uint64_t addr);
/* Worth reading in bulk: readable, and not a device or kernel special. */
int    mapping_readable(const struct mapping *m);

#endif
