/* picker.c - choose a process from a list. */
#define _GNU_SOURCE
#include "ui.h"

#include <ctype.h>
#include <curses.h>
#include <dirent.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct proc {
    pid_t pid, ppid;
    uid_t uid;
    char state;
    int hosts_us; /* an ancestor of this program */
    char cmd[256];
};

struct list {
    struct proc *v;
    size_t n, cap;
};

/* Fills p from /proc. Returns -1 if the process is gone. */
static int read_status(pid_t pid, struct proc *p)
{
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    memset(p, 0, sizeof *p);
    p->pid = pid;
    while (fgets(line, sizeof line, f)) {
        unsigned uid;
        int ppid;
        if (sscanf(line, "State: %c", &p->state) == 1)
            continue;
        if (sscanf(line, "PPid: %d", &ppid) == 1)
            p->ppid = ppid;
        else if (sscanf(line, "Uid: %u", &uid) == 1)
            p->uid = uid;
    }
    fclose(f);
    return 0;
}

/* The command line, made safe to print. Empty for kernel threads. */
static void read_cmdline(struct proc *p)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cmdline", (int)p->pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    size_t n = fread(p->cmd, 1, sizeof p->cmd - 1, f);
    fclose(f);
    while (n && !p->cmd[n - 1])
        n--;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p->cmd[i];
        if (!c || isspace(c))
            p->cmd[i] = ' '; /* NULs separate the arguments */
        else if (!isprint(c))
            p->cmd[i] = '?';
    }
    p->cmd[n] = '\0';
}

static int by_pid(const void *a, const void *b)
{
    pid_t x = ((const struct proc *)a)->pid, y = ((const struct proc *)b)->pid;
    return (x > y) - (x < y);
}

/* Only our own processes unless all is set (or we are root). */
static void scan(struct list *l, int all)
{
    l->n = 0;
    DIR *d = opendir("/proc");
    if (!d)
        return;

    struct dirent *de;
    uid_t me = getuid();
    while ((de = readdir(d))) {
        char *end;
        long pid = strtol(de->d_name, &end, 10);
        struct proc p;
        if (*end || pid <= 0 || pid == getpid() || read_status(pid, &p) != 0)
            continue;
        if (!all && me != 0 && p.uid != me)
            continue;
        read_cmdline(&p);
        if (!p.cmd[0]) /* kernel threads and zombies cannot be traced */
            continue;
        if (l->n == l->cap) {
            size_t cap = l->cap ? l->cap * 2 : 128;
            struct proc *v = realloc(l->v, cap * sizeof *v);
            if (!v)
                break;
            l->v = v;
            l->cap = cap;
        }
        l->v[l->n++] = p;
    }
    closedir(d);
    if (l->n)
        qsort(l->v, l->n, sizeof *l->v, by_pid);

    /* Stopping an ancestor (shell, tmux, sshd...) can freeze this terminal. */
    pid_t up = getppid();
    for (int depth = 0; up > 0 && depth < 64; depth++) {
        struct proc key = { .pid = up }, parent;
        struct proc *hit =
            l->n ? bsearch(&key, l->v, l->n, sizeof *l->v, by_pid) : NULL;
        if (hit)
            hit->hosts_us = 1;
        if (read_status(up, &parent) != 0)
            break;
        up = parent.ppid;
    }
}

static void row(int y, int attr, const char *s)
{
    attron(attr);
    mvhline(y, 0, ' ', COLS);
    mvaddnstr(y, 0, s, COLS);
    attroff(attr);
}

static void draw_list(const struct list *l, int sel, int top, int rows,
                      int all, int can_cancel, const char *msg)
{
    erase();
    draw_title();
    char line[512];
    snprintf(line, sizeof line, " Select a process (%zu, %s)", l->n,
             all || getuid() == 0 ? "all users" : "yours");
    row(1, A_BOLD, line);
    row(2, COLOR_PAIR(C_TITLE) | A_BOLD, "     PID USER       S  COMMAND");

    for (int r = 0; r < rows && top + r < (int)l->n; r++) {
        const struct proc *p = &l->v[top + r];
        char user[32];
        const struct passwd *pw = getpwuid(p->uid);
        if (pw)
            snprintf(user, sizeof user, "%s", pw->pw_name);
        else
            snprintf(user, sizeof user, "%u", (unsigned)p->uid);
        snprintf(line, sizeof line, "%c%7d %-10.10s %c  %s",
                 p->hosts_us ? '!' : ' ', (int)p->pid, user, p->state, p->cmd);
        row(3 + r, top + r == sel ? A_REVERSE : A_NORMAL, line);
    }

    if (msg[0]) {
        attron(COLOR_PAIR(C_CHANGED) | A_BOLD);
        mvaddnstr(LINES - 2, 0, msg, COLS);
        attroff(COLOR_PAIR(C_CHANGED) | A_BOLD);
    }
    attron(A_DIM);
    mvaddnstr(LINES - 1, 0,
              can_cancel ? "arrows move  Enter attach  a all users  r refresh"
                           "  Esc back  q quit"
                         : "arrows move  Enter attach  a all users  r refresh"
                           "  q quit",
              COLS - 1);
    attroff(A_DIM);
    refresh();
}

pid_t pick_process(int confirm_hosts, int can_cancel, const char *error,
                   pid_t *selected,
                   const volatile sig_atomic_t *quit)
{
    struct list l = { 0 };
    char msg[400];
    int all = 0, sel = 0, top = 0, rescan = 1, dirty = 1;
    pid_t confirm = 0, result = 0;

    snprintf(msg, sizeof msg, "%s", error ? error : "");
    for (char *c = msg; *c; c++)
        if (*c == '\n')
            *c = ' ';

    while (!*quit) {
        if (rescan) {
            scan(&l, all);
            /* stay on the same process, or the nearest one after it */
            sel = 0;
            while (sel + 1 < (int)l.n && l.v[sel].pid < *selected)
                sel++;
            rescan = 0;
            dirty = 1;
        }

        int rows = LINES - 5 > 1 ? LINES - 5 : 1;
        if (sel >= (int)l.n)
            sel = (int)l.n - 1;
        if (sel < 0)
            sel = 0;
        if (sel < top)
            top = sel;
        if (sel >= top + rows)
            top = sel - rows + 1;
        if (l.n)
            *selected = l.v[sel].pid;
        if (dirty) {
            draw_list(&l, sel, top, rows, all, can_cancel, msg);
            dirty = 0;
        }

        int c = getch();
        if (c == ERR)
            continue;
        dirty = 1;
        if (c == KEY_RESIZE)
            continue;
        msg[0] = '\0';
        if (c != '\n' && c != '\r' && c != KEY_ENTER)
            confirm = 0;

        if (c == KEY_MOUSE) {
            struct mouse m;
            if (mouse_read(&m) != 0)
                continue;
            if (m.wheel) {
                long t = top, s = sel;
                wheel_scroll(m.wheel * WHEEL_STEP, (long)l.n, rows, &t, &s);
                top = (int)t;
                sel = (int)s;
            } else if (m.y >= 3 && m.y < 3 + rows && top + m.y - 3 < (int)l.n) {
                sel = top + m.y - 3; /* attaching still takes Enter */
            }
        } else if (c == 'q') {
            break;
        } else if (c == 27 && can_cancel) {
            result = -1;
            break;
        } else if (c == KEY_UP || c == 'k') {
            sel--;
        } else if (c == KEY_DOWN || c == 'j') {
            sel++;
        } else if (c == KEY_PPAGE) {
            sel -= rows;
        } else if (c == KEY_NPAGE) {
            sel += rows;
        } else if (c == KEY_HOME) {
            sel = 0;
        } else if (c == KEY_END) {
            sel = (int)l.n - 1;
        } else if (c == 'a') {
            all = !all;
            rescan = 1;
        } else if (c == 'r') {
            rescan = 1;
        } else if ((c == '\n' || c == '\r' || c == KEY_ENTER) && l.n) {
            const struct proc *p = &l.v[sel];
            if (confirm_hosts && p->hosts_us && confirm != p->pid) {
                confirm = p->pid;
                snprintf(msg, sizeof msg,
                         "! this process runs your terminal and stopping it may "
                         "hang. Enter again to attach");
            } else {
                result = p->pid;
                break;
            }
        }
    }
    free(l.v);
    return result;
}
