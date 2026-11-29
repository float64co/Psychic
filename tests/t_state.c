/* Test target with known data: a counter, strings, and a known call chain. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NI __attribute__((noinline, noclone))

volatile unsigned long counter;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int sink;
static char *keep[8];

static void *tick(void *a)
{
    for (;;) {
        counter++;
        usleep(1000);
    }
    return a;
}

static NI void leaf_sleep(void)
{
    for (;;) { /* a signal ends one sleep, not the call chain */
        sleep(1000);
        sink++;
    }
}
static NI void middle(int n)
{
    char buf[64];
    snprintf(buf, sizeof buf, "depth %d", n);
    sink += buf[0];
    if (n)
        middle(n - 1);
    else
        leaf_sleep();
    sink++;
}

static NI void locker(void) { pthread_mutex_lock(&lock); sink++; }
static void *t_lock(void *a) { locker(); sink++; return a; }

static NI void in_handler(void) { pause(); sink++; }
static void handler(int s) { (void)s; in_handler(); sink++; }
static void *t_signal(void *a)
{
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
    sink++;
    return a;
}

/* SIGUSR2 makes a string that did not exist before */
static char *later;
static void appear(int s)
{
    (void)s;
    memcpy(later, "zzq-appeared-", 13);
    memcpy(later + 13, "later", 6);
}

/* built at run time, so each string appears only where it is put */
static void plant(void)
{
    for (int i = 0; i < 6; i++)
        keep[i] = calloc(128, 1);
    snprintf(keep[0], 128, "zzq-%s", "ascii-marker");
    snprintf(keep[1], 128, "zzq-%s", "utf8 caf\xc3\xa9");
    const char *wide = "zzq-wide-marker";
    for (int i = 0; wide[i]; i++)
        keep[2][1 + 2 * i] = wide[i];
    for (int i = 3; i < 6; i++)
        snprintf(keep[i], 128, "zzq-%s", "dupe");
    keep[6] = calloc(10001, 1);
    memset(keep[6], 'L', 10000);
    memcpy(keep[6], "zzq-long-", 9);
}

int main(void)
{
    pthread_t t[3];
    plant();
    later = calloc(64, 1);
    signal(SIGUSR2, appear);
    pthread_mutex_lock(&lock);
    pthread_create(&t[0], 0, tick, 0);
    pthread_create(&t[1], 0, t_lock, 0);
    pthread_create(&t[2], 0, t_signal, 0);
    usleep(100000); /* let the threads reach their blocking calls */
    printf("ready %p\n", (void *)&counter);
    fflush(stdout);
    middle(3);
    return 0;
}
