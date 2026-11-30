/* Test target: a small file mapped far past its end, so that nearly all of the
 * mapping cannot be read. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void)
{
    int fd = memfd_create("zzq-eof", 0);
    if (fd < 0 || ftruncate(fd, 4096) != 0)
        return 1;
    size_t size = (size_t)64 << 30;
    char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED)
        return 1;
    strcpy(p, "zzq-start-of-mapping");
    printf("ready %p\n", (void *)p);
    fflush(stdout);
    pause();
    return 0;
}
