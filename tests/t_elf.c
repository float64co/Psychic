/* Test target for tampered section headers; see tamper.py. */
#include <stdio.h>
#include <unistd.h>

/* room inside a loaded segment for a fake symbol table */
__attribute__((used)) const char hole[8192] = "HOLEHOLE";

__attribute__((noinline)) void payload(void)
{
    puts("ready 0");
    fflush(stdout);
    pause();
    puts("after");
}

int main(void)
{
    payload();
    return 0;
}
