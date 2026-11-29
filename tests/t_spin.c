/* Test target: known FPU/SSE values and a two-instruction loop. */
#include <stdint.h>
#include <stdio.h>

static const float floats[4] = { 1.5f, 2.5f, 3.5f, 4.5f };
static const uint64_t one[2] = { 1, 1 };

int main(void)
{
    puts("ready 0");
    fflush(stdout);
    __asm__ volatile(
        "movups %0, %%xmm0\n\t"
        "movdqu %1, %%xmm2\n\t"
        "pxor %%xmm1, %%xmm1\n\t"
        "fldpi\n\t"
        "1: paddq %%xmm2, %%xmm1\n\t"
        "jmp 1b\n\t"
        :: "m"(floats), "m"(one));
    return 0;
}
