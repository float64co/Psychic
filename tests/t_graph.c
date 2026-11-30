/* Test target with functions of known shape, written in assembly so that the
 * compiler cannot rearrange them. */
#include <stdio.h>
#include <unistd.h>

#define FUNCTION(name, body)                     \
    __asm__(".text\n"                            \
            ".globl " #name "\n"                 \
            ".type " #name ",@function\n"        \
            #name ":\n" body                     \
            ".size " #name ", .-" #name "\n")

/* five blocks: a diamond, then a loop, then the exit */
FUNCTION(zzq_flow,
         "  test %rdi, %rdi\n"
         "  je 1f\n"
         "  mov $1, %rax\n"
         "  jmp 2f\n"
         "1: mov $2, %rax\n"
         "2: dec %rax\n"
         "  jne 2b\n"
         "  ret\n");

/* a jump whose destination cannot be known, and unreachable padding */
FUNCTION(zzq_indirect,
         "  lea 1f(%rip), %rax\n"
         "  jmp *%rax\n"
         "  nop\n"
         "  nop\n"
         "1: ret\n");

/* one long block: every instruction of it is to be listed */
FUNCTION(zzq_long,
         "  .rept 200\n"
         "  inc %rax\n"
         "  .endr\n"
         "  ret\n");

void zzq_flow(long);
void zzq_indirect(void);

#define NI __attribute__((noinline, noclone))
static volatile int sink;
static void (*volatile pointer)(void);

NI void leaf(void) { pause(); sink++; }
NI void middle(void) { leaf(); sink++; }
NI void other(void) { sink++; }
NI void top(void)
{
    zzq_flow(sink);
    zzq_indirect();
    if (pointer)
        pointer(); /* through a pointer: not a known callee */
    other();
    puts("ready 0");
    fflush(stdout);
    middle();
    leaf();
    sink++;
}

int main(void)
{
    top();
    return 0;
}
