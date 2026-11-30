/* Test target for references, source lines and demangling. Line numbers of the
 * lines marked MARK are checked by run.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NI __attribute__((noinline, noclone))

const char literal[] = "zzq-literal-used-by-code";
const char *volatile sink;
char *global_ptr;
struct node {
    long pad[3];
    char *text;
} *node;

/* a C++ name, without needing a C++ compiler */
void hello(void) __asm__("_ZN3zzq6Widget5helloEi");
NI void hello(void) { sink = "from a method"; }

NI void use_literal(void)
{
    sink = literal; /* MARK */
}

int main(void)
{
    global_ptr = strdup("zzq-heap-string");
    node = calloc(1, sizeof *node);
    node->text = global_ptr;
    use_literal();
    hello();
    puts("ready 0");
    fflush(stdout);
    pause();
    use_literal();
    return 0;
}
