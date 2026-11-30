/* Hostile call frame instructions must not cause undefined behaviour. This
 * includes unwind.c to reach its internals; the sanitizer does the checking. */
#include "../src/unwind.c"

#include <stdio.h>

int main(void)
{
    static struct fde f;
    f.cie.code_align = 1;
    f.cie.data_align = -8;
    /* each instruction that scales an operand, with the largest operand */
#define HUGE_U 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
#define HUGE_S 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00
    static const uint8_t program[] = {
        0x83, HUGE_U,          /* offset */
        0x05, 3, HUGE_U,       /* offset_extended */
        0x11, 3, HUGE_S,       /* offset_extended_sf */
        0x14, 3, HUGE_U,       /* val_offset */
        0x15, 3, HUGE_S,       /* val_offset_sf */
        0x12, 7, HUGE_S,       /* def_cfa_sf */
        0x13, HUGE_S,          /* def_cfa_offset_sf */
    };
    struct cursor c = { program, program + sizeof program, 0, 0 };
    struct row row;
    memset(&row, 0, sizeof row);
    if (run(NULL, &f, c, 0, 100, &row, NULL) != 0) {
        puts("  FAIL: instructions rejected");
        return 1;
    }
    return 0;
}
