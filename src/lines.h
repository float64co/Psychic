/* lines.h - source line numbers from DWARF .debug_line. */
#ifndef LINES_H
#define LINES_H

#include <stdint.h>

struct linetable;

/* Reads the line table of the ELF file open on fd, or returns NULL. */
struct linetable *lines_load(int fd);
/* addr is as linked (without load bias). Returns 0 and sets file and line. */
int  lines_lookup(const struct linetable *t, uint64_t addr, const char **file,
                  unsigned *line);
void lines_free(struct linetable *t);

#endif
