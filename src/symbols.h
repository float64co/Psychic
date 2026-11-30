/* symbols.h - names for addresses, from the ELF images the target has mapped. */
#ifndef SYMBOLS_H
#define SYMBOLS_H

#include "target.h"

struct symhit {
    const char *name, *module;
    uint64_t start, size; /* size is 0 if the symbol does not record one */
    uint64_t offset;      /* of the looked-up address from start */
};

/* Call after the target's mappings may have changed. */
void sym_maps_changed(void);
void sym_free(void);

/* Source file and line of the code at addr, if there is debug information. */
int  sym_source(struct target *t, uint64_t addr, const char **file,
                unsigned *line);
/* The text of that line, if the source file can be found. */
int  sym_source_text(struct target *t, const char *file, unsigned line,
                     char *out, size_t len);
/* Calls fn for every function symbol of every module, in address order. */
typedef void (*sym_visit)(uint64_t addr, const char *module, const char *name,
                          void *arg);
void sym_functions(struct target *t, sym_visit fn, void *arg);

/* Returns 0 if addr lies inside a known symbol. C++ names come demangled. */
int  sym_lookup(struct target *t, uint64_t addr, struct symhit *hit);
int  sym_find(struct target *t, const char *name, uint64_t *addr);
/* Name of the import that is bound through the GOT slot, or NULL. */
const char *sym_got_name(struct target *t, uint64_t slot);
/* Address of the .eh_frame_hdr covering pc in the target, or 0. */
uint64_t sym_eh_frame_hdr(struct target *t, uint64_t pc);
/* Loads every module and looks for ELF section headers that contradict what is
 * actually loaded. Writes one line per offending module to out and returns how
 * many there are. */
int  sym_check(struct target *t, char *out, size_t len);
/* "libc.so.6!read+0x12", else "mapping+0x34", else "" if unmapped. */
void sym_describe(struct target *t, uint64_t addr, char *out, size_t len);

#endif
