/* cfg.h - the control-flow graph of one function, and its layout as text. */
#ifndef CFG_H
#define CFG_H

#include "target.h"

#define CFG_MAX_BLOCKS 400
#define CFG_MAX_INSNS 8000
#define CFG_BOX_LINES 10 /* instructions shown in a box before eliding */

enum edge_kind { E_FALL, E_JUMP, E_TRUE, E_FALSE };

struct block {
    uint64_t start, end, last; /* end is past it; last is the final insn */
    int ninsn;
    int nsucc;
    int succ[2];
    enum edge_kind kind[2];
    int back[2];       /* the edge closes a loop */
    int unknown;       /* ends in a jump whose target cannot be known */
    int returns;
    uint64_t leaves;   /* jumps out of the function to here, or 0 */
    /* layout */
    int layer, x, y, w, h;
    /* what each line inside the box stands for: an instruction, the first of
     * those left out, or (end) a remark */
    int nlines;
    uint64_t line_addr[CFG_BOX_LINES + 2];
};

/* one character of the drawing: either text or a join of line directions */
enum { L_UP = 1, L_RIGHT = 2, L_DOWN = 4, L_LEFT = 8 };
enum cell_style {
    S_TEXT, S_BOX, S_JUMP, S_TRUE, S_FALSE, S_BACK, S_HEADING
};

struct cell {
    char ch;       /* 0 if this is a line or blank */
    uint8_t lines; /* L_* bits */
    uint8_t style;
};

struct cfg {
    uint64_t start, end;
    char name[128];
    struct block *b; /* in address order; b[0] is the entry */
    int n;
    struct cell *cells; /* width * height, after cfg_layout */
    int width, height;
};

/* Builds the graph of the function containing addr. Returns 0, or -1 with the
 * reason in err. */
int  cfg_build(struct target *t, uint64_t addr, struct cfg *g, char *err,
               size_t errlen);
int  cfg_layout(struct target *t, struct cfg *g);
/* The line inside block b that shows the instruction at addr, or -1. */
int  cfg_line_of(const struct block *b, uint64_t addr);
/* Index of the block containing addr, or -1. */
int  cfg_block_at(const struct cfg *g, uint64_t addr);
void cfg_free(struct cfg *g);

#endif
