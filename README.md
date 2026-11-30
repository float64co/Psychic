# psychic

A curses viewer for the registers and memory of a running Linux process,
using ptrace. x86-64 only. It never writes to the target's memory or registers.

![psychic showing legible text gleaned from the memory of a running process](screenshot.png)
![psychic showing the registers, memory and mappings of a running process](screenshot2.png)
![psychic showing disassembly of a running process](screenshot3.png)

## Build and run

    sudo apt install libncurses-dev libcapstone-dev zlib1g-dev g++
    sudo apt install libc6-dbg    # optional: names and lines inside libc
    make
    ./psychic PID
    ./psychic          # choose from a list
    ./psychic -s PID   # keep the target stopped and control it

In the list, arrows (or j/k), PgUp, PgDn, Home and End move, Enter attaches,
`a` toggles other users' processes, `r` refreshes and `q` quits. A `!` marks a
process that runs your terminal; attaching to it needs a second Enter.

To install the program to `/usr/bin` and the man page to `/usr/share/man`:

    sudo make install

Use `PREFIX=/usr/local` to install under `/usr/local` instead.

To run the tests:

    make test

They need python3, and tmux for the interface check, which is skipped without it
or where Yama forbids attaching to a process that is not a child. They only
attach to processes they start themselves.

You need to be the same user as the target, or root. On distributions with
Yama (`/proc/sys/kernel/yama/ptrace_scope` = 1) attaching to a process that is
not your child needs `sudo`.

## Snapshot mode (default) and stop mode (-s)

By default the target is stopped only while its registers, mappings and
readable memory are copied, then detached. You browse the copy while the target
runs. `r` takes a new snapshot, and differences from the last one show in red.
The second row shows when it was taken and how long the target was paused.

The pause grows with the amount of memory in use, and `Esc` abandons a capture
that is taking too long. It is not invisible: some
system calls can return `EINTR` after being interrupted. The copy lives in
psychic's memory and is limited to half of what is available; beyond that it is
marked PARTIAL.

With `-s`, psychic stays attached and the target stays stopped until you press
`c`. Only this mode has continue, pause, step and crash trapping.

## Keys

| Key | Action |
|---|---|
| Tab / Shift-Tab | switch pane (registers, memory, mappings) |
| arrows, hjkl, PgUp, PgDn | move |
| Enter | view address in register / follow pointer / open mapping |
| Backspace, b | go back |
| g | go to an address (see below) |
| w | cycle hex dump / 8-byte words / disassembly |
| d | disassemble at rip |
| T | call stacks of all threads |
| x | what refers to the selected string, address, register or function |
| F | search all functions |
| G / C | control-flow graph / call graph |
| [ ] | previous / next mapping |
| v, V | strings view |
| f | floating-point and SIMD registers |
| c / p | continue / pause (`-s` only) |
| s | single-step the selected thread (`-s` only) |
| t | next thread |
| r | new snapshot (`-s`: reload) |
| P | back to the process list (Esc there returns) |
| ? | help |
| q | detach and quit |

Go-to expressions are sums and differences of registers, mapping names and
numbers: `rsp+20`, `rip-10`, `heap`, `libc.so.6+1000`, `main+1a`, `7ffd12340000`.
Numbers are always hexadecimal, so a symbol that looks like one (`add`) is read
as a number.

## Disassembly, symbols and call stacks

The memory pane's code view (`w`, or `d` to start at rip) shows Intel-syntax
disassembly of the bytes actually in memory, so JIT-generated and patched code
appears as it is. Calls, jumps and rip-relative operands are annotated with
symbol names, `name@plt` imports or the string they point to. Enter follows
them and `b` returns. Opening an address in executable memory shows it as code.

`T` lists every thread's call stack. Enter on a frame selects that thread and
shows its code. Stacks come from the unwind tables in `.eh_frame`; frames
marked `?` were guessed by following rbp. Inlined functions are not listed.

Names come from the `.symtab` and `.dynsym` tables of the mapped files, and from
separate debug files under `/usr/lib/debug/.build-id` when they are installed.
C++ names are demangled, without their parameter lists. A stripped library with
no debug file only has its exported names. Instruction boundaries before an
address with no known function are a best guess.

The code view also shows:

- a heading where each function starts;
- source file, line and text, if the binary has DWARF line information and the
  source file is present and readable by the target's own user;
- jump arrows in the margin, with `^` or `v` for jumps that leave the screen;
- at `rip`, what the operands currently hold, and the first three arguments of
  a call.

## Graphs

`G` draws the control-flow graph of the function at the cursor and `C` its call
graph. From 140 columns they sit beside the disassembly; on narrower terminals
they take the whole screen. `Tab` moves between panes, the same key or Esc
closes, and `b` goes back.

**Control flow (`G`).** One box per basic block. Green lines are taken
branches, red lines the other way, cyan plain jumps or fall-through, and yellow
lines up the left close loops. `> here` marks where the selected thread is, or
will return to, and `o thread here` another thread. The selected block is the
cursor: arrows move between blocks and the code follows, and the reverse.
PgUp/PgDn and `<` `>` scroll, and Enter goes to the code. Clicking an
instruction in a box selects it and shows it in the code beside the graph;
clicking a box's border selects the block's first instruction. Drag the
background to move the drawing; it cannot be dragged away out of the pane.

**Call graph (`C`).** Trees of what this function calls and what calls it.
Right opens a node, Left closes it, Enter shows the code (for a caller, the
call itself). `>` marks functions on the selected thread's stack and `o` on
others.

Limits: these show what the code could do, not what it did. Jumps and calls
through pointers, including many `switch` statements and C++ virtual methods,
have destinations that cannot be known; they are labelled, not guessed. So a
function called only through a pointer, such as `main`, shows no direct caller.
A graph needs a function symbol with a size, and very large functions are
refused.

## References: from a string to the code that uses it

`x` lists what refers to the selected item: instructions that mention it and
words that hold a pointer to it. From the strings view, select a line and press
`x`; Enter on a result shows that code or data, and `b` returns to the list.
`x` on a pointer in the list goes one link further, looking for what points at
or just before it, so a heap string can be followed to its struct, then to a
global, then to the code using that global. In the code view, `x` lists callers
of the current function.

This shows who refers to something now, not who wrote it. A string assembled at
run time may have no code reference, and addresses computed in several steps are
not found.

`F` lists every known function; type to filter, then Enter twice to open one.

## Floating-point and SIMD registers

`f` shows the selected thread's x87/MMX registers, MXCSR, the XMM, YMM or ZMM
registers (whichever the system supports) and the AVX-512 mask registers.
`w` cycles the vector format: hex, f32, f64, i32, bytes. `v` goes to the
strings view. Arrows and PgUp/PgDn
scroll, `t` changes thread, and `f`, `b` or Esc go back.

## Tampered ELF headers

Section headers can be made to disagree with what the loader really uses, so
that static tools show false code or names
([example](https://float64co.github.io/dirtyelf.txt)). psychic takes code and
imported names from memory. If a mapped file's section headers point away from
the loaded bytes, or at different dynamic tables, a warning lists the file and
`!ELF` stays on the second row; `!` shows the warning again.

`.symtab` is never loaded, so it cannot be checked and its names can be forged
without any warning.

## Mouse

The wheel scrolls whatever is under the pointer, and a click selects: a string,
byte, instruction, register, mapping, stack frame or process. Clicking never
attaches or follows anything; that still takes Enter. To select text for copying,
hold Shift while dragging (in most terminals).

## Strings view

psychic starts in this view; `v` or `V` switches between it and the registers
and memory view. It lists the strings found in readable memory, with address,
region and encoding. The line above the list ends with the size of the listed strings and of
all extracted strings, as text bytes in SI units (1 kB = 1000 bytes). The selected string is shown in full underneath.

| Key | Action |
|---|---|
| arrows, PgUp, PgDn, Home, End | move; left/right scrolls long strings |
| / | search (case-insensitive); Esc clears it and centers the selected string |
| m | region: live (default), all, heap, stack, anonymous, file data, code |
| w | readable text only (default) or all text |
| n | only strings that appeared since the last refresh |
| u | list each distinct string once, with a copy count |
| + / - | change the minimum length (default 4, lowest 3) |
| Enter | show the string in the memory view |
| r | rescan |
| v, V, b, Esc | registers and memory view (Esc clears a search first) |

It finds ASCII and UTF-8, plus UTF-16LE limited to ASCII characters. Strings
are split at line breaks and every 4095 bytes. Other encodings, including
UCS-4, are not detected. Expect some noise from binary data. The list is a
list covers the current snapshot, and `r` takes a new one. With `-s` it is
marked STALE once the target has run. Memory is bulk-read through
`/proc/PID/mem`, which ptrace attachment permits.

By default the list shows readable text in live memory: the heap, stack and
anonymous mappings. "Readable" is a guess that keeps words, sentences, paths,
URLs and settings and drops binary fragments, so it can hide things such as keys
and hashes. Press `w` to see everything, and `m` for strings in binaries.

`n` compares with the previous scan: `r` first, then `n`. It compares text, not
addresses, so another copy of a string that already existed is not new.

Search matches are highlighted, and long lines scroll to show them.

## Behaviour worth knowing

The signal behaviour below applies to `-s` mode.

- SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT and SIGTRAP pause a running target
  so you can inspect it. The signal is delivered when you continue, step or quit.
- Other signals are passed straight through.
- A process can have only one tracer, so this will not attach alongside gdb or
  strace.
- Child processes created by fork are not traced.
- AMX tile registers are not shown.
