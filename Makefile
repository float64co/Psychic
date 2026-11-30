CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  ?= -lncursesw -ltinfo -lcapstone -lz -lstdc++
PREFIX  ?= /usr
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man

psychic: src/main.o src/target.o src/picker.o src/scan.o src/strview.o \
         src/snapshot.o src/fpregs.o src/fpview.o src/symbols.o src/disasm.o \
         src/unwind.o src/stackview.o src/readable.o src/lines.o src/xref.o \
         src/listview.o src/cfg.o src/callgraph.o src/graphview.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

src/main.o src/target.o src/picker.o src/scan.o src/strview.o \
src/snapshot.o: src/target.h
src/main.o src/target.o src/scan.o src/snapshot.o: src/snapshot.h
src/main.o src/picker.o src/strview.o src/fpview.o: src/ui.h
src/main.o src/target.o src/picker.o src/scan.o src/strview.o \
src/snapshot.o src/fpview.o src/fpregs.o: src/fpregs.h
src/main.o src/fpview.o: src/fpview.h
src/fpview.o: src/target.h
src/main.o src/symbols.o src/disasm.o src/unwind.o src/stackview.o: src/target.h src/fpregs.h
src/main.o src/symbols.o src/disasm.o src/unwind.o src/stackview.o: src/symbols.h
src/symbols.o src/lines.o: src/lines.h
src/main.o src/disasm.o: src/disasm.h
src/unwind.o src/stackview.o: src/unwind.h
src/main.o src/stackview.o: src/stackview.h
src/stackview.o: src/ui.h
src/scan.o src/strview.o: src/scan.h
src/readable.o src/strview.o: src/readable.h
src/main.o src/strview.o: src/strview.h
src/xref.o src/listview.o: src/target.h src/fpregs.h src/disasm.h src/symbols.h src/xref.h
src/xref.o: src/snapshot.h
src/listview.o: src/ui.h
src/main.o src/listview.o: src/listview.h
src/cfg.o src/callgraph.o src/graphview.o: src/target.h src/fpregs.h
src/cfg.o src/callgraph.o: src/disasm.h src/symbols.h
src/cfg.o src/graphview.o: src/cfg.h
src/callgraph.o src/graphview.o: src/callgraph.h src/xref.h
src/callgraph.o: src/unwind.h
src/graphview.o: src/ui.h src/symbols.h
src/main.o src/graphview.o: src/graphview.h

install: psychic psychic.1
	install -Dm755 psychic $(DESTDIR)$(BINDIR)/psychic
	install -Dm644 psychic.1 $(DESTDIR)$(MANDIR)/man1/psychic.1

# Tests. The library tests are built apart from the program, with sanitizers
# (make test SANITIZE= turns those off).
SANITIZE   ?= -fsanitize=address,undefined -fno-sanitize-recover=all
TEST_FLAGS  = -O1 -g -Wall -Wextra -Isrc
CORE        = src/target.c src/snapshot.c src/symbols.c src/disasm.c src/unwind.c \
              src/scan.c src/fpregs.c \
              src/readable.c src/lines.c src/xref.c src/cfg.c src/callgraph.c
T           = tests/build
TARGETS     = $T/t_state $T/t_spin $T/t_elf $T/t_elf.text $T/t_elf.dynsym \
              $T/t_elf.moved $T/t_ref $T/t_ref.dwarf4 $T/t_ref.gz $T/t_eof $T/t_graph

test: $T/run $T/unit_unwind $(TARGETS) psychic
	$T/unit_unwind
	$T/run $T
	tests/ui.sh ./psychic $T/t_state

$T/run: tests/run.c $(CORE) $(wildcard src/*.h) | $T
	$(CC) $(TEST_FLAGS) $(SANITIZE) -o $@ tests/run.c $(CORE) -lcapstone -lz -lstdc++

$T/unit_unwind: tests/unit_unwind.c $(CORE) $(wildcard src/*.h) | $T
	$(CC) $(TEST_FLAGS) $(SANITIZE) -o $@ tests/unit_unwind.c \
	    $(filter-out src/unwind.c,$(CORE)) -lcapstone -lz -lstdc++

$T/t_graph: tests/t_graph.c | $T
	$(CC) -O1 -fno-inline -o $@ $<

$T/t_eof: tests/t_eof.c | $T
	$(CC) -O1 -o $@ $<

# the targets need exactly these options, whatever CFLAGS says
$T/t_state: tests/t_state.c | $T
	$(CC) -O2 -fomit-frame-pointer -pthread -o $@ $<
$T/t_spin: tests/t_spin.c | $T
	$(CC) -O1 -o $@ $<
$T/t_elf: tests/t_elf.c | $T
	$(CC) -O1 -fno-pie -no-pie -o $@ $<
# line information in each of the layouts the reader handles
$T/t_ref: tests/t_ref.c | $T
	$(CC) -g -O1 -o $@ $(CURDIR)/$<
$T/t_ref.dwarf4: tests/t_ref.c | $T
	$(CC) -gdwarf-4 -O1 -o $@ $(CURDIR)/$<
$T/t_ref.gz: tests/t_ref.c | $T
	$(CC) -g -gz -O1 -no-pie -o $@ $(CURDIR)/$<
$T/t_elf.%: $T/t_elf tests/tamper.py
	python3 -I tests/tamper.py $< $@ $*

$T:
	mkdir -p $@

clean:
	rm -f psychic src/*.o
	rm -rf $T

.PHONY: install clean test
