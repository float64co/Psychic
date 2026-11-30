CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  ?= -lncursesw -ltinfo -lcapstone -lz -lstdc++
PREFIX  ?= /usr
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man

psychic: main.o target.o picker.o scan.o strview.o snapshot.o fpregs.o fpview.o \
         symbols.o disasm.o unwind.o stackview.o readable.o lines.o xref.o listview.o \
         cfg.o callgraph.o graphview.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

main.o target.o picker.o scan.o strview.o snapshot.o: target.h
main.o target.o scan.o snapshot.o: snapshot.h
main.o picker.o strview.o fpview.o: ui.h
main.o target.o picker.o scan.o strview.o snapshot.o fpview.o fpregs.o: fpregs.h
main.o fpview.o: fpview.h
fpview.o: target.h
main.o symbols.o disasm.o unwind.o stackview.o: target.h fpregs.h
main.o symbols.o disasm.o unwind.o stackview.o: symbols.h
symbols.o lines.o: lines.h
main.o disasm.o: disasm.h
unwind.o stackview.o: unwind.h
main.o stackview.o: stackview.h
stackview.o: ui.h
scan.o strview.o: scan.h
readable.o strview.o: readable.h
main.o strview.o: strview.h
xref.o listview.o: target.h fpregs.h disasm.h symbols.h xref.h
xref.o: snapshot.h
listview.o: ui.h
main.o listview.o: listview.h
cfg.o callgraph.o graphview.o: target.h fpregs.h
cfg.o callgraph.o: disasm.h symbols.h
cfg.o graphview.o: cfg.h
callgraph.o graphview.o: callgraph.h xref.h
callgraph.o: unwind.h
graphview.o: ui.h symbols.h
main.o graphview.o: graphview.h

install: psychic psychic.1
	install -Dm755 psychic $(DESTDIR)$(BINDIR)/psychic
	install -Dm644 psychic.1 $(DESTDIR)$(MANDIR)/man1/psychic.1

# Tests. The library tests are built apart from the program, with sanitizers
# (make test SANITIZE= turns those off).
SANITIZE   ?= -fsanitize=address,undefined -fno-sanitize-recover=all
TEST_FLAGS  = -O1 -g -Wall -Wextra -I.
CORE        = target.c snapshot.c symbols.c disasm.c unwind.c scan.c fpregs.c \
              readable.c lines.c xref.c cfg.c callgraph.c
T           = tests/build
TARGETS     = $T/t_state $T/t_spin $T/t_elf $T/t_elf.text $T/t_elf.dynsym \
              $T/t_elf.moved $T/t_ref $T/t_ref.dwarf4 $T/t_ref.gz $T/t_eof $T/t_graph

test: $T/run $T/unit_unwind $(TARGETS) psychic
	$T/unit_unwind
	$T/run $T
	tests/ui.sh ./psychic $T/t_state

$T/run: tests/run.c $(CORE) $(wildcard *.h) | $T
	$(CC) $(TEST_FLAGS) $(SANITIZE) -o $@ tests/run.c $(CORE) -lcapstone -lz -lstdc++

$T/unit_unwind: tests/unit_unwind.c $(CORE) $(wildcard *.h) | $T
	$(CC) $(TEST_FLAGS) $(SANITIZE) -o $@ tests/unit_unwind.c \
	    $(filter-out unwind.c,$(CORE)) -lcapstone -lz -lstdc++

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
	rm -f psychic *.o
	rm -rf $T

.PHONY: install clean test
