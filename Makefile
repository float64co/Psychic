CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  ?= -lncursesw -ltinfo -lcapstone
PREFIX  ?= /usr
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man

psychic: main.o target.o picker.o scan.o strview.o snapshot.o fpregs.o fpview.o \
         symbols.o disasm.o unwind.o stackview.o readable.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

main.o target.o picker.o scan.o strview.o snapshot.o: target.h
main.o target.o scan.o snapshot.o: snapshot.h
main.o picker.o strview.o fpview.o: ui.h
main.o target.o picker.o scan.o strview.o snapshot.o fpview.o fpregs.o: fpregs.h
main.o fpview.o: fpview.h
fpview.o: target.h
main.o symbols.o disasm.o unwind.o stackview.o: target.h fpregs.h
main.o symbols.o disasm.o unwind.o stackview.o: symbols.h
main.o disasm.o: disasm.h
unwind.o stackview.o: unwind.h
main.o stackview.o: stackview.h
stackview.o: ui.h
scan.o strview.o: scan.h
readable.o strview.o: readable.h
main.o strview.o: strview.h

install: psychic psychic.1
	install -Dm755 psychic $(DESTDIR)$(BINDIR)/psychic
	install -Dm644 psychic.1 $(DESTDIR)$(MANDIR)/man1/psychic.1

# Tests. The library tests are built apart from the program, with sanitizers
# (make test SANITIZE= turns those off).
SANITIZE   ?= -fsanitize=address,undefined
TEST_FLAGS  = -O1 -g -Wall -Wextra -I.
CORE        = target.c snapshot.c symbols.c disasm.c unwind.c scan.c fpregs.c \
              readable.c
T           = tests/build
TARGETS     = $T/t_state $T/t_spin $T/t_elf $T/t_elf.text $T/t_elf.dynsym \
              $T/t_elf.moved

test: $T/run $(TARGETS) psychic
	$T/run $T
	tests/ui.sh ./psychic $T/t_state

$T/run: tests/run.c $(CORE) $(wildcard *.h) | $T
	$(CC) $(TEST_FLAGS) $(SANITIZE) -o $@ tests/run.c $(CORE) -lcapstone

# the targets need exactly these options, whatever CFLAGS says
$T/t_state: tests/t_state.c | $T
	$(CC) -O2 -fomit-frame-pointer -pthread -o $@ $<
$T/t_spin: tests/t_spin.c | $T
	$(CC) -O1 -o $@ $<
$T/t_elf: tests/t_elf.c | $T
	$(CC) -O1 -fno-pie -no-pie -o $@ $<
$T/t_elf.%: $T/t_elf tests/tamper.py
	python3 -I tests/tamper.py $< $@ $*

$T:
	mkdir -p $@

clean:
	rm -f psychic *.o
	rm -rf $T

.PHONY: install clean test
