CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  ?= -lncursesw -ltinfo -lcapstone
PREFIX  ?= /usr
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man

psychic: main.o target.o picker.o scan.o strview.o snapshot.o fpregs.o fpview.o \
         symbols.o disasm.o unwind.o stackview.o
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
main.o strview.o: strview.h

install: psychic psychic.1
	install -Dm755 psychic $(DESTDIR)$(BINDIR)/psychic
	install -Dm644 psychic.1 $(DESTDIR)$(MANDIR)/man1/psychic.1

clean:
	rm -f psychic *.o

.PHONY: install clean
