CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDLIBS  ?= -lncursesw -ltinfo

psychic: main.o target.o picker.o scan.o strview.o snapshot.o fpregs.o fpview.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

main.o target.o picker.o scan.o strview.o snapshot.o: target.h
main.o target.o scan.o snapshot.o: snapshot.h
main.o picker.o strview.o fpview.o: ui.h
main.o target.o picker.o scan.o strview.o snapshot.o fpview.o fpregs.o: fpregs.h
main.o fpview.o: fpview.h
fpview.o: target.h
scan.o strview.o: scan.h
main.o strview.o: strview.h

clean:
	rm -f psychic *.o

.PHONY: clean
