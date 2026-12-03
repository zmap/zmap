# Standalone unit-test build for ja4ts formatter and target-port parsing.
# Usage: make -C test/unit run

CC      ?= cc
CFLAGS  ?= -Wall -Wextra -std=c99 -g -O0
SRCDIR  := ../../src
LIBDIR  := ../../lib

test_ja4ts: test_ja4ts.c $(SRCDIR)/probe_modules/module_tcp_synscan.c $(SRCDIR)/probe_modules/module_tcp_synscan.h
	$(CC) $(CFLAGS) -I$(SRCDIR) -DJA4TS_UNIT_TEST test_ja4ts.c -o test_ja4ts

PORTS_DEPS = $(SRCDIR)/ports.c $(SRCDIR)/ports.h $(SRCDIR)/state.h \
	     $(LIBDIR)/logger.c $(LIBDIR)/xalloc.c $(LIBDIR)/pbm.c $(LIBDIR)/lockfd.c

test_ports: test_ports.c $(PORTS_DEPS)
	$(CC) $(CFLAGS) -D_DEFAULT_SOURCE -I$(SRCDIR) -I$(LIBDIR) test_ports.c \
	    $(SRCDIR)/ports.c $(LIBDIR)/logger.c $(LIBDIR)/xalloc.c \
	    $(LIBDIR)/pbm.c $(LIBDIR)/lockfd.c -lm -pthread -o test_ports

run: test_ja4ts test_ports
	./test_ja4ts
	./test_ports

clean:
	rm -f test_ja4ts test_ports

.PHONY: run clean
