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

UPNP_DEPS = $(SRCDIR)/probe_modules/module_upnp.c \
	    $(SRCDIR)/probe_modules/packet.c $(SRCDIR)/probe_modules/packet.h \
	    $(SRCDIR)/probe_modules/probe_modules.h $(SRCDIR)/fieldset.c \
	    $(SRCDIR)/fieldset.h $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c \
	    $(LIBDIR)/lockfd.c

test_upnp: test_upnp.c $(UPNP_DEPS)
	$(CC) $(CFLAGS) -std=gnu11 -D_DEFAULT_SOURCE -I$(SRCDIR) -I$(LIBDIR) \
	    test_upnp.c $(SRCDIR)/probe_modules/module_upnp.c \
	    $(SRCDIR)/fieldset.c $(SRCDIR)/probe_modules/packet.c \
	    $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c $(LIBDIR)/lockfd.c \
	    -lunistring -lm -o test_upnp

NTP_DEPS = $(SRCDIR)/probe_modules/module_ntp.c \
	    $(SRCDIR)/probe_modules/module_ntp.h \
      
ICMP_ECHO_TIME_DEPS = $(SRCDIR)/probe_modules/module_icmp_echo_time.c \
	    $(SRCDIR)/probe_modules/packet.c $(SRCDIR)/probe_modules/packet.h \
	    $(SRCDIR)/probe_modules/probe_modules.h $(SRCDIR)/fieldset.c \
	    $(SRCDIR)/fieldset.h $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c \
	    $(LIBDIR)/lockfd.c

test_ntp: test_ntp.c $(NTP_DEPS)
	$(CC) $(CFLAGS) -std=gnu11 -D_DEFAULT_SOURCE -I$(SRCDIR) -I$(LIBDIR) \
	    test_ntp.c $(SRCDIR)/probe_modules/module_ntp.c \
	    $(SRCDIR)/fieldset.c $(SRCDIR)/probe_modules/packet.c \
	    $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c $(LIBDIR)/lockfd.c \
	    -lunistring -lm -o test_ntp
      
test_icmp_echo_time: test_icmp_echo_time.c $(ICMP_ECHO_TIME_DEPS)
	$(CC) $(CFLAGS) -std=gnu11 -D_DEFAULT_SOURCE -I$(SRCDIR) -I$(LIBDIR) \
	    test_icmp_echo_time.c $(SRCDIR)/probe_modules/module_icmp_echo_time.c \
	    $(SRCDIR)/fieldset.c $(SRCDIR)/probe_modules/packet.c \
	    $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c $(LIBDIR)/lockfd.c \
	    -lunistring -lm -o test_icmp_echo_time

FILTER_DEPS = $(SRCDIR)/filter.c $(SRCDIR)/filter.h $(SRCDIR)/parser.y \
	    $(SRCDIR)/lexer.l $(SRCDIR)/expression.c $(SRCDIR)/expression.h \
	    $(SRCDIR)/fieldset.c $(SRCDIR)/fieldset.h $(LIBDIR)/xalloc.c \
	    $(LIBDIR)/logger.c $(LIBDIR)/lockfd.c

test_filter: test_filter.c $(FILTER_DEPS)
	byacc -d -o parser.c $(SRCDIR)/parser.y
	flex -o lexer.c --header-file=lexer.h $(SRCDIR)/lexer.l
	$(CC) $(CFLAGS) -std=gnu11 -D_DEFAULT_SOURCE -I. -I$(SRCDIR) -I$(LIBDIR) \
	    test_filter.c parser.c lexer.c $(SRCDIR)/filter.c \
	    $(SRCDIR)/expression.c $(SRCDIR)/fieldset.c \
	    $(LIBDIR)/xalloc.c $(LIBDIR)/logger.c $(LIBDIR)/lockfd.c \
	    -lunistring -lm -o test_filter

run: test_ja4ts test_ports test_upnp test_icmp_echo_time test_ntp test_filter
	./test_ja4ts
	./test_ports
	./test_upnp
	./test_icmp_echo_time
	./test_ntp
	./test_filter

clean:
	rm -f test_ja4ts test_ports test_upnp test_icmp_echo_time test_ntp \
	    test_filter parser.c parser.h lexer.c lexer.h

.PHONY: run clean
