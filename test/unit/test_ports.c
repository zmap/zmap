/* Standalone unit tests for src/ports.c.
 *
 * Usage: make -C test/unit run
 *
 * parse_ports() fills struct port_conf::ports[] with one entry per target
 * port.  The array has 0xFFFF + 1 slots, and a "-p" definition may name more
 * ports than that (ranges repeat), so the definition has to be rejected
 * instead of written past the end of the array.
 */
#define _DEFAULT_SOURCE 1

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "state.h"
#include "pbm.h"
#include "ports.h"

static int failures = 0;

static void expect_eq_uint(unsigned expected, unsigned actual, const char *label)
{
	if (expected != actual) {
		fprintf(stderr, "FAIL %s: expected %u, got %u\n", label,
			expected, actual);
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
}

/* Call parse_ports() in a child process and report whether the definition was
 * rejected with a clean error (exit status 1) instead of being accepted. */
static void expect_rejected(const char *portdef, const char *label)
{
	/* The child may exit() from log_fatal() and flush our stdout buffer. */
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL %s: fork: %s\n", label, strerror(errno));
		failures++;
		return;
	}
	if (pid == 0) {
		struct port_conf *conf = calloc(1, sizeof(*conf));
		if (!conf) {
			_exit(2);
		}
		conf->port_bitmap = bm_init();
		freopen("/dev/null", "w", stderr);
		parse_ports(strdup(portdef), conf);
		/* Reaching this point means the definition was accepted. */
		_exit(conf->port_count > 0xFFFF ? 3 : 0);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "FAIL %s: waitpid: %s\n", label, strerror(errno));
		failures++;
		return;
	}
	if (WIFSIGNALED(status)) {
		fprintf(stderr, "FAIL %s: killed by signal %d\n", label,
			WTERMSIG(status));
		failures++;
	} else if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) {
		fprintf(stderr,
			"FAIL %s: expected the definition to be rejected (exit 1), got exit %d\n",
			label, WEXITSTATUS(status));
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
}

static void test_single_port(void)
{
	struct port_conf *conf = calloc(1, sizeof(*conf));
	conf->port_bitmap = bm_init();
	parse_ports(strdup("80"), conf);
	expect_eq_uint(1, conf->port_count, "single_port_count");
	expect_eq_uint(80, conf->ports[0], "single_port_value");
	free(conf->port_bitmap);
	free(conf);
}

static void test_ports_and_ranges(void)
{
	struct port_conf *conf = calloc(1, sizeof(*conf));
	conf->port_bitmap = bm_init();
	parse_ports(strdup("80,443,8000-8002"), conf);
	expect_eq_uint(5, conf->port_count, "ranges_count");
	expect_eq_uint(8000, conf->ports[2], "ranges_first_of_range");
	expect_eq_uint(8002, conf->ports[4], "ranges_last_of_range");
	free(conf->port_bitmap);
	free(conf);
}

/* 0xFFFF + 1 entries is exactly what the array holds; this must keep working. */
static void test_full_capacity_accepted(void)
{
	struct port_conf *conf = calloc(1, sizeof(*conf));
	conf->port_bitmap = bm_init();
	uint8_t *bitmap_before = conf->port_bitmap;
	parse_ports(strdup("1-65535,65535"), conf);
	expect_eq_uint(0xFFFF + 1, conf->port_count, "full_capacity_count");
	expect_eq_uint(0xFFFF, conf->ports[0xFFFF], "full_capacity_last");
	expect_eq_uint(bitmap_before == conf->port_bitmap, 1,
		       "full_capacity_bitmap_intact");
	free(conf->port_bitmap);
	free(conf);
}

static void test_invalid_port_value_rejected(void)
{
	expect_rejected("70000", "invalid_port_value_rejected");
}

/* One port past the end of ports[]: the old code wrote it into the padding
 * between ports[] and port_bitmap and carried on. */
static void test_overflow_rejected(void)
{
	expect_rejected("1-65535,65535,65535", "overflow_rejected");
}

/* Far past the end: this reached port_bitmap itself. */
static void test_double_range_rejected(void)
{
	expect_rejected("1-65535,1-65535", "double_range_rejected");
}

int main(void)
{
	test_single_port();
	test_ports_and_ranges();
	test_full_capacity_accepted();
	test_invalid_port_value_rejected();
	test_overflow_rejected();
	test_double_range_rejected();

	return failures == 0 ? 0 : 1;
}
