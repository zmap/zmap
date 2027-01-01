/* Standalone unit tests for output filters (src/filter.c and its grammar).
 *
 * Usage: make -C test/unit run
 *
 * Integer fields such as seqnum, acknum and saddr_raw use all 32 bits, so a
 * filter has to compare them with values above INT_MAX.
 */
#include <stdio.h>
#include <string.h>

#include "state.h"
#include "fieldset.h"
#include "expression.h"
#include "filter.h"

struct state_conf zconf;

static int failures = 0;

static void expect_match(const char *filter, uint64_t seqnum, int expected)
{
	fielddef_t defs[] = {{.name = "seqnum", .type = "int", .desc = ""}};
	fielddefset_t fields;
	memset(&fields, 0, sizeof(fields));
	gen_fielddef_set(&fields, defs, 1);

	char buf[64];
	snprintf(buf, sizeof(buf), "%s", filter);
	if (!parse_filter_string(buf) ||
	    !validate_filter(zconf.filter.expression, &fields)) {
		fprintf(stderr, "FAIL %s: not accepted\n", filter);
		failures++;
		return;
	}

	fieldset_t *fs = fs_new_fieldset(&fields);
	fs_add_uint64(fs, "seqnum", seqnum);
	int actual = evaluate_expression(zconf.filter.expression, fs);
	fs_free(fs);
	if (actual != expected) {
		fprintf(stderr, "FAIL %s with %llu: expected %d, got %d\n",
			filter, (unsigned long long)seqnum, expected, actual);
		failures++;
	} else {
		fprintf(stdout, "PASS %s with %llu\n", filter,
			(unsigned long long)seqnum);
	}
}

int main(void)
{
	expect_match("seqnum = 80", 80, 1);
	expect_match("seqnum > 2147483647", 2147483648, 1);
	expect_match("seqnum = 3232235777", 3232235777, 1);
	expect_match("seqnum != 3232235777", 3232235777, 0);
	expect_match("seqnum > 3000000000", 4000000000, 1);
	expect_match("seqnum < 3000000000", 4000000000, 0);
	expect_match("seqnum >= 4294967295", 4294967295, 1);
	expect_match("seqnum <= 4294967295", 4294967295, 1);

	return failures == 0 ? 0 : 1;
}
