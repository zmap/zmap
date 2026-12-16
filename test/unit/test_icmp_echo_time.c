/* Standalone unit tests for src/probe_modules/module_icmp_echo_time.c.
 *
 * Usage: make -C test/unit run
 *
 * icmp_validate_packet() locates the ICMP header of the quoted probe inside an
 * ICMP Destination Unreachable / Time Exceeded message with the *outer* IPv4
 * header length instead of the quoted header's own length.  Whenever the two
 * differ the module compares the ICMP id and sequence number of a different
 * byte range, so a response that really is ours is dropped -- and when the
 * outer header is the longer one the comparison reads past the capture.
 *
 * module_icmp_echo.c reads the quoted header the same way every other module
 * does: icmp_helper_validate() returns the quoted header and icmp id/seq are
 * taken from get_icmp_header(ip_inner, ip_inner_len), which uses
 * ip_inner->ip_hl.
 */
#define _DEFAULT_SOURCE 1

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "state.h"
#include "fieldset.h"
#include "probe_modules/packet.h"
#include "probe_modules/probe_modules.h"

/* Only the receive path of the probe module is under test, so the rest of
 * zmap is stubbed out instead of linked in. */
struct state_conf zconf;

int blocklist_is_allowed(uint32_t s_addr)
{
	(void)s_addr;
	return 1;
}

/* validate_gen() is the keyed PRF that produces the validation words; the
 * module rebuilds it from the quoted probe and compares.  A fixed, known
 * pattern keeps the tests deterministic without pulling in AES. */
static void validation_words(uint32_t src, uint32_t dst, uint16_t dst_port,
			     uint32_t out[4])
{
	out[0] = src;
	out[1] = dst ^ 0xA5A5A5A5U;
	out[2] = (((uint32_t)dst_port) << 16) ^ 0x5A5A5A5AU;
	out[3] = src ^ dst;
}

void validate_gen(const uint32_t src, const uint32_t dst,
		  const uint16_t dst_port, uint8_t output[16])
{
	uint32_t words[4];
	validation_words(src, dst, dst_port, words);
	memcpy(output, words, 16);
}

extern probe_module_t module_icmp_echo_time;

#define ETH_HDR_LEN sizeof(struct ether_header)
#define IP_HDR_LEN sizeof(struct ip)
#define ICMP_HDR_LEN 8

/* The frame buffer is deliberately much larger than any frame the tests build
 * and is zeroed for every frame, so bytes past the captured length are a known
 * value and a missing bound shows up as a wrong answer instead of a wild read.
 */
#define FRAME_BUF_LEN 131072

static u_char frame[FRAME_BUF_LEN];
static int failures = 0;

static const uint32_t SCANNER = 0x0a000001; /* zmap host */
static const uint32_t TARGET = 0xc0a80101;  /* scanned address */
static const uint32_t ROUTER = 0x0a0000fe;  /* device sending the error */

/* Write an IPv4 header plus `opts` bytes of NOP options at `ipbuf`. */
static void put_ip(u_char *ipbuf, uint32_t opts, uint16_t total_len,
		   uint32_t src, uint32_t dst, uint8_t proto)
{
	struct ip *ip = (struct ip *)ipbuf;
	ip->ip_v = 4;
	ip->ip_hl = (uint8_t)(5 + opts / 4);
	ip->ip_p = proto;
	ip->ip_ttl = 64;
	ip->ip_len = htons(total_len);
	ip->ip_src.s_addr = src;
	ip->ip_dst.s_addr = dst;
	if (opts) {
		memset(ipbuf + IP_HDR_LEN, 0x01, opts);
	}
}

/* Ethernet + IPv4 (no options) + ICMP echo reply carrying `payload_len` bytes
 * of echo data.  Returns the captured length. */
static uint32_t build_echo_reply(uint32_t payload_len)
{
	struct ether_header *eth = (struct ether_header *)frame;
	u_char *ipbuf = frame + ETH_HDR_LEN;
	struct icmp *icmp = (struct icmp *)(ipbuf + IP_HDR_LEN);
	uint32_t val[4];

	memset(frame, 0, sizeof(frame));
	eth->ether_type = htons(ETHERTYPE_IP);
	put_ip(ipbuf, 0,
	       (uint16_t)(IP_HDR_LEN + ICMP_HDR_LEN + payload_len), TARGET,
	       SCANNER, IPPROTO_ICMP);
	validation_words(SCANNER, TARGET, 0, val);
	icmp->icmp_type = ICMP_ECHOREPLY;
	icmp->icmp_id = (uint16_t)(val[1] & 0xFFFF);
	icmp->icmp_seq = (uint16_t)(val[2] & 0xFFFF);
	if (payload_len >= 4) {
		uint32_t sec = 0x5f5e1000;
		memcpy((u_char *)icmp + ICMP_HDR_LEN, &sec, 4);
	}
	if (payload_len >= 8) {
		uint32_t usec = 0x0000c350;
		memcpy((u_char *)icmp + ICMP_HDR_LEN + 4, &usec, 4);
	}
	if (payload_len >= 12) {
		memcpy((u_char *)icmp + ICMP_HDR_LEN + 8, &TARGET, 4);
	}
	return (uint32_t)(ETH_HDR_LEN + IP_HDR_LEN + ICMP_HDR_LEN + payload_len);
}

/* Ethernet + IPv4 (`outer_opts` bytes of options) + ICMP Destination
 * Unreachable per RFC 792: 8-byte ICMP header, then the quoted probe's IPv4
 * header (`inner_opts` bytes of options) and the first 8 bytes of the quoted
 * datagram.  Returns the captured length. */
static uint32_t build_unreach(uint32_t outer_opts, uint32_t inner_opts)
{
	struct ether_header *eth = (struct ether_header *)frame;
	u_char *ipbuf = frame + ETH_HDR_LEN;
	u_char *icmp_off = ipbuf + IP_HDR_LEN + outer_opts;
	uint32_t inner_ip_len = (uint32_t)(IP_HDR_LEN + inner_opts);
	uint32_t icmp_payload = inner_ip_len + 8;
	struct icmp *icmp = (struct icmp *)icmp_off;
	u_char *inner = icmp_off + ICMP_HDR_LEN;
	struct icmp *inner_icmp = (struct icmp *)(inner + inner_ip_len);
	uint32_t val[4];

	memset(frame, 0, sizeof(frame));
	eth->ether_type = htons(ETHERTYPE_IP);
	put_ip(ipbuf, outer_opts,
	       (uint16_t)(IP_HDR_LEN + outer_opts + ICMP_HDR_LEN +
			  icmp_payload),
	       ROUTER, SCANNER, IPPROTO_ICMP);
	icmp->icmp_type = ICMP_UNREACH;
	icmp->icmp_code = ICMP_UNREACH_PORT;
	put_ip(inner, inner_opts, (uint16_t)(inner_ip_len + 8), SCANNER, TARGET,
	       IPPROTO_ICMP);
	validation_words(SCANNER, TARGET, 0, val);
	inner_icmp->icmp_type = ICMP_ECHO;
	inner_icmp->icmp_id = (uint16_t)(val[1] & 0xFFFF);
	inner_icmp->icmp_seq = (uint16_t)(val[2] & 0xFFFF);
	return (uint32_t)(ETH_HDR_LEN + IP_HDR_LEN + outer_opts + ICMP_HDR_LEN +
			  icmp_payload);
}

static void expect_valid(const char *label, uint32_t frame_len, int expected)
{
	struct ip *ip_hdr = (struct ip *)(frame + ETH_HDR_LEN);
	uint32_t src_ip = ip_hdr->ip_src.s_addr;
	uint32_t validation[4];

	/* src/recv.c: validate_gen(ip_dst, ip_src, src_port, validation) */
	validation_words(ip_hdr->ip_dst.s_addr, ip_hdr->ip_src.s_addr, 0,
			 validation);
	int got = module_icmp_echo_time.validate_packet(
	    ip_hdr, frame_len - (uint32_t)ETH_HDR_LEN, &src_ip, validation,
	    NULL);
	if (got != expected) {
		fprintf(stderr, "FAIL %s: validate_packet returned %d, expected %d\n",
			label, got, expected);
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
}

static field_t *find_field(fieldset_t *fs, const char *name)
{
	for (int i = 0; i < fs->len; i++) {
		if (!strcmp(fs->fields[i].name, name)) {
			return &(fs->fields[i]);
		}
	}
	return NULL;
}

/* A complete echo reply must still produce the round trip time it always did. */
static void expect_echo_fields(void)
{
	struct timespec ts = {.tv_sec = 0x5f5e1001, .tv_nsec = 500000};
	uint32_t frame_len = build_echo_reply(12);
	uint32_t validation[4];
	validation_words(SCANNER, TARGET, 0, validation);
	fieldset_t *fs = fs_new_fieldset(NULL);

	module_icmp_echo_time.process_packet(frame, frame_len, fs, validation,
					     ts);
	field_t *rtt = find_field(fs, "rtt_us");
	field_t *dst = find_field(fs, "dst_raw");
	field_t *cls = find_field(fs, "classification");
	/* 0x5f5e1001 * 1000000 + 500 - (0x5f5e1000 * 1000000 + 0x0000c350) */
	if (!rtt || rtt->type != FS_UINT64 || rtt->value.num != 950500) {
		fprintf(stderr, "FAIL complete echo reply: rtt_us is %llu, expected 950500\n",
			rtt ? (unsigned long long)rtt->value.num : 0);
		failures++;
	} else if (!dst || dst->type != FS_UINT64 || dst->value.num != TARGET) {
		fprintf(stderr, "FAIL complete echo reply: dst_raw is not the probed address\n");
		failures++;
	} else if (!cls || cls->type != FS_STRING ||
		   strcmp((char *)cls->value.ptr, "echoreply")) {
		fprintf(stderr, "FAIL complete echo reply: classification is not echoreply\n");
		failures++;
	} else {
		fprintf(stdout, "PASS complete echo reply fields\n");
	}
	fs_free(fs);
}

/* Ethernet + IPv4 (`opts` bytes of options) + ICMP echo reply carrying
 * `payload_len` bytes of echo data.  Returns the captured length. */
static uint32_t build_echo_reply_opts(uint32_t payload_len, uint32_t opts)
{
	struct ether_header *eth = (struct ether_header *)frame;
	u_char *ipbuf = frame + ETH_HDR_LEN;
	struct icmp *icmp = (struct icmp *)(ipbuf + IP_HDR_LEN + opts);
	uint32_t val[4];

	memset(frame, 0, sizeof(frame));
	eth->ether_type = htons(ETHERTYPE_IP);
	put_ip(ipbuf, opts,
	       (uint16_t)(IP_HDR_LEN + opts + ICMP_HDR_LEN + payload_len),
	       TARGET, SCANNER, IPPROTO_ICMP);
	validation_words(SCANNER, TARGET, 0, val);
	icmp->icmp_type = ICMP_ECHOREPLY;
	icmp->icmp_id = (uint16_t)(val[1] & 0xFFFF);
	icmp->icmp_seq = (uint16_t)(val[2] & 0xFFFF);
	if (payload_len >= 4) {
		uint32_t sec = 0x5f5e1000;
		memcpy((u_char *)icmp + ICMP_HDR_LEN, &sec, 4);
	}
	if (payload_len >= 8) {
		uint32_t usec = 0x0000c350;
		memcpy((u_char *)icmp + ICMP_HDR_LEN + 4, &usec, 4);
	}
	if (payload_len >= 12) {
		memcpy((u_char *)icmp + ICMP_HDR_LEN + 8, &TARGET, 4);
	}
	return (uint32_t)(ETH_HDR_LEN + IP_HDR_LEN + opts + ICMP_HDR_LEN +
			  payload_len);
}

/* icmp_echo_process_packet() read the 12 byte timestamp payload from the end
 * of the ICMP header without ever looking at the captured length, so a reply
 * that returns none of that data - which RFC 792 allows, the data is opaque -
 * made the module read twelve bytes that were never captured.  The values it
 * reported were those bytes, and the round trip time was computed from them.
 */
static void expect_payload_absent(const char *label, uint32_t payload_len,
				  uint32_t opts)
{
	struct timespec ts = {.tv_sec = 0x5f5e1001, .tv_nsec = 500000};
	uint32_t frame_len = build_echo_reply_opts(payload_len, opts);
	uint32_t validation[4];
	validation_words(SCANNER, TARGET, 0, validation);
	fieldset_t *fs = fs_new_fieldset(NULL);
	const char *derived[] = {"sent_timestamp_ts", "sent_timestamp_us",
				 "rtt_us", "dst_raw"};

	/* Anything past the capture is a byte the module must not look at; make
	 * it distinct from zero so reading it is visible in the result. */
	memset(frame + frame_len, 0x5a, 16);

	module_icmp_echo_time.process_packet(frame, frame_len, fs, validation,
					     ts);
	int bad = 0;
	for (size_t i = 0; i < sizeof(derived) / sizeof(derived[0]); i++) {
		field_t *f = find_field(fs, derived[i]);
		if (!f || f->type != FS_NULL) {
			fprintf(stderr,
				"FAIL %s: %s is not null for a %u byte"
				" capture (reported %llu)\n",
				label, derived[i], frame_len,
				f ? (unsigned long long)f->value.num : 0ULL);
			bad++;
		}
	}
	if (bad) {
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	fs_free(fs);
}

/* Same frame with the payload present: the reporting path must be unchanged. */
static void expect_payload_opts(void)
{
	struct timespec ts = {.tv_sec = 0x5f5e1001, .tv_nsec = 500000};
	uint32_t frame_len = build_echo_reply_opts(12, 4);
	uint32_t validation[4];
	validation_words(SCANNER, TARGET, 0, validation);
	fieldset_t *fs = fs_new_fieldset(NULL);

	module_icmp_echo_time.process_packet(frame, frame_len, fs, validation,
					     ts);
	field_t *rtt = find_field(fs, "rtt_us");
	field_t *dst = find_field(fs, "dst_raw");
	if (!rtt || rtt->type != FS_UINT64 || rtt->value.num != 950500) {
		fprintf(stderr,
			"FAIL echo reply with 4 bytes of ip options: rtt_us is not 950500\n");
		failures++;
	} else if (!dst || dst->type != FS_UINT64 || dst->value.num != TARGET) {
		fprintf(stderr,
			"FAIL echo reply with 4 bytes of ip options: dst_raw is not the probed address\n");
		failures++;
	} else {
		fprintf(stdout,
			"PASS echo reply with 4 bytes of ip options fields\n");
	}
	fs_free(fs);
}

int main(void)
{
	/* A plain reply and a plain unreachable, for control. */
	expect_valid("echo reply", build_echo_reply(12), 1);
	expect_valid("unreach without ip options", build_unreach(0, 0), 1);
	/* The outer header is the router's; its options must not move the
	 * quoted ICMP header, which the quoted header's own length places. */
	expect_valid("unreach with 4 bytes of outer ip options",
		     build_unreach(4, 0), 1);
	expect_valid("unreach with 8 bytes of outer ip options",
		     build_unreach(8, 0), 1);
	/* Quoted probe headers with options of their own. */
	expect_valid("unreach quoting a header with 4 bytes of ip options",
		     build_unreach(0, 4), 1);
	expect_valid("unreach quoting a header with 8 bytes of ip options",
		     build_unreach(0, 8), 1);
	expect_echo_fields();
	/* An echo reply that returns less than the 12 bytes of timestamp data
	 * the probe carried. */
	expect_payload_absent("echo reply without echo data", 0, 0);
	expect_payload_absent("echo reply with 4 bytes of echo data", 4, 0);
	expect_payload_absent("echo reply with 8 bytes of echo data", 8, 0);
	expect_payload_absent("echo reply with 11 bytes of echo data", 11, 0);
	expect_payload_absent("echo reply without echo data and with ip options",
			      0, 4);
	expect_payload_opts();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	fprintf(stdout, "all icmp_echo_time tests passed\n");
	return 0;
}
