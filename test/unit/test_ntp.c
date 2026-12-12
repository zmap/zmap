/* Standalone unit tests for src/probe_modules/module_ntp.c.
 *
 * Usage: make -C test/unit run
 *
 * ntp_process_packet() located the NTP header fields with byte offsets applied
 * to uint32_t/uint64_t pointers, which multiplied every offset by the width of
 * the pointer target: reference_timestamp was read from payload byte 128 and
 * transmit_timestamp from byte 312 of a header that is 48 bytes long.  The
 * captured length was not used at all, so those reads came from bytes that are
 * not part of the reply.  A standard reply - a 48 byte header in a 90 byte
 * frame - did not even enter the parsing branch, because the guard compared
 * the frame length against the constant 90.
 *
 * ntp_prepare_packet() and ntp_print_packet() both use struct ntphdr for the
 * same header; the tests below compare the reported fields against the values
 * that were put into the reply at the offsets struct ntphdr describes.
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

void udp_set_num_ports(int x) { (void)x; }

int udp_do_validate_packet(const struct ip *ip_hdr, uint32_t len,
			   uint32_t *src_ip, uint32_t *validation,
			   int num_ports, int validate_port,
			   const struct port_conf *ports)
{
	(void)ip_hdr;
	(void)len;
	(void)src_ip;
	(void)validation;
	(void)num_ports;
	(void)validate_port;
	(void)ports;
	return 0;
}

int udp_global_initialize(struct state_conf *conf)
{
	(void)conf;
	return 0;
}

int udp_global_cleanup(UNUSED void *arg) { return 0; }

int udp_make_packet(void *buf, size_t *buf_len, ipaddr_n_t src_ip,
		    ipaddr_n_t dst_ip, port_n_t dport, uint8_t ttl,
		    uint32_t *validation, int probe_num, uint16_t ip_id,
		    void *arg)
{
	(void)buf;
	(void)buf_len;
	(void)src_ip;
	(void)dst_ip;
	(void)dport;
	(void)ttl;
	(void)validation;
	(void)probe_num;
	(void)ip_id;
	(void)arg;
	return 0;
}

uint64_t aesrand_getword(aesrand_t *aes)
{
	(void)aes;
	return 0;
}

aesrand_t *aesrand_init_from_seed(uint64_t seed)
{
	(void)seed;
	return NULL;
}

void ntp_process_packet(const u_char *packet, uint32_t len, fieldset_t *fs,
			uint32_t *validation, struct timespec ts);

/* The frame buffer is deliberately larger than any reply the tests build, so
 * that a field taken from the wrong offset shows up as a wrong value instead
 * of a wild read. */
#define FRAME_BUF_LEN 4096
#define NTP_HDR_LEN 48

static u_char frame[FRAME_BUF_LEN];
static int failures = 0;

/* Values carried by the reply, at the offsets struct ntphdr gives them. */
static const uint8_t REPLY_LI_VN_MODE = 0x1b;
static const uint8_t REPLY_STRATUM = 2;
static const uint8_t REPLY_POLL = 6;
static const uint8_t REPLY_PRECISION = 0xec;
static const uint32_t REPLY_ROOT_DELAY = 0x01020304;
static const uint32_t REPLY_ROOT_DISPERSION = 0x05060708;
static const uint32_t REPLY_REF_ID = 0x0a0b0c0d;
static const uint64_t REPLY_REFERENCE = 0x1122334455667788ULL;
static const uint64_t REPLY_ORIGINATE = 0x2233445566778899ULL;
static const uint64_t REPLY_RECEIVE = 0x33445566778899aaULL;
static const uint64_t REPLY_TRANSMIT = 0x445566778899aaffULL;

/* The eleven NTP fields, in the order the module adds them. */
static const char *ntp_field_names[] = {
    "LI_VN_MODE",	    "stratum",
    "poll",		    "precision",
    "root_delay",	    "root_dispersion",
    "reference_clock_identifier",
    "reference_timestamp",  "originate_timestamp",
    "receive_timestamp",    "transmit_timestamp",
};

#define NUM_NTP_FIELDS (sizeof(ntp_field_names) / sizeof(ntp_field_names[0]))

/* Lay out ethernet + IPv4 + UDP + an NTP reply carrying the values above, and
 * return the number of bytes that were "captured". */
static uint32_t build_reply(uint32_t payload_len)
{
	struct ether_header *eth = (struct ether_header *)frame;
	struct ip *ip = (struct ip *)(frame + sizeof(struct ether_header));
	struct udphdr *udp = (struct udphdr *)((char *)ip + sizeof(struct ip));
	uint8_t *payload = (uint8_t *)&udp[1];

	memset(frame, 0, sizeof(frame));
	eth->ether_type = htons(ETHERTYPE_IP);
	ip->ip_v = 4;
	ip->ip_hl = 5;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_len = htons(sizeof(struct ip) + sizeof(struct udphdr) +
			   payload_len);
	udp->uh_sport = htons(123);
	udp->uh_dport = htons(40000);
	udp->uh_ulen = htons(sizeof(struct udphdr) + payload_len);

	if (payload_len > 0) {
		payload[0] = REPLY_LI_VN_MODE;
	}
	if (payload_len > 1) {
		payload[1] = REPLY_STRATUM;
	}
	if (payload_len > 2) {
		payload[2] = REPLY_POLL;
	}
	if (payload_len > 3) {
		payload[3] = REPLY_PRECISION;
	}
	if (payload_len >= 8) {
		memcpy(payload + 4, &REPLY_ROOT_DELAY, sizeof(uint32_t));
	}
	if (payload_len >= 12) {
		memcpy(payload + 8, &REPLY_ROOT_DISPERSION, sizeof(uint32_t));
	}
	if (payload_len >= 16) {
		memcpy(payload + 12, &REPLY_REF_ID, sizeof(uint32_t));
	}
	if (payload_len >= 24) {
		memcpy(payload + 16, &REPLY_REFERENCE, sizeof(uint64_t));
	}
	if (payload_len >= 32) {
		memcpy(payload + 24, &REPLY_ORIGINATE, sizeof(uint64_t));
	}
	if (payload_len >= 40) {
		memcpy(payload + 32, &REPLY_RECEIVE, sizeof(uint64_t));
	}
	if (payload_len >= NTP_HDR_LEN) {
		memcpy(payload + 40, &REPLY_TRANSMIT, sizeof(uint64_t));
	}
	return (uint32_t)(sizeof(struct ether_header) + sizeof(struct ip) +
			  sizeof(struct udphdr) + payload_len);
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

/* A reply whose header was captured in full has to be reported with the
 * values that reply carries. */
static void expect_parsed_reply(uint32_t payload_len, const char *label)
{
	static const uint64_t expected[NUM_NTP_FIELDS] = {
	    REPLY_LI_VN_MODE,	 REPLY_STRATUM,	  REPLY_POLL,	   REPLY_PRECISION,
	    REPLY_ROOT_DELAY,	 REPLY_ROOT_DISPERSION,
	    REPLY_REF_ID,	 REPLY_REFERENCE, REPLY_ORIGINATE, REPLY_RECEIVE,
	    REPLY_TRANSMIT,
	};
	struct timespec ts = {0, 0};
	uint32_t frame_len = build_reply(payload_len);
	fieldset_t *fs = fs_new_fieldset(NULL);
	int bad = 0;

	ntp_process_packet(frame, frame_len, fs, NULL, ts);
	for (size_t i = 0; i < NUM_NTP_FIELDS; i++) {
		field_t *f = find_field(fs, ntp_field_names[i]);
		if (!f || f->type != FS_UINT64 ||
		    f->value.num != expected[i]) {
			fprintf(stderr,
				"FAIL %s: %s is %s, expected %llu\n", label,
				ntp_field_names[i],
				!f ? "missing"
				   : (f->type == FS_NULL
					  ? "null"
					  : (f->type == FS_UINT64 ? "a value"
								  : "another type")),
				(unsigned long long)expected[i]);
			bad = 1;
		}
	}
	if (bad) {
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	fs_free(fs);
}

/* A capture that ends before the NTP header does has to leave the fields
 * empty rather than read past the captured bytes. */
static void expect_null_reply(uint32_t payload_len, const char *label)
{
	struct timespec ts = {0, 0};
	uint32_t frame_len = build_reply(payload_len);
	fieldset_t *fs = fs_new_fieldset(NULL);
	int bad = 0;

	ntp_process_packet(frame, frame_len, fs, NULL, ts);
	for (size_t i = 0; i < NUM_NTP_FIELDS; i++) {
		field_t *f = find_field(fs, ntp_field_names[i]);
		if (!f || f->type != FS_NULL) {
			fprintf(stderr, "FAIL %s: %s is not null\n", label,
				ntp_field_names[i]);
			bad = 1;
		}
	}
	if (bad) {
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	fs_free(fs);
}

int main(void)
{
	/* The reply every SNTP server sends: a 48 byte header and nothing
	 * else, which makes the frame exactly 90 bytes. */
	expect_parsed_reply(NTP_HDR_LEN, "standard 48 byte reply");
	/* An authenticated reply: the same header followed by a key id and a
	 * 16 byte digest. */
	expect_parsed_reply(NTP_HDR_LEN + 20, "authenticated reply");
	/* A capture cut short before the header ends. */
	expect_null_reply(8, "reply truncated inside the header");
	/* A capture that ends exactly at the end of the header. */
	expect_null_reply(NTP_HDR_LEN - 1, "one byte short of the header");

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	fprintf(stdout, "all ntp tests passed\n");
	return 0;
}
