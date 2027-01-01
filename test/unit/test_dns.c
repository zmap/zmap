/* Standalone unit tests for src/probe_modules/module_dns.c.
 *
 * Usage: make -C test/unit run
 *
 * dns_validate_packet() compares the UDP datagram length against the captured
 * IP length without adding the IPv4 header length, and compares the UDP
 * datagram length (which includes the 8-byte UDP header) against
 * dns_packet_lens[] (which excludes the UDP header).  dns_process_packet()
 * also passes udp_len instead of the DNS payload length as payload_len when
 * parsing DNS names, allowing compression pointers up to 8 bytes past the end
 * of the DNS payload.
 */
#define _DEFAULT_SOURCE 1

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "state.h"
#include "fieldset.h"
#include "probe_modules/module_dns.h"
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

int udp_do_validate_packet(const struct ip *ip_hdr, uint32_t len,
			   uint32_t *src_ip, uint32_t *validation,
			   int num_ports, int validate_port,
			   const struct port_conf *ports)
{
	(void)src_ip;
	(void)validation;
	(void)num_ports;
	(void)validate_port;
	(void)ports;
	if (ip_hdr->ip_p != IPPROTO_UDP) {
		return PACKET_INVALID;
	}
	return get_udp_header(ip_hdr, len) ? PACKET_VALID : PACKET_INVALID;
}

extern probe_module_t module_dns;

#define ETH_HDR_LEN sizeof(struct ether_header)
#define IP_HDR_LEN sizeof(struct ip)
#define UDP_HDR_LEN sizeof(struct udphdr)

/* Wire-format question for "A,example.com":
 *   qname: "\x07example\x03com\x00" (13 bytes)
 *   qtype=A (2 bytes), qclass=IN (2 bytes)
 *   dns_packet_lens[0] = 12 + 13 + 4 = 29 bytes (excluding UDP header). */
static const uint8_t EXAMPLE_QUESTION[] = {
    7,
    'e',
    'x',
    'a',
    'm',
    'p',
    'l',
    'e',
    3,
    'c',
    'o',
    'm',
    0,
    0,
    1, /* QTYPE = A */
    0,
    1, /* QCLASS = IN */
};

#define EXAMPLE_QUERY_DNS_LEN (sizeof(dns_header) + sizeof(EXAMPLE_QUESTION))

static int failures = 0;

static field_t *find_field(fieldset_t *fs, const char *name)
{
	for (int i = 0; i < fs->len; i++) {
		if (!strcmp(fs->fields[i].name, name)) {
			return &(fs->fields[i]);
		}
	}
	return NULL;
}

/* Allocate a frame with 2 bytes of leading alignment padding so that
 * `frame + sizeof(struct ether_header)` is 16-byte aligned while
 * `frame + frame_len` still lands at the exact end of the heap allocation. */
static u_char *alloc_frame(size_t frame_len, u_char **raw_out)
{
	u_char *raw = calloc(1, 2 + frame_len);
	if (!raw) {
		fprintf(stderr, "calloc failed\n");
		exit(2);
	}
	*raw_out = raw;
	return raw + 2;
}

static size_t build_udp_frame(u_char **raw_out, u_char **frame_out,
			      uint32_t ip_opts_len, uint16_t uh_ulen,
			      const uint8_t *dns_payload,
			      size_t captured_payload_len)
{
	size_t ip_hdr_len = IP_HDR_LEN + ip_opts_len;
	size_t frame_len =
	    ETH_HDR_LEN + ip_hdr_len + UDP_HDR_LEN + captured_payload_len;
	u_char *frame = alloc_frame(frame_len, raw_out);
	struct ether_header *eth = (struct ether_header *)frame;
	struct ip *ip = (struct ip *)(frame + ETH_HDR_LEN);
	struct udphdr *udp = (struct udphdr *)((u_char *)ip + ip_hdr_len);

	eth->ether_type = htons(ETHERTYPE_IP);
	ip->ip_v = 4;
	ip->ip_hl = (uint8_t)(ip_hdr_len / 4);
	ip->ip_p = IPPROTO_UDP;
	ip->ip_ttl = 64;
	ip->ip_len = htons((uint16_t)(ip_hdr_len + uh_ulen));
	ip->ip_src.s_addr = htonl(0x08080808U);
	ip->ip_dst.s_addr = htonl(0x0a000001U);
	if (ip_opts_len) {
		memset((u_char *)ip + IP_HDR_LEN, 0x01, ip_opts_len);
	}

	udp->uh_sport = htons(53);
	udp->uh_dport = htons(40000);
	udp->uh_ulen = htons(uh_ulen);

	if (dns_payload && captured_payload_len > 0) {
		memcpy((u_char *)udp + UDP_HDR_LEN, dns_payload,
		       captured_payload_len);
	}

	*frame_out = frame;
	return frame_len;
}

static void expect_validate(uint32_t ip_opts_len, uint16_t uh_ulen,
			    size_t captured_payload_len, int expected,
			    const char *label)
{
	u_char *raw = NULL;
	u_char *frame = NULL;
	size_t frame_len = build_udp_frame(&raw, &frame, ip_opts_len, uh_ulen,
					   NULL, captured_payload_len);
	const struct ip *ip = (const struct ip *)(frame + ETH_HDR_LEN);
	uint32_t ip_and_payload_len = (uint32_t)(frame_len - ETH_HDR_LEN);
	uint32_t src_ip = ip->ip_src.s_addr;
	uint32_t validation[4] = {0, 0, 0x00001234U, 0};

	int got = module_dns.validate_packet(ip, ip_and_payload_len, &src_ip,
					     validation, NULL);
	if (got != expected) {
		fprintf(stderr, "FAIL %s: validate_packet returned %d, expected %d\n",
			label, got, expected);
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	free(raw);
}

static void test_compression_ptr_past_payload(size_t trailing_pad,
					      const char *label)
{
	/* Build a response with:
	 *   - 12-byte DNS header (qdcount=1, ancount=1)
	 *   - 17-byte question ("example.com", A, IN)  [offsets 12..28]
	 *   - 12-byte answer RR                        [offsets 29..40]
	 *     name = 0xc0, 41 (points to offset 41 == dns_len, 1 byte past end)
	 *     type=A, class=IN, ttl=60, rdlength=0
	 * Total DNS payload = 41 bytes, uh_ulen = 49 bytes.
	 * When trailing_pad == 0, offset 41 is 1 byte past the heap buffer.
	 * When trailing_pad > 0, offset 41 lands on a zero padding byte. */
	uint8_t dns_buf[41 + 8];
	const size_t dns_len = 41;
	uint32_t validation[4] = {0, 0, 0x00001234U, 0};

	memset(dns_buf, 0, sizeof(dns_buf));
	dns_header *hdr = (dns_header *)dns_buf;
	hdr->id = (uint16_t)(validation[2] & 0xFFFFU);
	hdr->qr = 1;
	hdr->rd = 1;
	hdr->ra = 1;
	hdr->rcode = DNS_RCODE_NOERR;
	hdr->qdcount = htons(1);
	hdr->ancount = htons(1);

	memcpy(dns_buf + sizeof(dns_header), EXAMPLE_QUESTION,
	       sizeof(EXAMPLE_QUESTION));

	size_t ans_off = sizeof(dns_header) + sizeof(EXAMPLE_QUESTION);
	dns_buf[ans_off + 0] = 0xc0;
	dns_buf[ans_off + 1] = (uint8_t)dns_len;
	dns_answer_tail *tail = (dns_answer_tail *)(dns_buf + ans_off + 2);
	tail->type = htons(DNS_QTYPE_A);
	tail->class = htons(1);
	tail->ttl = htonl(60);
	tail->rdlength = htons(0);

	u_char *raw = NULL;
	u_char *frame = NULL;
	uint16_t uh_ulen = (uint16_t)(UDP_HDR_LEN + dns_len);
	size_t frame_len = build_udp_frame(&raw, &frame, 0, uh_ulen, dns_buf,
					   dns_len + trailing_pad);
	const struct ip *ip = (const struct ip *)(frame + ETH_HDR_LEN);
	uint32_t src_ip = ip->ip_src.s_addr;

	int valid = module_dns.validate_packet(
	    ip, (uint32_t)(frame_len - ETH_HDR_LEN), &src_ip, validation, NULL);
	if (valid != PACKET_VALID) {
		fprintf(stderr, "FAIL %s: validate_packet unexpectedly rejected packet\n",
			label);
		failures++;
		free(raw);
		return;
	}

	fieldset_t *fs = fs_new_fieldset(NULL);
	struct timespec ts = {0, 0};
	module_dns.process_packet(frame, (uint32_t)frame_len, fs, validation,
				  ts);

	field_t *parse_err = find_field(fs, "dns_parse_err");
	field_t *raw_data = find_field(fs, "raw_data");
	if (!parse_err || parse_err->type != FS_UINT64 ||
	    parse_err->value.num != 1) {
		fprintf(stderr,
			"FAIL %s: expected dns_parse_err=1, got %llu\n", label,
			parse_err ? (unsigned long long)parse_err->value.num
				  : 0ULL);
		failures++;
	} else if (!raw_data || raw_data->type != FS_BINARY ||
		   raw_data->len != dns_len) {
		fprintf(stderr,
			"FAIL %s: expected raw_data len %zu, got %zu\n", label,
			dns_len, raw_data ? raw_data->len : 0);
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}

	fs_free(fs);
	free(raw);
}

static void test_valid_a_response(uint32_t ip_opts_len, size_t trailing_pad,
				  const char *label)
{
	/* Valid DNS A response for example.com -> 93.184.216.34:
	 *   - 12-byte DNS header
	 *   - 17-byte question (offsets 12..28)
	 *   - 16-byte answer (offsets 29..44): ptr 0xc0,12 + tail(10) + IPv4(4)
	 * Total DNS payload = 45 bytes. */
	uint8_t dns_buf[45 + 8];
	const size_t dns_len = 45;
	uint32_t validation[4] = {0, 0, 0x00001234U, 0};

	memset(dns_buf, 0, sizeof(dns_buf));
	dns_header *hdr = (dns_header *)dns_buf;
	hdr->id = (uint16_t)(validation[2] & 0xFFFFU);
	hdr->qr = 1;
	hdr->rd = 1;
	hdr->ra = 1;
	hdr->rcode = DNS_RCODE_NOERR;
	hdr->qdcount = htons(1);
	hdr->ancount = htons(1);

	memcpy(dns_buf + sizeof(dns_header), EXAMPLE_QUESTION,
	       sizeof(EXAMPLE_QUESTION));

	size_t ans_off = sizeof(dns_header) + sizeof(EXAMPLE_QUESTION);
	dns_buf[ans_off + 0] = 0xc0;
	dns_buf[ans_off + 1] = (uint8_t)sizeof(dns_header);
	dns_answer_tail *tail = (dns_answer_tail *)(dns_buf + ans_off + 2);
	tail->type = htons(DNS_QTYPE_A);
	tail->class = htons(1);
	tail->ttl = htonl(300);
	tail->rdlength = htons(4);
	static const uint8_t ipv4[4] = {93, 184, 216, 34};
	memcpy(tail->rdata, ipv4, sizeof(ipv4));

	u_char *raw = NULL;
	u_char *frame = NULL;
	uint16_t uh_ulen = (uint16_t)(UDP_HDR_LEN + dns_len);
	size_t frame_len = build_udp_frame(&raw, &frame, ip_opts_len, uh_ulen,
					   dns_buf, dns_len + trailing_pad);
	const struct ip *ip = (const struct ip *)(frame + ETH_HDR_LEN);
	uint32_t src_ip = ip->ip_src.s_addr;

	int valid = module_dns.validate_packet(
	    ip, (uint32_t)(frame_len - ETH_HDR_LEN), &src_ip, validation, NULL);
	if (valid != PACKET_VALID) {
		fprintf(stderr, "FAIL %s: validate_packet rejected valid reply\n",
			label);
		failures++;
		free(raw);
		return;
	}

	fieldset_t *fs = fs_new_fieldset(NULL);
	struct timespec ts = {0, 0};
	module_dns.process_packet(frame, (uint32_t)frame_len, fs, validation,
				  ts);

	field_t *ok = find_field(fs, "success");
	field_t *app_ok = find_field(fs, "app_success");
	field_t *parse_err = find_field(fs, "dns_parse_err");
	field_t *unconsumed = find_field(fs, "dns_unconsumed_bytes");
	field_t *raw_data = find_field(fs, "raw_data");
	field_t *answers = find_field(fs, "dns_answers");

	int bad = 0;
	if (!ok || ok->type != FS_BOOL || ok->value.num != 1) {
		fprintf(stderr, "FAIL %s: success != 1\n", label);
		bad = 1;
	}
	if (!app_ok || app_ok->type != FS_BOOL || app_ok->value.num != 1) {
		fprintf(stderr, "FAIL %s: app_success != 1\n", label);
		bad = 1;
	}
	if (!parse_err || parse_err->type != FS_UINT64 ||
	    parse_err->value.num != 0) {
		fprintf(stderr, "FAIL %s: dns_parse_err != 0\n", label);
		bad = 1;
	}
	if (!unconsumed || unconsumed->type != FS_UINT64 ||
	    unconsumed->value.num != 0) {
		fprintf(stderr, "FAIL %s: dns_unconsumed_bytes != 0\n", label);
		bad = 1;
	}
	if (!raw_data || raw_data->type != FS_BINARY ||
	    raw_data->len != dns_len ||
	    memcmp(raw_data->value.ptr, dns_buf, dns_len) != 0) {
		fprintf(stderr, "FAIL %s: raw_data mismatch\n", label);
		bad = 1;
	}
	if (!answers || answers->type != FS_REPEATED) {
		fprintf(stderr, "FAIL %s: missing dns_answers\n", label);
		bad = 1;
	} else {
		fieldset_t *alist = (fieldset_t *)answers->value.ptr;
		if (alist->len != 1 || alist->fields[0].type != FS_FIELDSET) {
			fprintf(stderr, "FAIL %s: expected 1 answer, got %d\n",
				label, alist->len);
			bad = 1;
		} else {
			fieldset_t *ans =
			    (fieldset_t *)alist->fields[0].value.ptr;
			field_t *aname = find_field(ans, "name");
			field_t *rdata = find_field(ans, "rdata");
			if (!aname || aname->type != FS_STRING ||
			    strcmp((char *)aname->value.ptr, "example.com") !=
				0) {
				fprintf(stderr, "FAIL %s: answer name mismatch\n",
					label);
				bad = 1;
			}
			if (!rdata || rdata->type != FS_STRING ||
			    strcmp((char *)rdata->value.ptr,
				   "93.184.216.34") != 0) {
				fprintf(stderr, "FAIL %s: answer rdata mismatch\n",
					label);
				bad = 1;
			}
		}
	}

	if (bad) {
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}

	fs_free(fs);
	free(raw);
}

int main(void)
{
	char probe_args[] = "A,example.com";
	memset(&zconf, 0, sizeof(zconf));
	zconf.source_port_first = 32768;
	zconf.source_port_last = 61000;
	zconf.probes_per_target = 1;
	zconf.probe_args = probe_args;

	if (module_dns.global_initialize(&zconf) != EXIT_SUCCESS) {
		fprintf(stderr, "dns_global_initialize failed\n");
		return 1;
	}

	/* Truncated captures where len >= uh_ulen but len < 4*ip_hl + uh_ulen. */
	expect_validate(0, (uint16_t)(UDP_HDR_LEN + EXAMPLE_QUERY_DNS_LEN), 9,
			PACKET_INVALID,
			"truncated capture shorter than ip_hl + uh_ulen");
	expect_validate(4, 32, 0, PACKET_INVALID,
			"truncated capture with zero dns payload bytes");
	expect_validate(4, (uint16_t)(UDP_HDR_LEN + EXAMPLE_QUERY_DNS_LEN),
			EXAMPLE_QUERY_DNS_LEN - 4, PACKET_INVALID,
			"truncated capture with ip options");

	/* UDP datagrams whose DNS payload (uh_ulen - 8) is shorter than the
	 * query length (dns_packet_lens[0] == 29). */
	expect_validate(0, (uint16_t)EXAMPLE_QUERY_DNS_LEN,
			EXAMPLE_QUERY_DNS_LEN - UDP_HDR_LEN, PACKET_INVALID,
			"uh_ulen equals dns_packet_len without udp header");
	expect_validate(0, (uint16_t)(UDP_HDR_LEN + EXAMPLE_QUERY_DNS_LEN - 1),
			EXAMPLE_QUERY_DNS_LEN - 1, PACKET_INVALID,
			"dns payload one byte shorter than query");
	expect_validate(0, 4, 0, PACKET_INVALID,
			"uh_ulen smaller than udp header");

	/* Exact minimum valid lengths. */
	expect_validate(0, (uint16_t)(UDP_HDR_LEN + EXAMPLE_QUERY_DNS_LEN),
			EXAMPLE_QUERY_DNS_LEN, PACKET_VALID,
			"exact query length without ip options");
	expect_validate(4, (uint16_t)(UDP_HDR_LEN + EXAMPLE_QUERY_DNS_LEN),
			EXAMPLE_QUERY_DNS_LEN, PACKET_VALID,
			"exact query length with ip options");

	/* Compression pointer targeting byte offset == dns_len (past the DNS
	 * payload, but still < uh_ulen). */
	test_compression_ptr_past_payload(
	    8, "compression pointer past dns payload with trailing padding");
	test_compression_ptr_past_payload(
	    0, "compression pointer past dns payload exact heap buffer");

	/* Valid responses must continue to validate and parse cleanly. */
	test_valid_a_response(0, 0, "valid A response");
	test_valid_a_response(4, 0, "valid A response with ip options");
	test_valid_a_response(0, 8, "valid A response with ethernet padding");

	module_dns.close(&zconf, NULL, NULL);

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	fprintf(stdout, "all dns tests passed\n");
	return 0;
}
