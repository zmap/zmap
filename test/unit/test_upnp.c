/* Standalone unit tests for src/probe_modules/module_upnp.c.
 *
 * Usage: make -C test/unit run
 *
 * upnp_process_packet() takes the size of the UDP payload from the datagram's
 * own length field and never compares it against the bytes that were actually
 * captured, so a short capture makes the probe module copy past the end of the
 * buffer and report a payload that is not there.  udp_process_packet() has
 * bounded the same field since #155.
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

void udp_print_packet(FILE *fp, void *packet)
{
	(void)fp;
	(void)packet;
}

void upnp_process_packet(const u_char *packet, uint32_t len, fieldset_t *fs,
			 uint32_t *validation, struct timespec ts);

/* The frame buffer is deliberately larger than any payload the tests build so
 * that a missing bound shows up as a wrong length instead of a wild read. */
#define FRAME_BUF_LEN 131072

static u_char frame[FRAME_BUF_LEN];
static int failures = 0;

static const char well_formed_reply[] = "HTTP/1.1 200 OK\r\n"
					"ST: upnp:rootdevice\r\n"
					"Server: Linux/3.14 UPnP/1.0\r\n"
					"Location: http://192.0.2.1:80/desc.xml\r\n"
					"\r\n";

/* Lay out ethernet + IPv4 + UDP in frame[] and copy payload into it.  The
 * datagram length field and the number of captured payload bytes are set
 * independently, which is what a truncated capture looks like. */
static uint32_t build_udp_frame(uint16_t udp_len, const char *payload)
{
	struct ether_header *eth = (struct ether_header *)frame;
	struct ip *ip = (struct ip *)(frame + sizeof(struct ether_header));
	struct udphdr *udp = (struct udphdr *)((char *)ip + sizeof(struct ip));
	size_t payload_bytes = payload ? strlen(payload) : 0;

	memset(frame, 0, sizeof(frame));
	eth->ether_type = htons(ETHERTYPE_IP);
	ip->ip_v = 4;
	ip->ip_hl = 5;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_len =
	    htons(sizeof(struct ip) + sizeof(struct udphdr) + payload_bytes);
	udp->uh_sport = htons(1900);
	udp->uh_dport = htons(40000);
	udp->uh_ulen = htons(udp_len);
	if (payload_bytes) {
		memcpy((char *)(&udp[1]), payload, payload_bytes);
	}
	return (uint32_t)(sizeof(struct ether_header) + sizeof(struct ip) +
			  sizeof(struct udphdr) + payload_bytes);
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

/* Feed one captured frame to the probe module and check that the bytes it
 * claims for the "data" field are bytes that are in the capture. */
static void expect_data_len(uint16_t udp_len, const char *payload,
			    size_t expected, const char *label)
{
	struct timespec ts = {0, 0};
	uint32_t frame_len = build_udp_frame(udp_len, payload);
	fieldset_t *fs = fs_new_fieldset(NULL);
	upnp_process_packet(frame, frame_len, fs, NULL, ts);
	field_t *data = find_field(fs, "data");
	if (!data) {
		fprintf(stderr, "FAIL %s: no data field\n", label);
		failures++;
	} else if (data->type != FS_BINARY || data->len != expected) {
		fprintf(stderr,
			"FAIL %s: data field is type %d length %zu, expected type %d length %zu\n",
			label, data->type, data->len, FS_BINARY, expected);
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	fs_free(fs);
}

/* A reply whose length field cannot be used still has to be parsed from the
 * bytes that were captured. */
static void expect_parsed_reply(uint16_t udp_len, const char *label)
{
	struct timespec ts = {0, 0};
	uint32_t frame_len = build_udp_frame(udp_len, well_formed_reply);
	fieldset_t *fs = fs_new_fieldset(NULL);
	upnp_process_packet(frame, frame_len, fs, NULL, ts);
	field_t *cls = find_field(fs, "classification");
	field_t *ok = find_field(fs, "success");
	field_t *server = find_field(fs, "server");
	if (!cls || cls->type != FS_STRING || strcmp((char *)cls->value.ptr, "upnp")) {
		fprintf(stderr, "FAIL %s: classification is not upnp\n", label);
		failures++;
	} else if (!ok || ok->type != FS_BOOL || ok->value.num != 1) {
		fprintf(stderr, "FAIL %s: reply is not a success\n", label);
		failures++;
	} else if (!server || server->type != FS_STRING ||
		   strcmp((char *)server->value.ptr, "Linux/3.14 UPnP/1.0")) {
		fprintf(stderr,
			"FAIL %s: server header not parsed (%s)\n", label,
			server && server->value.ptr ? (char *)server->value.ptr
						    : "(null)");
		failures++;
	} else {
		fprintf(stdout, "PASS %s\n", label);
	}
	fs_free(fs);
}

int main(void)
{
	size_t reply_len = strlen(well_formed_reply);
	/* A device that reports a zero UDP length, as documented in
	 * module_udp.c, must not turn into a 64 KiB payload. */
	expect_data_len(0, well_formed_reply, reply_len, "zero udp length");
	/* Same for a length field smaller than the UDP header itself. */
	expect_data_len(4, well_formed_reply, reply_len,
			"udp length below header size");
	/* A capture cut short before the datagram ends must be bounded by the
	 * bytes that are there. */
	expect_data_len(2000, "SERVER: truncated", strlen("SERVER: truncated"),
			"payload longer than the capture");
	/* A length field that says "no payload" is still honoured. */
	expect_data_len(sizeof(struct udphdr), well_formed_reply, 0,
			"udp length without payload");
	/* A complete reply is unaffected. */
	expect_data_len((uint16_t)(sizeof(struct udphdr) + reply_len),
			well_formed_reply, reply_len, "complete reply payload");
	expect_parsed_reply((uint16_t)(sizeof(struct udphdr) + reply_len),
			    "complete reply");
	expect_parsed_reply(0, "zero udp length reply still parsed");

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	fprintf(stdout, "all upnp tests passed\n");
	return 0;
}
