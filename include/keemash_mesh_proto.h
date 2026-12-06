// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KEEMASH_MESH_CORE_VERSION	0x000a0000UL

#define MESH_PKT_MAGIC			0xA5
#define MESH_PKT_VERSION		1
#define MESH_PKT_VERSION_V2		2

// Legacy text packet.
#define MESH_PKT_TYPE_TEXT		1

// Mesh time sync packet.
#define MESH_TIME_SYNC_TYPE_TIME	2

// Web log stream v1 packets.
#define MESH_LOG_TYPE_LINE		3
#define MESH_LOG_TYPE_NODEINFO		4
#define MESH_LOG_TYPE_CTRL		5

// Remote OTA v1 (root -> node, node -> root status).
#define MESH_OTA_TYPE_BEGIN		6
#define MESH_OTA_TYPE_DATA		7
#define MESH_OTA_TYPE_END		8
#define MESH_OTA_TYPE_ABORT		9
#define MESH_OTA_TYPE_STATUS		10

// Manual remote reboot v1 (root -> node, node -> root status).
#define MESH_REBOOT_TYPE_REQUEST	11
#define MESH_REBOOT_TYPE_STATUS	12

#define MESH_OTA_CHUNK_MAX		192
#define MESH_OTA_PROJECT_MAX		32
#define MESH_OTA_VERSION_MAX		32
#define MESH_OTA_STATUS_MSG_MAX		64
#define MESH_OTA_ABORT_MSG_MAX		48
#define MESH_OTA_SLOT_LABEL_MAX		8
#define MESH_REBOOT_REASON_MAX		48
#define MESH_REBOOT_STATUS_MSG_MAX	64

#define MESH_OTA_OP_BEGIN		1
#define MESH_OTA_OP_DATA		2
#define MESH_OTA_OP_END		3
#define MESH_OTA_OP_ABORT		4

#define MESH_OTA_STATUS_OK		0
#define MESH_OTA_STATUS_ERROR		1
#define MESH_OTA_STATUS_BUSY		2

#define MESH_REBOOT_STATUS_OK		0
#define MESH_REBOOT_STATUS_ERROR	1
#define MESH_REBOOT_STATUS_BUSY		2

// Reliable mesh v2 (kept next to v1; packet types 1..10 stay intact).
#define MESH_V2_TYPE_HELLO		32
#define MESH_V2_TYPE_ACK		33
#define MESH_V2_TYPE_NACK		34
#define MESH_V2_TYPE_NODEINFO		35
#define MESH_V2_TYPE_LOG_LINE		36
#define MESH_V2_TYPE_LOST		37

#define MESH_V2_TYPE_TASK_SNAPSHOT	40
#define MESH_V2_TYPE_MEM_STATUS		41
#define MESH_V2_TYPE_LEGACY_TEXT	42
#define MESH_V2_TYPE_TOPOLOGY		43
#define MESH_V2_TYPE_PING		44
#define MESH_V2_TYPE_PONG		45
#define MESH_V2_TYPE_OTA_BEGIN		48
#define MESH_V2_TYPE_OTA_DATA		49
#define MESH_V2_TYPE_OTA_END		50
#define MESH_V2_TYPE_OTA_STATUS		51
#define MESH_V2_TYPE_TUNNEL_DATA	52
#define MESH_V2_TYPE_TUNNEL_ACK		53
#define MESH_V2_TYPE_TUNNEL_NACK	54
#define MESH_V2_TYPE_TUNNEL_LOST	55
#define MESH_V2_TYPE_RELIABLE_HELLO	56
#define MESH_V2_TYPE_RELIABLE_HELLO_ACK	57
#define MESH_V2_TYPE_RELIABLE_DATA	58
#define MESH_V2_TYPE_RELIABLE_ACK	59
#define MESH_V2_TYPE_RELIABLE_NACK	60
#define MESH_V2_TYPE_RELIABLE_LOST	61

#define MESH_V2_FLAG_REPLAY		0x01

#define MESH_V2_PACKET_MAX		246
#define MESH_V2_PAYLOAD_MAX		192
#define MESH_V2_TAG_MAX			16
#define MESH_V2_LOG_LINE_MAX		176
#define MESH_V2_REPLAY_RING_SIZE	32

#define MESH_V2_CAP_TUNNEL		0x00000001UL
#define MESH_V2_CAP_MESH_RELAY_ELIGIBLE	0x00000002UL
#define MESH_V2_CAP_RELAY MESH_V2_CAP_MESH_RELAY_ELIGIBLE
#define MESH_V2_CAP_TOPOLOGY		0x00000004UL
#define MESH_V2_CAP_RELIABLE_E2E		0x00000008UL
#define MESH_V2_CAP_SACK			0x00000010UL
#define MESH_V2_CAP_FRAGMENT		0x00000020UL
#define MESH_V2_CAP_TYPED_CONTROL	0x00000040UL
#define MESH_V2_CAP_TYPED_MEMORY		0x00000080UL
#define MESH_V2_CAP_OTA			0x00000100UL
#define MESH_V2_CAP_TYPED_TIME		0x00000200UL
#define MESH_V2_CAP_TYPED_SENSOR		0x00000400UL
#define MESH_V2_CAP_ACTIVE_PING		0x00000800UL
#define MESH_V2_CAP_OPERATION_ID		0x00001000UL
#define MESH_V2_CAP_OTA_V3		0x00002000UL

#define MESH_V2_RELIABLE_PROFILE_VERSION	1
#define MESH_V2_RELIABLE_WINDOW		32
#define MESH_V2_RELIABLE_MAX_FRAGMENTS	16
#define MESH_V2_RELIABLE_INNER_MAX	174
/* Fragment stride for MULTI-fragment reliable messages (OTA data etc.).
 * Pinned to the pre-widening inner size so a widened root can still push
 * OTA to children built with MESH_V2_RELIABLE_INNER_MAX == 152: every
 * fragment frame stays <= 224 bytes total, which old receive paths accept.
 * Single-frame payloads (control, log lines) may use the full 174. */
#define MESH_V2_RELIABLE_FRAG_MAX	152

#define MESH_V2_RELIABLE_FLAG_REPLAY	0x01
#define MESH_V2_RELIABLE_FLAG_FRAGMENT	0x02
#define MESH_V2_RELIABLE_FLAG_URGENT	0x04
#define MESH_V2_RELIABLE_FLAG_LATEST	0x08

#define MESH_V2_LOST_REASON_OVERFLOW	1
#define MESH_V2_LOST_REASON_SESSION_RESET	2
#define MESH_V2_LOST_REASON_RETRY_EXHAUSTED	3
#define MESH_V2_LOST_REASON_FRAGMENT_TIMEOUT	4
#define MESH_V2_LOST_REASON_ROUTE_TIMEOUT	5
#define MESH_V2_LOST_FLAG_RECEIVER_DROP	0x0001

#define MESH_V2_CONTROL_COMMAND		1
#define MESH_V2_CONTROL_RESULT		2
#define MESH_V2_CONTROL_EVENT		3

#define MESH_V2_CONTROL_STATUS_OK	0
#define MESH_V2_CONTROL_STATUS_UNSUPPORTED	1
#define MESH_V2_CONTROL_STATUS_FAILED	2
#define MESH_V2_CONTROL_TEXT_MAX	128
#define MESH_V2_CONTROL_FLAG_OPERATION_ID	0x01U

#define MESH_V2_OTA_OP_PREPARE		1
#define MESH_V2_OTA_OP_DATA		2
#define MESH_V2_OTA_OP_COMMIT		3
#define MESH_V2_OTA_OP_ABORT		4
#define MESH_V2_OTA_OP_STATUS		5

#define MESH_V2_OTA_STATUS_OK		0
#define MESH_V2_OTA_STATUS_ERROR	1
#define MESH_V2_OTA_STATUS_BUSY		2

#define MESH_V2_OTA_CHUNK_MAX		1024
#define MESH_V2_OTA_SHA256_LEN		32

#define MESH_V2_TUNNEL_CHANNEL_NODEINFO	1
#define MESH_V2_TUNNEL_CHANNEL_LOG	2
#define MESH_V2_TUNNEL_CHANNEL_CONTROL	3
#define MESH_V2_TUNNEL_CHANNEL_TASK	4
#define MESH_V2_TUNNEL_CHANNEL_MEMORY	5
#define MESH_V2_TUNNEL_CHANNEL_TOPOLOGY	6
#define MESH_V2_TUNNEL_CHANNEL_OTA	7
#define MESH_V2_TUNNEL_CHANNEL_TIME	8
#define MESH_V2_TUNNEL_CHANNEL_SENSOR	9
#define MESH_V2_TUNNEL_CHANNEL_MAX	9
#define MESH_V2_TUNNEL_REPLAY_RING_SIZE	8
#define MESH_V2_TUNNEL_INNER_MAX	156
#define MESH_V2_TUNNEL_LOG_LINE_MAX	150
#define MESH_V2_TASK_NAME_MAX		16
#define MESH_V2_TASK_SNAPSHOT_MAX_ENTRIES	4

#define MESH_V2_TUNNEL_FLAG_REPLAY	0x01
#define MESH_V2_TUNNEL_FLAG_E2E_ACK	0x02
#define MESH_V2_TUNNEL_FLAG_HOP_ACK	0x04
#define MESH_V2_TUNNEL_FLAG_FRAGMENT	0x08
#define MESH_V2_TUNNEL_TTL_DEFAULT	8
#define MESH_V2_TASK_SNAPSHOT_FLAG_LAST	0x01

#define MESH_V2_SENSOR_MAX_ENTRIES	12

#define MESH_V2_SENSOR_METRIC_CO2_PPM		1
#define MESH_V2_SENSOR_METRIC_TEMPERATURE_C	2
#define MESH_V2_SENSOR_METRIC_HUMIDITY_RH	3
#define MESH_V2_SENSOR_METRIC_ILLUMINANCE_LUX	4
#define MESH_V2_SENSOR_METRIC_HEART_RATE_BPM	5

#define MESH_V2_SENSOR_STATUS_VALID		0x01
#define MESH_V2_SENSOR_STATUS_STALE		0x02
#define MESH_V2_SENSOR_STATUS_ERROR		0x04
#define MESH_V2_SENSOR_STATUS_CALIBRATED		0x08
#define MESH_V2_SENSOR_STATUS_MASK		0x0f

#define MESH_V2_SENSOR_FLAG_LEGACY_REPLY		0x0001
#define MESH_V2_SENSOR_FLAG_AUTOMATION_UPDATE	0x0002
#define MESH_V2_SENSOR_FLAG_PERIODIC		0x0004

typedef struct __attribute__((packed)) {
	uint8_t		magic;
	uint8_t		version;
	uint8_t		type;
	uint8_t		reserved;
	uint32_t	counter;
	uint8_t		src_mac[6];
} mesh_pkt_hdr_t;

// Legacy text payload kept for v1 compatibility.
typedef struct __attribute__((packed)) {
	uint8_t		magic;
	uint8_t		version;
	uint8_t		type;
	uint8_t		reserved;
	uint32_t	counter;
	uint8_t		src_mac[6];
	char		payload[32];
} mesh_packet_t;

// Node announcement: "which node is this" => tag.
typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	char		tag[16];		// MESH_TAG, truncated if longer.
} mesh_nodeinfo_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	char		tag[16];		// MESH_TAG
	uint32_t	uptime_s;		// seconds since node boot
} mesh_nodeinfo_v2_packet_t;

// One log line.
typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	char		tag[16];		// MESH_TAG
	char		line[192];		// Text line; root normalizes newline.
} mesh_log_line_packet_t;

// Log stream control (root -> node).
typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint8_t		enable;			// 0/1
	uint8_t		rsv[3];
} mesh_log_ctrl_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint16_t	seq;
	uint16_t	chunk_size;
	uint32_t	image_size;
	char		project_name[MESH_OTA_PROJECT_MAX];
	char		version[MESH_OTA_VERSION_MAX];
} mesh_ota_begin_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint16_t	seq;
	uint16_t	len;
	uint32_t	offset;
	uint8_t		data[MESH_OTA_CHUNK_MAX];
} mesh_ota_data_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint16_t	seq;
	uint16_t	rsv;
	uint32_t	image_size;
} mesh_ota_end_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint16_t	seq;
	uint16_t	rsv;
	char		reason[MESH_OTA_ABORT_MSG_MAX];
} mesh_ota_abort_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint8_t		op;
	uint8_t		code;
	uint16_t	seq;
	uint32_t	offset;
	uint32_t	total;
	char		message[MESH_OTA_STATUS_MSG_MAX];
} mesh_ota_status_packet_t;

typedef struct __attribute__((packed)) {
	mesh_ota_status_packet_t base;
	char		running_label[MESH_OTA_SLOT_LABEL_MAX];
	char		update_label[MESH_OTA_SLOT_LABEL_MAX];
	uint32_t	running_size;
	uint32_t	update_size;
} mesh_ota_status_v2_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint16_t	seq;
	uint16_t	delay_ms;
	char		reason[MESH_REBOOT_REASON_MAX];
} mesh_reboot_request_packet_t;

typedef struct __attribute__((packed)) {
	mesh_pkt_hdr_t	h;
	uint8_t		code;
	uint8_t		rsv;
	uint16_t	seq;
	char		message[MESH_REBOOT_STATUS_MSG_MAX];
} mesh_reboot_status_packet_t;

typedef struct __attribute__((packed)) {
	uint8_t		magic;
	uint8_t		version;
	uint8_t		type;
	uint8_t		flags;
	uint32_t	session_id;
	uint32_t	seq;
	uint32_t	ack_seq;
	uint16_t	payload_len;
	uint8_t		src_mac[6];
	uint16_t	crc16;
} mesh_v2_hdr_t;

typedef struct __attribute__((packed)) {
	mesh_v2_hdr_t	h;
	uint8_t		payload[MESH_V2_PAYLOAD_MAX];
} mesh_v2_packet_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
	uint16_t	mtu;
	uint16_t	ring_size;
	uint32_t	capabilities;
} mesh_v2_hello_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
} mesh_v2_nodeinfo_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	char		line[MESH_V2_LOG_LINE_MAX];
} mesh_v2_log_line_payload_t;

typedef struct __attribute__((packed)) {
	uint32_t	missing_seq;
} mesh_v2_nack_payload_t;

typedef struct __attribute__((packed)) {
	uint32_t	missing_seq;
} mesh_v2_lost_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		flags;
	uint8_t		ttl;
	uint8_t		fragment_count;
	uint16_t	payload_len;
	uint16_t	fragment_index;
	uint32_t	stream_id;
	uint32_t	seq;
	uint32_t	ack_seq;
	uint32_t	sack_bitmap;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_tunnel_hdr_t;

typedef struct __attribute__((packed)) {
	mesh_v2_tunnel_hdr_t t;
	uint8_t		payload[MESH_V2_TUNNEL_INNER_MAX];
} mesh_v2_tunnel_packet_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
} mesh_v2_tunnel_nodeinfo_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	char		line[MESH_V2_TUNNEL_LOG_LINE_MAX];
} mesh_v2_tunnel_log_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		enable;
	uint8_t		rsv[3];
} mesh_v2_tunnel_log_ctrl_payload_t;

typedef struct __attribute__((packed)) {
	uint32_t	request_id;
	uint8_t		detail;
	uint8_t		rsv[3];
} mesh_v2_task_request_payload_t;

typedef struct __attribute__((packed)) {
	char		name[MESH_V2_TASK_NAME_MAX];
	uint32_t	priority;
	uint32_t	free_words;
	int16_t		cpu_x10;
	uint16_t	rsv;
} mesh_v2_task_entry_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	request_id;
	uint32_t	updated_ms;
	uint32_t	uptime_s;
	uint32_t	cpu_load_x10;
	uint16_t	slot_count;
	uint16_t	task_total;
	uint16_t	task_index;
	uint8_t		task_count;
	uint8_t		flags;
	uint8_t		cpu_valid;
	uint8_t		rsv[3];
	mesh_v2_task_entry_t tasks[MESH_V2_TASK_SNAPSHOT_MAX_ENTRIES];
} mesh_v2_task_snapshot_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
	uint8_t		parent_mac[6];
	uint8_t		root_mac[6];
	uint16_t	layer;
	uint16_t	max_layer;
	int8_t		parent_rssi;
	uint8_t		child_count;
	uint8_t		flags;
	uint32_t	capabilities;
	uint32_t	gap_count;
	uint32_t	lost_count;
	uint32_t	replay_count;
	uint32_t	v1_ok_age_ms;
	uint32_t	v2_ack_age_ms;
	int32_t		last_send_err;
	uint8_t		recovery_phase;
	uint8_t		log_stream_enabled;
	uint16_t	diag_flags;
} mesh_v2_topology_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_topology_payload_t base;
	char		ota_running_label[MESH_OTA_SLOT_LABEL_MAX];
	char		ota_update_label[MESH_OTA_SLOT_LABEL_MAX];
	uint32_t	ota_running_size;
	uint32_t	ota_update_size;
} mesh_v2_topology_v2_payload_t;

#define MESH_V2_TOPO_DIAG_HAS_EXT		0x0001
#define MESH_V2_TOPO_DIAG_RECENT_REBOOT		0x0002
#define MESH_V2_TOPO_DIAG_COMPOSITE_HEALTH	0x0004
#define MESH_V2_TOPO_DIAG_ACK_HEALTH		0x0008
#define MESH_V2_TOPO_DIAG_TX_WITHOUT_ACK	0x0010

#define MESH_V2_RECOVERY_REASON_NONE		0
#define MESH_V2_RECOVERY_REASON_ACK_STALE	1
#define MESH_V2_RECOVERY_REASON_TX_NO_ACK	2
#define MESH_V2_RECOVERY_REASON_ROOTLESS		3
#define MESH_V2_RECOVERY_REASON_NO_PARENT	4
#define MESH_V2_RECOVERY_REASON_PARENT_DISC	5
#define MESH_V2_RECOVERY_REASON_SOFT_RECONNECT	6
#define MESH_V2_RECOVERY_REASON_MESH_RESTART	7

typedef struct __attribute__((packed)) {
	mesh_v2_topology_v2_payload_t v2;
	uint32_t	boot_seq;
	uint32_t	last_recovery_action_ms;
	int32_t		last_mesh_send_err;
	uint16_t	reset_reason;
	uint16_t	parent_disconnect_count;
	uint16_t	no_parent_count;
	uint16_t	rootless_count;
	uint16_t	soft_reconnect_count;
	uint16_t	mesh_restart_count;
	uint8_t		last_parent_disconnect_reason;
	uint8_t		last_recovery_reason;
	uint32_t	ack_stale_count;
	uint32_t	tx_without_ack_count;
	uint8_t		rsv[2];
} mesh_v2_topology_v3_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_topology_v3_payload_t v3;
	uint8_t		self_ap_mac[6];
	uint8_t		rsv[2];
} mesh_v2_topology_v4_payload_t;

typedef struct __attribute__((packed)) {
	uint32_t	ping_id;
	uint32_t	root_session_id;
} mesh_v2_ping_payload_t;

#ifndef __cplusplus
_Static_assert(sizeof(mesh_v2_topology_v3_payload_t) <= MESH_V2_TUNNEL_INNER_MAX,
               "mesh_v2_topology_v3_payload_t exceeds tunnel inner payload");
_Static_assert(sizeof(mesh_v2_topology_v4_payload_t) <= MESH_V2_TUNNEL_INNER_MAX,
               "mesh_v2_topology_v4_payload_t exceeds tunnel inner payload");
#endif

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		flags;
	uint16_t	rsv;
	uint32_t	seq;
	uint32_t	ack_seq;
	uint32_t	sack_bitmap;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_tunnel_ack_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		rsv[3];
	uint32_t	missing_seq;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_tunnel_nack_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		rsv[3];
	uint32_t	missing_seq;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_tunnel_lost_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
	uint16_t	profile_version;
	uint16_t	mtu;
	uint16_t	tx_slots;
	uint16_t	reorder_window;
	uint32_t	capabilities;
	uint32_t	node_session_id;
	uint32_t	root_session_seen;
} mesh_v2_reliable_hello_payload_t;

typedef struct __attribute__((packed)) {
	uint16_t	profile_version;
	uint16_t	mtu;
	uint32_t	capabilities;
	uint32_t	root_session_id;
	uint32_t	node_session_id;
	uint8_t		reset_link;
	uint8_t		rsv[3];
} mesh_v2_reliable_hello_ack_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		flags;
	uint8_t		priority;
	uint8_t		fragment_count;
	uint16_t	payload_len;
	uint16_t	fragment_index;
	uint32_t	stream_id;
	uint32_t	seq;
	uint32_t	tx_ms;
	uint32_t	root_session_id;
	uint32_t	node_session_id;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_reliable_hdr_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		flags;
	uint8_t		reason;
	uint8_t		rsv;
	uint32_t	root_session_id;
	uint32_t	node_session_id;
	uint32_t	ack_seq;
	uint32_t	sack_bitmap;
	uint32_t	nack_seq;
	uint32_t	echo_tx_ms;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_reliable_ack_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		channel_id;
	uint8_t		reason;
	uint16_t	rsv;
	uint32_t	root_session_id;
	uint32_t	node_session_id;
	uint32_t	seq_first;
	uint32_t	seq_last;
	uint8_t		origin_mac[6];
	uint8_t		target_mac[6];
} mesh_v2_reliable_lost_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		kind;
	uint8_t		status;
	uint8_t		text_len;
	uint8_t		rsv;
	uint32_t	command_id;
	char		text[MESH_V2_CONTROL_TEXT_MAX];
} mesh_v2_control_payload_t;

typedef struct __attribute__((packed)) {
	uint64_t	high;
	uint64_t	low;
} mesh_v2_operation_id_t;

size_t keemash_mesh_control_payload_size(uint8_t text_len, bool has_operation_id);
bool keemash_mesh_control_get_operation_id(const void *payload, size_t payload_len,
					   mesh_v2_operation_id_t *operation_id);

typedef struct __attribute__((packed)) {
	int64_t		epoch_sec;
	uint32_t	generation;
	uint32_t	source_uptime_s;
} mesh_v2_time_payload_t;

typedef struct __attribute__((packed)) {
	uint8_t		op;
	uint8_t		status;
	uint16_t	rsv;
	uint32_t	op_id;
	uint32_t	image_size;
	uint32_t	offset;
	uint32_t	len;
	char		project_name[MESH_OTA_PROJECT_MAX];
	char		version[MESH_OTA_VERSION_MAX];
	uint8_t		sha256[MESH_V2_OTA_SHA256_LEN];
	char		message[MESH_OTA_STATUS_MSG_MAX];
} mesh_v2_ota_common_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_ota_common_payload_t c;
} mesh_v2_ota_prepare_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_ota_common_payload_t c;
	uint8_t		data[MESH_V2_OTA_CHUNK_MAX];
} mesh_v2_ota_data_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_ota_common_payload_t c;
} mesh_v2_ota_commit_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_ota_common_payload_t c;
} mesh_v2_ota_abort_payload_t;

typedef struct __attribute__((packed)) {
	mesh_v2_ota_common_payload_t c;
	char		running_label[MESH_OTA_SLOT_LABEL_MAX];
	char		update_label[MESH_OTA_SLOT_LABEL_MAX];
	uint32_t	running_size;
	uint32_t	update_size;
} mesh_v2_ota_status_payload_t;

typedef struct __attribute__((packed)) {
	char		tag[MESH_V2_TAG_MAX];
	uint32_t	uptime_s;
	uint32_t	heap_free;
	uint32_t	heap_min_free;
	uint32_t	heap_total;
	uint32_t	internal_free;
	uint32_t	internal_min_free;
	uint32_t	internal_total;
	uint32_t	psram_free;
	uint32_t	psram_min_free;
	uint32_t	psram_total;
	uint32_t	psram_expected;
	uint32_t	flash_chip;
	uint32_t	app_used;
	uint32_t	app_slot;
	uint32_t	nvs_used;
	uint32_t	nvs_free;
	uint32_t	nvs_available;
	uint32_t	nvs_total;
	uint8_t		psram_enabled;
	uint8_t		rsv[3];
} mesh_v2_memory_payload_t;

typedef struct __attribute__((packed)) {
	uint16_t	metric_id;
	uint8_t		status;
	int8_t		scale10;
	int32_t		value;
} mesh_v2_sensor_entry_t;

typedef struct __attribute__((packed)) {
	uint32_t	generation;
	uint32_t	sample_uptime_ms;
	uint32_t	request_id;
	uint16_t	flags;
	uint8_t		count;
	uint8_t		rsv;
	mesh_v2_sensor_entry_t entries[MESH_V2_SENSOR_MAX_ENTRIES];
} mesh_v2_sensor_snapshot_payload_t;

#ifndef __cplusplus
_Static_assert(sizeof(mesh_v2_hdr_t) + sizeof(mesh_v2_reliable_hdr_t) +
		       MESH_V2_RELIABLE_INNER_MAX <= MESH_V2_PACKET_MAX,
	       "reliable packet exceeds MESH_V2_PACKET_MAX");
_Static_assert(sizeof(mesh_v2_control_payload_t) <= MESH_V2_RELIABLE_INNER_MAX,
	       "control payload unexpectedly requires fragmentation");
_Static_assert(offsetof(mesh_v2_control_payload_t, text) +
		       MESH_V2_CONTROL_TEXT_MAX + sizeof(mesh_v2_operation_id_t) <=
		       MESH_V2_RELIABLE_INNER_MAX,
	       "operation-aware control payload exceeds reliable inner capacity");
_Static_assert(sizeof(mesh_v2_memory_payload_t) <= MESH_V2_RELIABLE_INNER_MAX,
	       "memory payload unexpectedly requires fragmentation");
_Static_assert(sizeof(mesh_v2_sensor_entry_t) == 8,
	       "sensor entry wire size changed");
_Static_assert(sizeof(mesh_v2_sensor_snapshot_payload_t) <=
		       MESH_V2_RELIABLE_INNER_MAX,
	       "sensor snapshot unexpectedly requires fragmentation");
_Static_assert(sizeof(mesh_v2_ota_status_payload_t) <=
		       MESH_V2_RELIABLE_INNER_MAX * MESH_V2_RELIABLE_MAX_FRAGMENTS,
	       "OTA status payload exceeds reliable message capacity");
_Static_assert(sizeof(mesh_v2_ota_data_payload_t) <=
		       MESH_V2_RELIABLE_INNER_MAX * MESH_V2_RELIABLE_MAX_FRAGMENTS,
	       "OTA data payload exceeds reliable message capacity");
_Static_assert(sizeof(mesh_v2_task_snapshot_payload_t) <=
		       MESH_V2_RELIABLE_INNER_MAX * MESH_V2_RELIABLE_MAX_FRAGMENTS,
	       "task snapshot exceeds reliable message capacity");
#endif

#ifdef __cplusplus
}
#endif
