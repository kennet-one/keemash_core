// SPDX-License-Identifier: Apache-2.0
#include "keemash_mesh_node.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_image_format.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"

#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "keemash_mesh_core.h"
#include "keemash_mesh_hooks.h"
#include "keemash_mesh_ota_receiver.h"
#include "keemash_mesh_ota_v3_receiver.h"
#include "nvs.h"
#include "sdkconfig.h"
#if CONFIG_KEEMASH_REL_WAITLIST_WATCHPOINT
#include "esp_cpu.h"
#endif

static const char *TAG = "mesh_v2";

#ifndef CONFIG_KEEMASH_NODE_PSRAM_EXPECTED_BYTES
#define CONFIG_KEEMASH_NODE_PSRAM_EXPECTED_BYTES 0
#endif
#ifndef CONFIG_KEEMASH_NODE_TASK_SLOTS
#define CONFIG_KEEMASH_NODE_TASK_SLOTS 48
#endif
#ifndef MESH_V2_ACK_STALE_MS
#define MESH_V2_ACK_STALE_MS 30000
#endif

#ifndef MESH_V2_HELLO_RETRY_MS
#define MESH_V2_HELLO_RETRY_MS 5000
#endif

#ifndef MESH_V2_HELLO_HEARTBEAT_MS
#define MESH_V2_HELLO_HEARTBEAT_MS 15000
#endif

#define MESH_V2_SESSION_RESYNC_THROTTLE_MS 1000U

#define TASK_SLOT_COUNT CONFIG_KEEMASH_NODE_TASK_SLOTS
#define TASK_CPU_SAMPLE_PERIOD_MS 1000U

#if defined(configNUMBER_OF_CORES)
#define TASK_CPU_CORE_COUNT configNUMBER_OF_CORES
#elif defined(portNUM_PROCESSORS)
#define TASK_CPU_CORE_COUNT portNUM_PROCESSORS
#else
#define TASK_CPU_CORE_COUNT 1
#endif

typedef struct {
	bool used;
	uint32_t seq;
	size_t len;
	uint8_t bytes[MESH_V2_PACKET_MAX];
} replay_slot_t;

typedef struct {
	uint32_t next_seq;
	replay_slot_t ring[MESH_V2_TUNNEL_REPLAY_RING_SIZE];
} tunnel_tx_channel_t;

typedef struct {
	uint32_t expected_seq;
	uint32_t highest_seen_seq;
	uint32_t last_ack_seq;
} tunnel_rx_channel_t;

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static replay_slot_t s_ring[MESH_V2_REPLAY_RING_SIZE];
static tunnel_tx_channel_t s_tunnel_tx[MESH_V2_TUNNEL_CHANNEL_MAX + 1];
static tunnel_rx_channel_t s_tunnel_rx[MESH_V2_TUNNEL_CHANNEL_MAX + 1];
static char s_tag[MESH_V2_TAG_MAX] = "node";
static uint32_t s_session_id = 0;
static uint32_t s_next_seq = 1;
static bool s_inited = false;
static bool s_root_ready = false;
static bool s_lossless_negotiated = false;
static bool s_mesh_route_up = false;
static uint32_t s_last_ack_ms = 0;
static uint32_t s_last_hello_ms = 0;
static uint8_t s_parent_mac[6] = {0};
static uint8_t s_root_origin_mac[6] = {0};
static uint8_t s_topology_root_mac[6] = {0};
static bool s_relay_eligible = false;
static uint16_t s_layer = 0;
static uint16_t s_max_layer = 0;
static int8_t s_parent_rssi = -127;
static uint8_t s_child_count = 0;
static uint8_t s_recovery_phase = 0;
static uint32_t s_tunnel_gap_count = 0;
static uint32_t s_tunnel_lost_count = 0;
static uint32_t s_tunnel_replay_count = 0;
/*
 * Wedge watchdog (2026-11-27, "наглухо" fix): a child that receives NO V2
 * traffic at all for CONFIG_KEEMASH_WEDGE_REBOOT_MS is wedged beyond what
 * the recovery loop can fix (stuck OTA gate, deadlocked worker, radio
 * half-state). Rebooting is the only cure and is cheap: boot-join is
 * faster than any wedged retry loop. Progress = any validated V2 frame
 * from the root (time sync, ACK, control result, OTA chunk) or a mesh
 * join event. NVS counter survives the reboot for diagnostics.
 */
static volatile TickType_t s_wedge_progress_tick = 0;
static esp_timer_handle_t s_wedge_timer = NULL;

/*
 * OTA image self-confirmation (2026-12-03, esp_mixer incident):
 * every child runs CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y, but nothing
 * ever called esp_ota_mark_app_valid_cancel_rollback(), so each OTA image
 * stayed ESP_OTA_IMG_PENDING_VERIFY forever. esp_mixer ran fine for days,
 * crashed once (2026-12-02 18:42) and the bootloader silently rolled it
 * back to a stale pre-V2 slot - the zone feed died for hours while the
 * node still pinged "online". A one-shot timer confirms the running
 * image after 45 s of healthy runtime (init + telemetry running); an
 * image that crashes inside the window still rolls back honestly.
 */
static esp_timer_handle_t s_ota_confirm_timer = NULL;

static void ota_self_confirm_cb(void *arg)
{
	esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
	/* Harmless no-op (logged error) when running from factory or the
	 * image is already confirmed. */
	ESP_LOGI(TAG, "OTA: self-confirm running image err=%d (%s)",
		 (int)err, esp_err_to_name(err));
}

void keemash_ota_self_confirm_arm(void)
{
	if (s_ota_confirm_timer) {
		return; /* already armed this boot */
	}
	const esp_timer_create_args_t args = {
		.callback = ota_self_confirm_cb,
		.name = "ota_confirm",
		.skip_unhandled_events = true,
	};
	if (esp_timer_create(&args, &s_ota_confirm_timer) == ESP_OK) {
		(void)esp_timer_start_once(s_ota_confirm_timer,
					   45U * 1000U * 1000U);
	} else {
		s_ota_confirm_timer = NULL;
		ESP_LOGW(TAG, "OTA self-confirm disabled: no timer");
	}
}

#if CONFIG_KEEMASH_WEDGE_WATCHDOG
static uint32_t s_wedge_reboot_count(void)
{
	nvs_handle_t nvs = 0;
	uint32_t count = 0;
	if (nvs_open("keemash", NVS_READWRITE, &nvs) == ESP_OK) {
		(void)nvs_get_u32(nvs, "wedge_cnt", &count);
		(void)nvs_set_u32(nvs, "wedge_cnt", count + 1);
		(void)nvs_commit(nvs);
		nvs_close(nvs);
	}
	return count + 1;
}
#endif

#if CONFIG_KEEMASH_WEDGE_WATCHDOG
static void wedge_watchdog_cb(void *arg)
{
	(void)arg;
	TickType_t progress = s_wedge_progress_tick;
	uint32_t silence_ms = (uint32_t)((xTaskGetTickCount() - progress) *
	                                 portTICK_PERIOD_MS);
	if (silence_ms < (uint32_t)CONFIG_KEEMASH_WEDGE_REBOOT_MS) {
		return;
	}
	uint32_t count = s_wedge_reboot_count();
	ESP_LOGE(TAG,
	         "wedge watchdog: %lu ms without any root traffic "
	         "(threshold %d ms); rebooting (wedge #%lu)",
	         (unsigned long)silence_ms,
	         (int)CONFIG_KEEMASH_WEDGE_REBOOT_MS,
	         (unsigned long)count);
	esp_restart();
}
#endif

static void wedge_progress_touch(void)
{
#if CONFIG_KEEMASH_WEDGE_TEST_AFTER_S > 0
	/* Fault injection (test builds only): freeze the progress clock
	 * once the node has been up N seconds to prove the watchdog fires. */
	if (esp_timer_get_time() >=
	    (int64_t)CONFIG_KEEMASH_WEDGE_TEST_AFTER_S * 1000000) {
		return;
	}
#endif
	s_wedge_progress_tick = xTaskGetTickCount();
}

uint32_t keemash_mesh_wedge_silence_ms(void)
{
	TickType_t progress = s_wedge_progress_tick;
	return progress == 0 ? 0 :
	       (uint32_t)((xTaskGetTickCount() - progress) *
	                  portTICK_PERIOD_MS);
}

static mesh_v2_node_diag_t s_diag = {0};
static keemash_rel_ctx_t *s_rel = NULL;
static SemaphoreHandle_t s_rel_lock = NULL;
static TaskHandle_t s_rel_task = NULL;
static uint32_t s_rel_last_hello_ms = 0;
static uint8_t s_hello_retry_count = 0;
static SemaphoreHandle_t s_task_cpu_lock = NULL;
static uint32_t s_task_cpu_last_sample_ms = 0;

typedef struct {
	UBaseType_t task_number;
	uint32_t run_time;
} task_cpu_baseline_entry_t;

static task_cpu_baseline_entry_t s_task_cpu_baseline[TASK_SLOT_COUNT];
static UBaseType_t s_task_cpu_baseline_count = 0;
static uint32_t s_task_cpu_baseline_total = 0;
static bool s_task_cpu_baseline_valid = false;

typedef struct {
	bool used;
	uint32_t command_id;
	bool has_operation_id;
	mesh_v2_operation_id_t operation_id;
	uint8_t status;
	char result[64];
} command_cache_t;

static command_cache_t s_command_cache[32];
static uint8_t s_command_cache_next = 0;
static uint32_t s_debug_dedupe_action_count = 0;
static uint32_t s_app_capabilities = 0;

static void mac_copy(uint8_t dst[6], const uint8_t src[6]);
static void local_mac(uint8_t mac[6]);
static uint32_t ms_now(void);
static void task_cpu_prime(void);
static esp_err_t mesh_v2_node_send_task_snapshot(uint32_t request_id);

static uint32_t node_capabilities(void)
{
	uint32_t caps = MESH_V2_CAP_TOPOLOGY | MESH_V2_CAP_TYPED_CONTROL |
			MESH_V2_CAP_TYPED_MEMORY | MESH_V2_CAP_OTA |
			MESH_V2_CAP_TYPED_TIME | MESH_V2_CAP_ACTIVE_PING |
			MESH_V2_CAP_OPERATION_ID;
	caps |= s_app_capabilities;
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
	caps |= MESH_V2_CAP_TUNNEL;
#endif
	if (s_relay_eligible) caps |= MESH_V2_CAP_MESH_RELAY_ELIGIBLE;
	return caps;
}

void mesh_v2_node_enable_capabilities(uint32_t capabilities)
{
	const uint32_t allowed = MESH_V2_CAP_TYPED_SENSOR |
		MESH_V2_CAP_OTA_V3;
	portENTER_CRITICAL(&s_lock);
	s_app_capabilities |= capabilities & allowed;
	portEXIT_CRITICAL(&s_lock);
}

static void command_cache_clear(void)
{
	memset(s_command_cache, 0, sizeof(s_command_cache));
	s_command_cache_next = 0;
}

static esp_err_t rel_send_cb(void *user, const uint8_t dst[6],
			     const void *packet, size_t packet_len)
{
	(void)user;
	return keemash_mesh_transport_send(dst, packet, packet_len);
}

static esp_err_t rel_send_control(uint8_t kind, uint32_t command_id,
				  uint8_t status, const char *text,
				  const mesh_v2_operation_id_t *operation_id)
{
	if (!s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;
	uint8_t wire[MESH_V2_RELIABLE_INNER_MAX] = {0};
	mesh_v2_control_payload_t *result = (mesh_v2_control_payload_t *)wire;
	result->kind = kind;
	result->status = status;
	result->command_id = command_id;
	if (text) {
		size_t n = strnlen(text, sizeof(result->text));
		if (n > sizeof(result->text)) n = sizeof(result->text);
		result->text_len = (uint8_t)n;
		memcpy(result->text, text, n);
	}
	bool has_operation_id = operation_id &&
		(operation_id->high != 0 || operation_id->low != 0);
	size_t payload_len = keemash_mesh_control_payload_size(
		result->text_len, has_operation_id);
	if (payload_len == 0 || payload_len > sizeof(wire)) return ESP_ERR_INVALID_SIZE;
	if (has_operation_id) {
		result->rsv |= MESH_V2_CONTROL_FLAG_OPERATION_ID;
		memcpy(wire + payload_len - sizeof(*operation_id), operation_id,
		       sizeof(*operation_id));
	}
	const uint8_t root[6] = {0};
	return keemash_rel_send(s_rel, root, MESH_V2_TUNNEL_CHANNEL_CONTROL,
				wire, payload_len,
				KEEMASH_REL_PRIORITY_CONTROL);
}

static esp_err_t rel_send_control_result(uint32_t command_id, uint8_t status,
					 const char *text,
					 const mesh_v2_operation_id_t *operation_id)
{
	return rel_send_control(MESH_V2_CONTROL_RESULT, command_id, status, text,
				operation_id);
}

static bool operation_id_eq(const mesh_v2_operation_id_t *a,
			    const mesh_v2_operation_id_t *b)
{
	return a && b && a->high == b->high && a->low == b->low;
}

static command_cache_t *command_cache_find(
	uint32_t command_id, const mesh_v2_operation_id_t *operation_id)
{
	for (size_t i = 0; i < sizeof(s_command_cache) / sizeof(s_command_cache[0]); i++) {
		if (!s_command_cache[i].used) continue;
		if (operation_id && s_command_cache[i].has_operation_id &&
		    operation_id_eq(&s_command_cache[i].operation_id, operation_id)) {
			return &s_command_cache[i];
		}
		if (!operation_id && !s_command_cache[i].has_operation_id &&
		    s_command_cache[i].command_id == command_id) {
			return &s_command_cache[i];
		}
	}
	return NULL;
}

static void command_cache_store(uint32_t command_id,
				const mesh_v2_operation_id_t *operation_id,
				uint8_t status, const char *result)
{
	command_cache_t *slot = &s_command_cache[s_command_cache_next++ %
		(sizeof(s_command_cache) / sizeof(s_command_cache[0]))];
	memset(slot, 0, sizeof(*slot));
	slot->used = true;
	slot->command_id = command_id;
	slot->has_operation_id = operation_id != NULL;
	if (operation_id) slot->operation_id = *operation_id;
	slot->status = status;
	if (result) {
		strncpy(slot->result, result, sizeof(slot->result) - 1);
	}
}

static void rel_deliver_cb(void *user, const uint8_t peer[6], uint8_t channel,
			   const void *payload, size_t payload_len,
			   uint32_t stream_id)
{
	(void)user;
	(void)peer;
	(void)stream_id;
	if (!payload) return;

	if (channel == MESH_V2_TUNNEL_CHANNEL_TASK &&
	    payload_len >= sizeof(mesh_v2_task_request_payload_t)) {
		const mesh_v2_task_request_payload_t *req = payload;
		(void)mesh_v2_node_send_task_snapshot(req->request_id);
		(void)mesh_v2_node_send_memory();
		return;
	}
	if (channel == MESH_V2_TUNNEL_CHANNEL_OTA) {
#if CONFIG_KEEMASH_OTA_V3_ENABLE
		const uint8_t *ota_bytes = payload;
		/* OTA v2 starts with a fixed operation byte in the 1..5 range.
		 * The protobuf OtaMeshMessage starts with a length-delimited tag. */
		if (payload_len > 0U && ota_bytes[0] > MESH_V2_OTA_OP_STATUS) {
			if (keemash_mesh_ota_receiver_active()) return;
			(void)keemash_mesh_ota_v3_receiver_handle(payload,
				payload_len);
			return;
		}
		if (keemash_mesh_ota_v3_receiver_active()) return;
#endif
		if (payload_len >= sizeof(mesh_v2_ota_common_payload_t)) {
			(void)keemash_mesh_ota_receiver_handle_v2(payload, payload_len);
		}
		return;
	}
	if (channel == MESH_V2_TUNNEL_CHANNEL_TIME &&
	    payload_len >= sizeof(mesh_v2_time_payload_t)) {
		keemash_mesh_node_on_time_sync(payload);
		return;
	}
	if (channel != MESH_V2_TUNNEL_CHANNEL_CONTROL ||
	    payload_len < offsetof(mesh_v2_control_payload_t, text)) {
		return;
	}
	const mesh_v2_control_payload_t *command = payload;
	if (command->kind != MESH_V2_CONTROL_COMMAND ||
	    command->text_len > sizeof(command->text) ||
	    payload_len < offsetof(mesh_v2_control_payload_t, text) + command->text_len) {
		return;
	}
	mesh_v2_operation_id_t operation_id = {0};
	bool has_operation_id = keemash_mesh_control_get_operation_id(
		payload, payload_len, &operation_id);
	if ((command->rsv & MESH_V2_CONTROL_FLAG_OPERATION_ID) &&
	    !has_operation_id) {
		return;
	}
	const mesh_v2_operation_id_t *operation =
		has_operation_id ? &operation_id : NULL;
	command_cache_t *cached = command_cache_find(command->command_id, operation);
	if (cached) {
		(void)rel_send_control_result(command->command_id, cached->status,
					     cached->result, operation);
		return;
	}
	char text[MESH_V2_CONTROL_TEXT_MAX + 1];
	memcpy(text, command->text, command->text_len);
	text[command->text_len] = '\0';

	uint8_t status = MESH_V2_CONTROL_STATUS_OK;
	const char *result_text = "accepted";
	char debug_result[48];
	char app_result[MESH_V2_CONTROL_TEXT_MAX + 1] = "";
	if (strcmp(text, "@dbg:dedupe") == 0) {
		s_debug_dedupe_action_count++;
		snprintf(debug_result, sizeof(debug_result),
		         "debug action count=%lu",
		         (unsigned long)s_debug_dedupe_action_count);
		result_text = debug_result;
	} else if (strcmp(text, "@log:1") == 0 || strcmp(text, "@log:0") == 0) {
		mesh_log_ctrl_packet_t ctrl = {0};
		ctrl.h.magic = MESH_PKT_MAGIC;
		ctrl.h.version = MESH_PKT_VERSION;
		ctrl.h.type = MESH_LOG_TYPE_CTRL;
		ctrl.enable = text[5] == '1' ? 1 : 0;
		keemash_mesh_node_on_log_ctrl(ctrl.enable ? true : false);
		result_text = ctrl.enable ? "log enabled" : "log disabled";
	} else if (keemash_mesh_node_on_control_command_result(
		           text, &status, app_result, sizeof(app_result))) {
		app_result[sizeof(app_result) - 1] = '\0';
		if (app_result[0]) {
			result_text = app_result;
		} else {
			result_text = status == MESH_V2_CONTROL_STATUS_OK ? "accepted" : "failed";
		}
	} else if (!keemash_mesh_node_on_control_command(text)) {
		status = MESH_V2_CONTROL_STATUS_UNSUPPORTED;
		result_text = "unsupported";
	}
	command_cache_store(command->command_id, operation, status, result_text);
	(void)rel_send_control_result(command->command_id, status, result_text,
				      operation);
}

static void rel_event_cb(void *user, const uint8_t peer[6], uint8_t channel,
			 uint8_t reason, uint32_t first, uint32_t last)
{
	(void)user;
	(void)peer;
	ESP_LOGW(TAG, "reliable lost ch=%u seq=%lu..%lu reason=%u",
		 (unsigned)channel, (unsigned long)first, (unsigned long)last,
		 (unsigned)reason);
}

static void rel_poll_task(void *arg)
{
	(void)arg;
	for (;;) {
		uint32_t now = ms_now();
		if (s_task_cpu_last_sample_ms == 0 ||
		    (uint32_t)(now - s_task_cpu_last_sample_ms) >=
			    TASK_CPU_SAMPLE_PERIOD_MS) {
			task_cpu_prime();
		}
		if (s_rel && s_rel_lock &&
		    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
			keemash_rel_poll(s_rel);
			const uint8_t root[6] = {0};
			keemash_rel_stats_t stats;
			bool ready = keemash_rel_stats(s_rel, root, &stats) && stats.ready;
			bool stale = ready && stats.ack_age_ms != UINT32_MAX &&
			             stats.ack_age_ms >= MESH_V2_ACK_STALE_MS;
			uint32_t last_hello_ms;
			portENTER_CRITICAL(&s_lock);
			last_hello_ms = s_rel_last_hello_ms;
			portEXIT_CRITICAL(&s_lock);
			uint32_t hello_period_ms = (!ready || stale)
				? MESH_V2_HELLO_RETRY_MS
				: MESH_V2_HELLO_HEARTBEAT_MS;
			if (last_hello_ms == 0 ||
			    (uint32_t)(now - last_hello_ms) >= hello_period_ms) {
				esp_err_t hello_err = keemash_rel_send_hello(
					s_rel, root, s_tag,
					(uint32_t)(esp_timer_get_time() / 1000000ULL),
					node_capabilities());
				if (hello_err == ESP_OK) {
					portENTER_CRITICAL(&s_lock);
					s_rel_last_hello_ms = now;
					if ((!ready || stale) &&
					    s_hello_retry_count < UINT8_MAX) {
						s_hello_retry_count++;
					}
					portEXIT_CRITICAL(&s_lock);
				}
			}
			xSemaphoreGiveRecursive(s_rel_lock);
		}
		vTaskDelay(pdMS_TO_TICKS(250));
	}
}

static esp_err_t reliable_init(void)
{
	if (s_rel) return ESP_OK;
	if (!s_rel_lock) {
		s_rel_lock = xSemaphoreCreateRecursiveMutex();
		if (!s_rel_lock) return ESP_ERR_NO_MEM;
#if CONFIG_KEEMASH_REL_WAITLIST_WATCHPOINT
		/* 2026-11-27 wedge hunt: Queue_t layout (IDF 6 queue.h:116-128) has
		 * xTasksWaitingToReceive at +32; legal stores there happen only when
		 * a task blocks/unblocks on this mutex. With rc.17's zero-timeout
		 * stats take those are rare on the root — any other store is the
		 * heap-corruption writer and the exception dump names its PC. */
		{
			uintptr_t wl = ((uintptr_t)s_rel_lock + 32) & ~(uintptr_t)31;
			esp_err_t wp_err = esp_cpu_set_watchpoint(0, (const void *)wl, 32,
			                                         ESP_CPU_WATCHPOINT_STORE);
			ESP_LOGI(TAG, "wedge hunt: wait-list watchpoint @%p rc=%d",
			         (void *)wl, (int)wp_err);
		}
#endif
	}
	uint8_t mac[6] = {0};
	local_mac(mac);
	keemash_rel_config_t cfg = {
		.root_role = false,
		.max_peers = 1,
		.tx_slots = 40,
		.rx_slots = 24,
		.reassembly_slots = 2,
		.reserved_control_slots = 8,
		.per_peer_tx_slots = 40,
		.per_peer_rx_slots = 24,
		.per_peer_reassembly_slots = 2,
		.per_peer_control_reserve = 8,
		.route_grace_ms = CONFIG_KEEMASH_REL_ROUTE_GRACE_MS,
		.stale_peer_ms = CONFIG_KEEMASH_REL_STALE_PEER_MS,
		.initial_rto_ms = CONFIG_KEEMASH_REL_INITIAL_RTO_MS,
		.min_rto_ms = CONFIG_KEEMASH_REL_MIN_RTO_MS,
		.max_rto_ms = CONFIG_KEEMASH_REL_MAX_RTO_MS,
		.fragment_timeout_ms = CONFIG_KEEMASH_REL_FRAGMENT_TIMEOUT_MS,
		.max_retries = CONFIG_KEEMASH_REL_MAX_RETRIES,
		.fault_drop_data_every = CONFIG_KEEMASH_REL_FAULT_DROP_DATA_EVERY,
		.fault_drop_ack_every = CONFIG_KEEMASH_REL_FAULT_DROP_ACK_EVERY,
		.fault_drop_nack_every = CONFIG_KEEMASH_REL_FAULT_DROP_NACK_EVERY,
		.fault_duplicate_every = CONFIG_KEEMASH_REL_FAULT_DUPLICATE_EVERY,
		.fault_delay_every = CONFIG_KEEMASH_REL_FAULT_DELAY_EVERY,
		.fault_delay_ms = CONFIG_KEEMASH_REL_FAULT_DELAY_MS,
		.fault_reorder_every = CONFIG_KEEMASH_REL_FAULT_REORDER_EVERY,
		.fault_overflow_every = CONFIG_KEEMASH_REL_FAULT_OVERFLOW_EVERY,
		.send = rel_send_cb,
		.deliver = rel_deliver_cb,
		.event = rel_event_cb,
	};
	mac_copy(cfg.local_mac, mac);
	esp_err_t err = keemash_rel_init(&s_rel, &cfg);
	if (err != ESP_OK) return err;
	if (!s_rel_task &&
	    xTaskCreate(rel_poll_task, "mesh_rel", 4096, NULL, 6, &s_rel_task) != pdPASS) {
		keemash_rel_deinit(s_rel);
		s_rel = NULL;
		return ESP_ERR_NO_MEM;
	}
	ESP_LOGI(TAG, "reliable node profile started session=%lu",
		 (unsigned long)keemash_rel_local_session(s_rel));
	return ESP_OK;
}

static void fill_ota_slot_info(char running_label[MESH_OTA_SLOT_LABEL_MAX],
                               char update_label[MESH_OTA_SLOT_LABEL_MAX],
                               uint32_t *running_size,
                               uint32_t *update_size)
{
	const esp_partition_t *running = esp_ota_get_running_partition();
	const esp_partition_t *update = esp_ota_get_next_update_partition(NULL);

	if (running_label) {
		memset(running_label, 0, MESH_OTA_SLOT_LABEL_MAX);
		if (running) {
			strncpy(running_label, running->label, MESH_OTA_SLOT_LABEL_MAX - 1);
		}
	}
	if (update_label) {
		memset(update_label, 0, MESH_OTA_SLOT_LABEL_MAX);
		if (update) {
			strncpy(update_label, update->label, MESH_OTA_SLOT_LABEL_MAX - 1);
		}
	}
	if (running_size) {
		*running_size = running ? (uint32_t)running->size : 0;
	}
	if (update_size) {
		*update_size = update ? (uint32_t)update->size : 0;
	}
}

static uint32_t ms_now(void)
{
	return (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
}

static bool mac_eq(const uint8_t a[6], const uint8_t b[6])
{
	return memcmp(a, b, 6) == 0;
}

static bool mac_is_zero(const uint8_t mac[6])
{
	static const uint8_t zero[6] = {0};
	return mac_eq(mac, zero);
}

static void mac_copy(uint8_t dst[6], const uint8_t src[6])
{
	memcpy(dst, src, 6);
}

static void local_mac(uint8_t mac[6])
{
	keemash_mesh_get_local_mac(mac);
}

static void copy_tag(char *dst, size_t dst_sz, const char *tag)
{
	if (!dst || dst_sz == 0) {
		return;
	}

	const char *src = (tag && tag[0]) ? tag : "node";
	size_t n = strnlen(src, dst_sz - 1);
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static int baseline_task_index(UBaseType_t task_number)
{
	for (UBaseType_t i = 0; i < s_task_cpu_baseline_count; i++) {
		if (s_task_cpu_baseline[i].task_number == task_number) {
			return (int)i;
		}
	}
	return -1;
}

static bool task_cpu_sample(TaskStatus_t tasks[TASK_SLOT_COUNT],
			    UBaseType_t *count_out,
			    uint32_t *cpu_load_x10_out,
			    int16_t task_cpu_x10[TASK_SLOT_COUNT])
{
	if (!tasks || !count_out || !cpu_load_x10_out || !task_cpu_x10 ||
	    !s_task_cpu_lock) {
		return false;
	}
	if (xSemaphoreTake(s_task_cpu_lock, pdMS_TO_TICKS(250)) != pdTRUE) {
		return false;
	}

	uint32_t total_time = 0;
	UBaseType_t count = uxTaskGetSystemState(tasks, TASK_SLOT_COUNT, &total_time);
	if (count > TASK_SLOT_COUNT) {
		count = TASK_SLOT_COUNT;
	}
	for (UBaseType_t i = 0; i < TASK_SLOT_COUNT; i++) {
		task_cpu_x10[i] = -1;
	}

	bool cpu_valid = s_task_cpu_baseline_valid && count > 0;
	uint32_t total_delta = total_time - s_task_cpu_baseline_total;
	uint64_t capacity_delta = (uint64_t)total_delta * TASK_CPU_CORE_COUNT;
	uint64_t idle_delta = 0;

	if (capacity_delta == 0) {
		cpu_valid = false;
	}

	for (UBaseType_t i = 0; i < count; i++) {
		int prev_idx = baseline_task_index(tasks[i].xTaskNumber);
		if (!cpu_valid || prev_idx < 0) {
			continue;
		}

		uint32_t run_delta =
			tasks[i].ulRunTimeCounter -
			s_task_cpu_baseline[(UBaseType_t)prev_idx].run_time;
		uint64_t scaled =
			((uint64_t)run_delta * 1000U + capacity_delta / 2U) /
			capacity_delta;
		if (scaled > 1000U) {
			scaled = 1000U;
		}
		task_cpu_x10[i] = (int16_t)scaled;

		const char *name = tasks[i].pcTaskName ? tasks[i].pcTaskName : "";
		if (strcmp(name, "IDLE0") == 0 || strcmp(name, "IDLE1") == 0 ||
		    strcmp(name, "IDLE") == 0) {
			idle_delta += run_delta;
		}
	}

	if (cpu_valid) {
		if (idle_delta > capacity_delta) {
			idle_delta = capacity_delta;
		}
		uint64_t busy_delta = capacity_delta - idle_delta;
		uint64_t scaled =
			(busy_delta * 1000U + capacity_delta / 2U) /
			capacity_delta;
		if (scaled > 1000U) {
			scaled = 1000U;
		}
		*cpu_load_x10_out = (uint32_t)scaled;
	} else {
		*cpu_load_x10_out = 0;
	}

	for (UBaseType_t i = 0; i < count; i++) {
		s_task_cpu_baseline[i].task_number = tasks[i].xTaskNumber;
		s_task_cpu_baseline[i].run_time = tasks[i].ulRunTimeCounter;
	}
	for (UBaseType_t i = count; i < s_task_cpu_baseline_count; i++) {
		memset(&s_task_cpu_baseline[i], 0,
		       sizeof(s_task_cpu_baseline[i]));
	}
	s_task_cpu_baseline_count = count;
	s_task_cpu_baseline_total = total_time;
	s_task_cpu_baseline_valid = count > 0;
	s_task_cpu_last_sample_ms = ms_now();
	*count_out = count;

	xSemaphoreGive(s_task_cpu_lock);
	return cpu_valid;
}

static void task_cpu_prime(void)
{
	TaskStatus_t tasks[TASK_SLOT_COUNT] = {0};
	int16_t task_cpu_x10[TASK_SLOT_COUNT] = {0};
	UBaseType_t count = 0;
	uint32_t cpu_load_x10 = 0;
	(void)task_cpu_sample(tasks, &count, &cpu_load_x10, task_cpu_x10);
}

static uint16_t crc16_update(uint16_t crc, const uint8_t *data, size_t len)
{
	while (len--) {
		crc ^= (uint16_t)(*data++) << 8;
		for (int i = 0; i < 8; i++) {
			crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
		}
	}
	return crc;
}

static uint16_t packet_crc(const mesh_v2_hdr_t *h, const uint8_t *payload)
{
	mesh_v2_hdr_t tmp = *h;
	tmp.crc16 = 0;

	uint16_t crc = 0xffff;
	crc = crc16_update(crc, (const uint8_t *)&tmp, sizeof(tmp));
	if (tmp.payload_len > 0 && payload) {
		crc = crc16_update(crc, payload, tmp.payload_len);
	}
	return crc;
}

static bool validate_packet(const void *pkt_buf, size_t pkt_len, const mesh_v2_hdr_t **out_h,
                            const uint8_t **out_payload)
{
	if (!pkt_buf || pkt_len < sizeof(mesh_v2_hdr_t)) {
		return false;
	}

	const mesh_v2_hdr_t *h = (const mesh_v2_hdr_t *)pkt_buf;
	if (h->magic != MESH_PKT_MAGIC || h->version != MESH_PKT_VERSION_V2) {
		return false;
	}
	if (h->payload_len > MESH_V2_PAYLOAD_MAX ||
	    pkt_len != sizeof(mesh_v2_hdr_t) + h->payload_len ||
	    pkt_len > MESH_V2_PACKET_MAX) {
		return false;
	}

	const uint8_t *payload = (const uint8_t *)pkt_buf + sizeof(mesh_v2_hdr_t);
	if (packet_crc(h, payload) != h->crc16) {
		ESP_LOGW(TAG, "CRC mismatch type=%u seq=%lu",
		         (unsigned)h->type, (unsigned long)h->seq);
		return false;
	}

	if (out_h) {
		*out_h = h;
	}
	if (out_payload) {
		*out_payload = payload;
	}
	return true;
}

static esp_err_t send_raw_to_root(const uint8_t *bytes, size_t len)
{
	const uint8_t root[6] = {0};
	return keemash_mesh_transport_send(root, bytes, len);
}

static void ring_store_locked(uint32_t seq, const uint8_t *bytes, size_t len)
{
	replay_slot_t *slot = &s_ring[seq % MESH_V2_REPLAY_RING_SIZE];
	slot->used = true;
	slot->seq = seq;
	slot->len = len;
	memcpy(slot->bytes, bytes, len);
}

static void ring_ack_locked(uint32_t ack_seq)
{
	for (uint32_t i = 0; i < MESH_V2_REPLAY_RING_SIZE; i++) {
		if (s_ring[i].used && s_ring[i].seq <= ack_seq) {
			memset(&s_ring[i], 0, sizeof(s_ring[i]));
		}
	}
}

static bool ring_copy_locked(uint32_t seq, uint8_t *out, size_t *out_len)
{
	replay_slot_t *slot = &s_ring[seq % MESH_V2_REPLAY_RING_SIZE];
	if (!slot->used || slot->seq != seq || !out || !out_len) {
		return false;
	}

	memcpy(out, slot->bytes, slot->len);
	*out_len = slot->len;
	return true;
}

#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
static void tunnel_ring_store_locked(uint8_t channel, uint32_t seq, const uint8_t *bytes, size_t len)
{
	if (channel == 0 || channel > MESH_V2_TUNNEL_CHANNEL_MAX) {
		return;
	}

	replay_slot_t *slot = &s_tunnel_tx[channel].ring[seq % MESH_V2_TUNNEL_REPLAY_RING_SIZE];
	slot->used = true;
	slot->seq = seq;
	slot->len = len;
	memcpy(slot->bytes, bytes, len);
}
#endif

static void tunnel_ring_ack_locked(uint8_t channel, uint32_t ack_seq)
{
	if (channel == 0 || channel > MESH_V2_TUNNEL_CHANNEL_MAX) {
		return;
	}

	for (uint32_t i = 0; i < MESH_V2_TUNNEL_REPLAY_RING_SIZE; i++) {
		replay_slot_t *slot = &s_tunnel_tx[channel].ring[i];
		if (slot->used && slot->seq <= ack_seq) {
			memset(slot, 0, sizeof(*slot));
		}
	}
}

static bool tunnel_ring_copy_locked(uint8_t channel, uint32_t seq, uint8_t *out, size_t *out_len)
{
	if (channel == 0 || channel > MESH_V2_TUNNEL_CHANNEL_MAX) {
		return false;
	}

	replay_slot_t *slot = &s_tunnel_tx[channel].ring[seq % MESH_V2_TUNNEL_REPLAY_RING_SIZE];
	if (!slot->used || slot->seq != seq || !out || !out_len) {
		return false;
	}

	memcpy(out, slot->bytes, slot->len);
	*out_len = slot->len;
	return true;
}

static void new_session_locked(void)
{
	s_session_id = esp_random();
	if (s_session_id == 0) {
		s_session_id = 1;
	}
	s_next_seq = 1;
	memset(s_ring, 0, sizeof(s_ring));
	memset(s_tunnel_tx, 0, sizeof(s_tunnel_tx));
	memset(s_tunnel_rx, 0, sizeof(s_tunnel_rx));
	for (uint32_t ch = 0; ch <= MESH_V2_TUNNEL_CHANNEL_MAX; ch++) {
		s_tunnel_tx[ch].next_seq = 1;
		s_tunnel_rx[ch].expected_seq = 1;
	}
	s_tunnel_gap_count = 0;
	s_tunnel_lost_count = 0;
	s_tunnel_replay_count = 0;
	s_root_ready = false;
	s_last_ack_ms = 0;
}

static esp_err_t send_packet(uint8_t type, const void *payload, size_t payload_len, bool reliable)
{
	if (payload_len > MESH_V2_PAYLOAD_MAX ||
	    sizeof(mesh_v2_hdr_t) + payload_len > MESH_V2_PACKET_MAX) {
		return ESP_ERR_INVALID_SIZE;
	}

	if (reliable && !mesh_v2_node_ready()) {
		return ESP_ERR_INVALID_STATE;
	}

	uint8_t buf[MESH_V2_PACKET_MAX];
	memset(buf, 0, sizeof(buf));

	mesh_v2_hdr_t *h = (mesh_v2_hdr_t *)buf;
	h->magic = MESH_PKT_MAGIC;
	h->version = MESH_PKT_VERSION_V2;
	h->type = type;
	h->payload_len = (uint16_t)payload_len;
	local_mac(h->src_mac);

	portENTER_CRITICAL(&s_lock);
	h->session_id = s_session_id;
	if (reliable) {
		h->seq = s_next_seq++;
	}
	portEXIT_CRITICAL(&s_lock);

	if (payload && payload_len > 0) {
		memcpy(buf + sizeof(mesh_v2_hdr_t), payload, payload_len);
	}
	h->crc16 = packet_crc(h, buf + sizeof(mesh_v2_hdr_t));

	size_t pkt_len = sizeof(mesh_v2_hdr_t) + payload_len;

	if (reliable) {
		portENTER_CRITICAL(&s_lock);
		ring_store_locked(h->seq, buf, pkt_len);
		portEXIT_CRITICAL(&s_lock);
	}

	return send_raw_to_root(buf, pkt_len);
}

static esp_err_t send_lost(uint32_t missing_seq)
{
	mesh_v2_lost_payload_t p = {
		.missing_seq = missing_seq,
	};
	return send_packet(MESH_V2_TYPE_LOST, &p, sizeof(p), false);
}

static esp_err_t send_tunnel_control_packet(uint8_t type, const void *payload, size_t payload_len)
{
	return send_packet(type, payload, payload_len, false);
}

static esp_err_t send_tunnel_lost(uint8_t channel, uint32_t missing_seq)
{
	mesh_v2_tunnel_lost_payload_t p;
	memset(&p, 0, sizeof(p));
	p.channel_id = channel;
	p.missing_seq = missing_seq;
	local_mac(p.origin_mac);
	memset(p.target_mac, 0, sizeof(p.target_mac));
	return send_tunnel_control_packet(MESH_V2_TYPE_TUNNEL_LOST, &p, sizeof(p));
}

static esp_err_t send_tunnel_ack(const mesh_v2_hdr_t *h, const mesh_v2_tunnel_hdr_t *t,
                                 uint32_t ack_seq)
{
	(void)h;
	mesh_v2_tunnel_ack_payload_t p;
	memset(&p, 0, sizeof(p));
	p.channel_id = t->channel_id;
	p.flags = MESH_V2_TUNNEL_FLAG_E2E_ACK | MESH_V2_TUNNEL_FLAG_HOP_ACK;
	p.seq = t->seq;
	p.ack_seq = ack_seq;
	p.sack_bitmap = 0;
	mac_copy(p.origin_mac, t->origin_mac);
	mac_copy(p.target_mac, t->target_mac);
	return send_tunnel_control_packet(MESH_V2_TYPE_TUNNEL_ACK, &p, sizeof(p));
}

static esp_err_t send_tunnel_nack(const mesh_v2_hdr_t *h, const mesh_v2_tunnel_hdr_t *t,
                                  uint32_t missing_seq)
{
	(void)h;
	mesh_v2_tunnel_nack_payload_t p;
	memset(&p, 0, sizeof(p));
	p.channel_id = t->channel_id;
	p.missing_seq = missing_seq;
	mac_copy(p.origin_mac, t->origin_mac);
	mac_copy(p.target_mac, t->target_mac);
	return send_tunnel_control_packet(MESH_V2_TYPE_TUNNEL_NACK, &p, sizeof(p));
}

#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
static esp_err_t send_tunnel_packet(uint8_t channel, const void *inner_payload,
                                    size_t inner_len, bool reliable)
{
	if (channel == 0 || channel > MESH_V2_TUNNEL_CHANNEL_MAX ||
	    inner_len > MESH_V2_TUNNEL_INNER_MAX ||
	    sizeof(mesh_v2_tunnel_hdr_t) + inner_len > MESH_V2_PAYLOAD_MAX) {
		return ESP_ERR_INVALID_ARG;
	}

	if (reliable && !mesh_v2_node_ready()) {
		return ESP_ERR_INVALID_STATE;
	}

	uint8_t payload[MESH_V2_PAYLOAD_MAX];
	memset(payload, 0, sizeof(payload));

	mesh_v2_tunnel_hdr_t *t = (mesh_v2_tunnel_hdr_t *)payload;
	t->channel_id = channel;
	t->flags = MESH_V2_TUNNEL_FLAG_E2E_ACK | MESH_V2_TUNNEL_FLAG_HOP_ACK;
	t->ttl = MESH_V2_TUNNEL_TTL_DEFAULT;
	t->fragment_count = 1;
	t->payload_len = (uint16_t)inner_len;
	t->fragment_index = 0;
	t->stream_id = channel;
	t->ack_seq = 0;
	t->sack_bitmap = 0;
	local_mac(t->origin_mac);
	memset(t->target_mac, 0, sizeof(t->target_mac)); // zero means root.

	portENTER_CRITICAL(&s_lock);
	if (reliable) {
		t->seq = s_tunnel_tx[channel].next_seq++;
	}
	portEXIT_CRITICAL(&s_lock);

	if (inner_payload && inner_len > 0) {
		memcpy(payload + sizeof(*t), inner_payload, inner_len);
	}

	uint8_t buf[MESH_V2_PACKET_MAX];
	memset(buf, 0, sizeof(buf));

	mesh_v2_hdr_t *h = (mesh_v2_hdr_t *)buf;
	h->magic = MESH_PKT_MAGIC;
	h->version = MESH_PKT_VERSION_V2;
	h->type = MESH_V2_TYPE_TUNNEL_DATA;
	h->payload_len = (uint16_t)(sizeof(*t) + inner_len);
	local_mac(h->src_mac);

	portENTER_CRITICAL(&s_lock);
	h->session_id = s_session_id;
	portEXIT_CRITICAL(&s_lock);

	memcpy(buf + sizeof(*h), payload, h->payload_len);
	h->crc16 = packet_crc(h, buf + sizeof(*h));

	size_t pkt_len = sizeof(*h) + h->payload_len;

	if (reliable) {
		portENTER_CRITICAL(&s_lock);
		tunnel_ring_store_locked(channel, t->seq, buf, pkt_len);
		portEXIT_CRITICAL(&s_lock);
	}

	return send_raw_to_root(buf, pkt_len);
}
#endif

static esp_err_t send_hello(bool reset_session)
{
	mesh_v2_hello_payload_t p;
	memset(&p, 0, sizeof(p));

	portENTER_CRITICAL(&s_lock);
	copy_tag(p.tag, sizeof(p.tag), s_tag);
	if (reset_session) {
		new_session_locked();
	}
	s_last_hello_ms = ms_now();
	portEXIT_CRITICAL(&s_lock);

	p.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000ULL);
	p.mtu = MESH_V2_PACKET_MAX;
	p.ring_size = MESH_V2_TUNNEL_REPLAY_RING_SIZE;
	p.capabilities = node_capabilities();
	esp_err_t err = ESP_ERR_INVALID_STATE;
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
	err = send_packet(MESH_V2_TYPE_HELLO, &p, sizeof(p), false);
#endif
	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
		const uint8_t root[6] = {0};
		esp_err_t rel_err = keemash_rel_send_hello(
			s_rel, root, s_tag,
			(uint32_t)(esp_timer_get_time() / 1000000ULL),
			node_capabilities());
		xSemaphoreGiveRecursive(s_rel_lock);
		if (rel_err == ESP_OK) {
			portENTER_CRITICAL(&s_lock);
			s_rel_last_hello_ms = ms_now();
			portEXIT_CRITICAL(&s_lock);
		}
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
		if (rel_err == ESP_OK) err = rel_err;
#else
		err = rel_err;
#endif
	}
	if (err != ESP_OK) ESP_LOGW(TAG, "HELLO send failed: %s", esp_err_to_name(err));
	return err;
}

static void recover_root_link_if_needed(void)
{
	uint32_t now = ms_now();
	bool send = false;
	bool reset = false;
	keemash_rel_stats_t rel_stats = {0};

	if (mesh_v2_node_reliable_stats(&rel_stats) && rel_stats.ready &&
	    rel_stats.ack_age_ms < MESH_V2_ACK_STALE_MS) {
		return;
	}

	portENTER_CRITICAL(&s_lock);
	{
		bool hello_due = s_last_hello_ms == 0 ||
		                 (uint32_t)(now - s_last_hello_ms) >= MESH_V2_HELLO_RETRY_MS;
		bool ack_stale = s_root_ready &&
		                 (s_last_ack_ms == 0 ||
		                  (uint32_t)(now - s_last_ack_ms) >= MESH_V2_ACK_STALE_MS);

		if ((!s_root_ready && hello_due) || (ack_stale && hello_due)) {
			send = true;
			reset = ack_stale;
		}
	}
	portEXIT_CRITICAL(&s_lock);

	if (send) {
		if (keemash_mesh_ota_receiver_active() ||
		    keemash_mesh_ota_v3_receiver_active()) {
			reset = false;
		}
		if (reset) {
			ESP_LOGW(TAG, "root ACK stale, restarting V2 session");
		}
		send_hello(reset);
	}
}

void mesh_v2_node_init(const char *tag)
{
	portENTER_CRITICAL(&s_lock);
	if (!s_inited) {
		new_session_locked();
		s_inited = true;
	}
	copy_tag(s_tag, sizeof(s_tag), tag);
	portEXIT_CRITICAL(&s_lock);
	wedge_progress_touch();
#if CONFIG_KEEMASH_WEDGE_WATCHDOG
	if (!s_wedge_timer) {
		const esp_timer_create_args_t args = {
			.callback = wedge_watchdog_cb,
			.name = "wedge_wdg",
			.skip_unhandled_events = true,
		};
		if (esp_timer_create(&args, &s_wedge_timer) == ESP_OK) {
			/* 30 s period; the callback only compares ticks. */
			(void)esp_timer_start_periodic(s_wedge_timer,
			                               30U * 1000U * 1000U);
		} else {
			s_wedge_timer = NULL;
			ESP_LOGW(TAG, "wedge watchdog disabled: no timer");
		}
	}
#endif
	if (!s_task_cpu_lock) {
		s_task_cpu_lock = xSemaphoreCreateMutex();
		if (!s_task_cpu_lock) {
			ESP_LOGW(TAG, "task CPU sampler disabled: no memory");
		}
	}
	if (!s_task_cpu_baseline_valid) {
		task_cpu_prime();
	}
	ESP_ERROR_CHECK_WITHOUT_ABORT(reliable_init());
	keemash_ota_self_confirm_arm();
}

void mesh_v2_node_on_mesh_connected(void)
{
	/* A mesh join/parent event is progress for the wedge watchdog. */
	wedge_progress_touch();
	portENTER_CRITICAL(&s_lock);
	s_mesh_route_up = true;
	portEXIT_CRITICAL(&s_lock);
	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
		const uint8_t root[6] = {0};
		(void)keemash_rel_peer_route(s_rel, root, true);
		xSemaphoreGiveRecursive(s_rel_lock);
	}
	/*
	 * A parent switch changes the ESP-MESH route, not the node boot session.
	 * Keep the session and replay state so unacknowledged end-to-end frames can
	 * continue through the new parent without being reported as lost.
	 */
	send_hello(false);
}

void mesh_v2_node_on_mesh_disconnected(void)
{
	portENTER_CRITICAL(&s_lock);
	s_root_ready = false;
	s_mesh_route_up = false;
	s_last_ack_ms = 0;
	portEXIT_CRITICAL(&s_lock);
	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
		const uint8_t root[6] = {0};
		(void)keemash_rel_peer_route(s_rel, root, false);
		xSemaphoreGiveRecursive(s_rel_lock);
	}
}

void mesh_v2_node_set_root_mac(const uint8_t root_mac[6])
{
	portENTER_CRITICAL(&s_lock);
	if (root_mac) mac_copy(s_root_origin_mac, root_mac);
	else memset(s_root_origin_mac, 0, sizeof(s_root_origin_mac));
	portEXIT_CRITICAL(&s_lock);
}

void mesh_v2_node_forget_root(void)
{
	portENTER_CRITICAL(&s_lock);
	memset(s_root_origin_mac, 0, sizeof(s_root_origin_mac));
	s_lossless_negotiated = false;
	s_hello_retry_count = 0;
	portEXIT_CRITICAL(&s_lock);
	command_cache_clear();
}

bool mesh_v2_node_get_root_mac(uint8_t root_mac[6])
{
	if (!root_mac) return false;
	portENTER_CRITICAL(&s_lock);
	mac_copy(root_mac, s_root_origin_mac);
	portEXIT_CRITICAL(&s_lock);
	return !mac_is_zero(root_mac);
}

void mesh_v2_node_set_relay_eligible(bool eligible)
{
	portENTER_CRITICAL(&s_lock);
	s_relay_eligible = eligible;
	portEXIT_CRITICAL(&s_lock);
}

void mesh_v2_node_update_topology(const uint8_t parent_mac[6],
                                  const uint8_t root_mac[6],
                                  uint16_t layer,
                                  uint16_t max_layer,
                                  int8_t parent_rssi,
                                  uint8_t child_count)
{
	portENTER_CRITICAL(&s_lock);
	if (parent_mac) {
		mac_copy(s_parent_mac, parent_mac);
	}
	if (root_mac) {
		mac_copy(s_topology_root_mac, root_mac);
	}
	s_layer = layer;
	s_max_layer = max_layer;
	s_parent_rssi = parent_rssi;
	s_child_count = child_count;
	portEXIT_CRITICAL(&s_lock);
}

void mesh_v2_node_update_diagnostics(const mesh_v2_node_diag_t *diag)
{
	if (!diag) {
		return;
	}

	portENTER_CRITICAL(&s_lock);
	s_diag = *diag;
	portEXIT_CRITICAL(&s_lock);
}

bool mesh_v2_node_ready(void)
{
	bool ready;
	portENTER_CRITICAL(&s_lock);
	ready = s_root_ready;
	portEXIT_CRITICAL(&s_lock);
	return ready || mesh_v2_node_reliable_ready();
}

bool mesh_v2_node_lossless_negotiated(void)
{
	bool negotiated;
	portENTER_CRITICAL(&s_lock);
	negotiated = s_lossless_negotiated;
	portEXIT_CRITICAL(&s_lock);
	return negotiated;
}

keemash_mesh_root_health_t mesh_v2_node_root_health(void)
{
	bool route_up;
	bool negotiated;
	portENTER_CRITICAL(&s_lock);
	route_up = s_mesh_route_up;
	negotiated = s_lossless_negotiated;
	portEXIT_CRITICAL(&s_lock);
	if (!route_up) return KEEMASH_MESH_ROOT_DISCONNECTED;
	if (mesh_v2_node_ack_fresh(MESH_V2_ACK_STALE_MS)) {
		return KEEMASH_MESH_ROOT_HEALTHY;
	}
	return negotiated ? KEEMASH_MESH_ROOT_RECOVERING
			  : KEEMASH_MESH_ROOT_NEGOTIATING;
}

bool mesh_v2_node_protocol_recovery_exhausted(void)
{
	bool exhausted;
	portENTER_CRITICAL(&s_lock);
	exhausted = s_mesh_route_up && s_hello_retry_count >= 6;
	portEXIT_CRITICAL(&s_lock);
	return exhausted && !mesh_v2_node_ack_fresh(MESH_V2_ACK_STALE_MS);
}

uint32_t mesh_v2_node_ack_age_ms(void)
{
	uint32_t last_ack = 0;

	portENTER_CRITICAL(&s_lock);
	last_ack = s_last_ack_ms;
	portEXIT_CRITICAL(&s_lock);

	keemash_rel_stats_t rel;
	if (mesh_v2_node_reliable_stats(&rel) && rel.ready) {
		return rel.ack_age_ms;
	}
	if (last_ack == 0) return UINT32_MAX;
	return (uint32_t)(ms_now() - last_ack);
}

void mesh_v2_node_set_recovery_phase(uint8_t phase)
{
	portENTER_CRITICAL(&s_lock);
	s_recovery_phase = phase;
	portEXIT_CRITICAL(&s_lock);
}

bool mesh_v2_node_ack_fresh(uint32_t max_age_ms)
{
	bool ready = false;
	uint32_t last_ack = 0;

	portENTER_CRITICAL(&s_lock);
	ready = s_root_ready;
	last_ack = s_last_ack_ms;
	portEXIT_CRITICAL(&s_lock);

	keemash_rel_stats_t rel;
	if (mesh_v2_node_reliable_stats(&rel) && rel.ready &&
	    rel.ack_age_ms <= max_age_ms) {
		return true;
	}
	if (!ready || last_ack == 0) return false;
	return (uint32_t)(ms_now() - last_ack) <= max_age_ms;
}

void mesh_v2_node_kick_root(void)
{
	recover_root_link_if_needed();
}

esp_err_t mesh_v2_node_force_hello(bool reset_session)
{
	return send_hello(reset_session);
}

esp_err_t mesh_v2_node_send_nodeinfo(void)
{
	mesh_v2_tunnel_nodeinfo_payload_t p;
	memset(&p, 0, sizeof(p));

	recover_root_link_if_needed();

	portENTER_CRITICAL(&s_lock);
	copy_tag(p.tag, sizeof(p.tag), s_tag);
	portEXIT_CRITICAL(&s_lock);

	p.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000ULL);
	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
		const uint8_t root[6] = {0};
		if (keemash_rel_peer_ready(s_rel, root)) {
			esp_err_t rel_err = keemash_rel_send(
				s_rel, root, MESH_V2_TUNNEL_CHANNEL_NODEINFO,
				&p, sizeof(p), KEEMASH_REL_PRIORITY_NORMAL);
			xSemaphoreGiveRecursive(s_rel_lock);
			if (rel_err == ESP_OK) return ESP_OK;
		} else {
			xSemaphoreGiveRecursive(s_rel_lock);
		}
	}
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
	return send_tunnel_packet(MESH_V2_TUNNEL_CHANNEL_NODEINFO, &p, sizeof(p), true);
#else
	return ESP_ERR_INVALID_STATE;
#endif
}

esp_err_t mesh_v2_node_send_log_line(const char *line)
{
	if (!line) {
		return ESP_ERR_INVALID_ARG;
	}

	mesh_v2_tunnel_log_payload_t p;
	memset(&p, 0, sizeof(p));

	recover_root_link_if_needed();

	portENTER_CRITICAL(&s_lock);
	copy_tag(p.tag, sizeof(p.tag), s_tag);
	portEXIT_CRITICAL(&s_lock);

	size_t n = strnlen(line, sizeof(p.line) - 1);
	memcpy(p.line, line, n);
	p.line[n] = '\0';

	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
		const uint8_t root[6] = {0};
		if (keemash_rel_peer_ready(s_rel, root)) {
			esp_err_t rel_err = keemash_rel_send(
				s_rel, root, MESH_V2_TUNNEL_CHANNEL_LOG,
				&p, sizeof(p), KEEMASH_REL_PRIORITY_LOG);
			xSemaphoreGiveRecursive(s_rel_lock);
			if (rel_err == ESP_OK) return ESP_OK;
		} else {
			xSemaphoreGiveRecursive(s_rel_lock);
		}
	}
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
	return send_tunnel_packet(MESH_V2_TUNNEL_CHANNEL_LOG, &p, sizeof(p), true);
#else
	return ESP_ERR_INVALID_STATE;
#endif
}

esp_err_t mesh_v2_node_send_topology(void)
{
	mesh_v2_topology_v4_payload_t p;
	memset(&p, 0, sizeof(p));
	mesh_v2_node_diag_t diag;

	recover_root_link_if_needed();

	portENTER_CRITICAL(&s_lock);
	copy_tag(p.v3.v2.base.tag, sizeof(p.v3.v2.base.tag), s_tag);
	mac_copy(p.v3.v2.base.parent_mac, s_parent_mac);
	mac_copy(p.v3.v2.base.root_mac, s_topology_root_mac);
	p.v3.v2.base.layer = s_layer;
	p.v3.v2.base.max_layer = s_max_layer;
	p.v3.v2.base.parent_rssi = s_parent_rssi;
	p.v3.v2.base.child_count = s_child_count;
	p.v3.v2.base.gap_count = s_tunnel_gap_count;
	p.v3.v2.base.lost_count = s_tunnel_lost_count;
	p.v3.v2.base.replay_count = s_tunnel_replay_count;
	p.v3.v2.base.recovery_phase = s_recovery_phase;
	diag = s_diag;
	portEXIT_CRITICAL(&s_lock);

	p.v3.v2.base.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000ULL);
	p.v3.v2.base.capabilities = node_capabilities() | MESH_V2_CAP_RELIABLE_E2E |
	                         MESH_V2_CAP_SACK | MESH_V2_CAP_FRAGMENT |
	                         MESH_V2_CAP_TYPED_CONTROL | MESH_V2_CAP_TYPED_MEMORY;
	p.v3.v2.base.v1_ok_age_ms = keemash_mesh_node_v1_ok_age_ms();
	p.v3.v2.base.v2_ack_age_ms = mesh_v2_node_ack_age_ms();
	p.v3.v2.base.last_send_err = diag.last_mesh_send_err;
	p.v3.v2.base.log_stream_enabled = keemash_mesh_node_log_stream_enabled() ? 1 : 0;
	p.v3.v2.base.diag_flags = MESH_V2_TOPO_DIAG_HAS_EXT | diag.diag_flags;
	if (p.v3.v2.base.uptime_s < 300U) {
		p.v3.v2.base.diag_flags |= MESH_V2_TOPO_DIAG_RECENT_REBOOT;
	}
	uint32_t running_size = 0;
	uint32_t update_size = 0;
	fill_ota_slot_info(p.v3.v2.ota_running_label, p.v3.v2.ota_update_label,
	                   &running_size, &update_size);
	p.v3.v2.ota_running_size = running_size;
	p.v3.v2.ota_update_size = update_size;
	p.v3.boot_seq = diag.boot_seq;
	p.v3.last_recovery_action_ms = diag.last_recovery_action_ms;
	p.v3.last_mesh_send_err = diag.last_mesh_send_err;
	p.v3.ack_stale_count = diag.ack_stale_count;
	p.v3.tx_without_ack_count = diag.tx_without_ack_count;
	p.v3.reset_reason = diag.reset_reason;
	p.v3.parent_disconnect_count = diag.parent_disconnect_count;
	p.v3.no_parent_count = diag.no_parent_count;
	p.v3.rootless_count = diag.rootless_count;
	p.v3.soft_reconnect_count = diag.soft_reconnect_count;
	p.v3.mesh_restart_count = diag.mesh_restart_count;
	p.v3.last_parent_disconnect_reason = diag.last_parent_disconnect_reason;
	p.v3.last_recovery_reason = diag.last_recovery_reason;
	(void)keemash_mesh_get_ap_mac(p.self_ap_mac);

	esp_err_t err = ESP_ERR_INVALID_STATE;
	if (s_rel && s_rel_lock &&
	    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
		const uint8_t root[6] = {0};
		if (keemash_rel_peer_ready(s_rel, root)) {
			err = keemash_rel_send(s_rel, root,
				MESH_V2_TUNNEL_CHANNEL_TOPOLOGY, &p, sizeof(p),
				KEEMASH_REL_PRIORITY_NORMAL);
		}
		xSemaphoreGiveRecursive(s_rel_lock);
	}
	if (err != ESP_OK) {
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
		err = send_tunnel_packet(MESH_V2_TUNNEL_CHANNEL_TOPOLOGY,
					 &p, sizeof(p), true);
#endif
	}
	portENTER_CRITICAL(&s_lock);
	s_diag.last_mesh_send_err = (int32_t)err;
	portEXIT_CRITICAL(&s_lock);
	return err;
}

static esp_err_t mesh_v2_node_send_task_snapshot(uint32_t request_id)
{
	static TaskStatus_t tasks[TASK_SLOT_COUNT];
	int16_t task_cpu_x10[TASK_SLOT_COUNT];
	UBaseType_t count = 0;
	uint32_t cpu_load_x10 = 0;
	bool cpu_valid = false;
	char tag[MESH_V2_TAG_MAX];
	esp_err_t first_err = ESP_OK;

	memset(tasks, 0, sizeof(tasks));
	cpu_valid = task_cpu_sample(tasks, &count, &cpu_load_x10,
				    task_cpu_x10);

	portENTER_CRITICAL(&s_lock);
	copy_tag(tag, sizeof(tag), s_tag);
	portEXIT_CRITICAL(&s_lock);

	for (UBaseType_t start = 0; start < count || start == 0; start += MESH_V2_TASK_SNAPSHOT_MAX_ENTRIES) {
		mesh_v2_task_snapshot_payload_t p;
		memset(&p, 0, sizeof(p));

		copy_tag(p.tag, sizeof(p.tag), tag);
		p.request_id = request_id;
		p.updated_ms = ms_now();
		p.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000ULL);
		p.cpu_valid = cpu_valid ? 1 : 0;
		p.cpu_load_x10 = cpu_load_x10;
		p.slot_count = TASK_SLOT_COUNT;
		p.task_total = (uint16_t)count;
		p.task_index = (uint16_t)start;

		UBaseType_t left = count > start ? (count - start) : 0;
		if (left > MESH_V2_TASK_SNAPSHOT_MAX_ENTRIES) {
			left = MESH_V2_TASK_SNAPSHOT_MAX_ENTRIES;
		}
		p.task_count = (uint8_t)left;
		if (start + left >= count) {
			p.flags |= MESH_V2_TASK_SNAPSHOT_FLAG_LAST;
		}

		for (UBaseType_t i = 0; i < left; i++) {
			const TaskStatus_t *src = &tasks[start + i];
			mesh_v2_task_entry_t *dst = &p.tasks[i];
			const char *name = src->pcTaskName && src->pcTaskName[0]
				? src->pcTaskName
				: "noname";
			copy_tag(dst->name, sizeof(dst->name), name);
			dst->priority = (uint32_t)src->uxCurrentPriority;
			dst->free_words = (uint32_t)src->usStackHighWaterMark;
			dst->cpu_x10 = task_cpu_x10[start + i];
		}

		esp_err_t err = ESP_ERR_INVALID_STATE;
		if (s_rel && s_rel_lock &&
		    xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) == pdTRUE) {
			const uint8_t root[6] = {0};
			if (keemash_rel_peer_ready(s_rel, root)) {
				err = keemash_rel_send(s_rel, root,
					MESH_V2_TUNNEL_CHANNEL_TASK, &p, sizeof(p),
					KEEMASH_REL_PRIORITY_HIGH);
			}
			xSemaphoreGiveRecursive(s_rel_lock);
		}
		if (err != ESP_OK) {
#if CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
			err = send_tunnel_packet(MESH_V2_TUNNEL_CHANNEL_TASK,
						 &p, sizeof(p), true);
#endif
		}
		if (err != ESP_OK && first_err == ESP_OK) {
			first_err = err;
		}

		if (count == 0) {
			break;
		}
	}

	return first_err;
}

esp_err_t mesh_v2_node_send_memory(void)
{
	mesh_v2_memory_payload_t p = {0};
	portENTER_CRITICAL(&s_lock);
	copy_tag(p.tag, sizeof(p.tag), s_tag);
	portEXIT_CRITICAL(&s_lock);
	p.uptime_s = (uint32_t)(esp_timer_get_time() / 1000000ULL);
	p.heap_free = heap_caps_get_free_size(MALLOC_CAP_8BIT);
	p.heap_min_free = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
	p.heap_total = heap_caps_get_total_size(MALLOC_CAP_8BIT);
	p.internal_free = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	p.internal_min_free = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	p.internal_total = heap_caps_get_total_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
	p.psram_free = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	p.psram_min_free = heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	p.psram_total = heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
	p.psram_expected = CONFIG_KEEMASH_NODE_PSRAM_EXPECTED_BYTES;
	p.psram_enabled = p.psram_total > 0 ? 1 : 0;
	uint32_t flash_chip = 0;
	if (esp_flash_get_size(NULL, &flash_chip) == ESP_OK) {
		p.flash_chip = flash_chip;
	}

	const esp_partition_t *running = esp_ota_get_running_partition();
	if (running) {
		p.app_slot = running->size;
		esp_partition_pos_t pos = {
			.offset = running->address,
			.size = running->size,
		};
		esp_image_metadata_t meta = {0};
		if (esp_image_get_metadata(&pos, &meta) == ESP_OK) {
			p.app_used = meta.image_len;
		}
	}
	nvs_stats_t stats = {0};
	if (nvs_get_stats(NULL, &stats) == ESP_OK) {
		p.nvs_used = stats.used_entries;
		p.nvs_free = stats.free_entries;
		p.nvs_available = stats.available_entries;
		p.nvs_total = stats.total_entries;
	}

	if (!s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;
	const uint8_t root[6] = {0};
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) != pdTRUE) {
		return ESP_ERR_TIMEOUT;
	}
	esp_err_t err = keemash_rel_send(s_rel, root,
		MESH_V2_TUNNEL_CHANNEL_MEMORY, &p, sizeof(p),
		KEEMASH_REL_PRIORITY_HIGH);
	xSemaphoreGiveRecursive(s_rel_lock);
	return err;
}

esp_err_t mesh_v2_node_send_sensor_snapshot(
	const mesh_v2_sensor_snapshot_payload_t *snapshot)
{
	if (!keemash_mesh_sensor_snapshot_valid(snapshot, sizeof(*snapshot))) {
		return ESP_ERR_INVALID_ARG;
	}
	if (!s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;

	const uint8_t root[6] = {0};
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) != pdTRUE) {
		return ESP_ERR_TIMEOUT;
	}
	esp_err_t err = keemash_rel_send(s_rel, root,
		MESH_V2_TUNNEL_CHANNEL_SENSOR, snapshot, sizeof(*snapshot),
		KEEMASH_REL_PRIORITY_HIGH);
	xSemaphoreGiveRecursive(s_rel_lock);
	return err;
}

esp_err_t mesh_v2_node_send_ota_status(const mesh_v2_ota_status_payload_t *status)
{
	if (!status) return ESP_ERR_INVALID_ARG;
	if (!s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;
	const uint8_t root[6] = {0};
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) != pdTRUE) {
		return ESP_ERR_TIMEOUT;
	}
	esp_err_t err = keemash_rel_send(s_rel, root,
		MESH_V2_TUNNEL_CHANNEL_OTA, status, sizeof(*status),
		KEEMASH_REL_PRIORITY_OTA);
	xSemaphoreGiveRecursive(s_rel_lock);
	return err;
}

esp_err_t mesh_v2_node_send_ota_v3_message(
	const keemash_fabric_v2_OtaMeshMessage *message)
{
	if (!message || !s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;
	uint8_t *wire = malloc(keemash_fabric_v2_OtaMeshMessage_size);
	if (!wire) return ESP_ERR_NO_MEM;
	size_t wire_len = 0U;
	esp_err_t err = keemash_ota_v3_encode_mesh_message(message, wire,
		keemash_fabric_v2_OtaMeshMessage_size, &wire_len);
	if (err == ESP_OK) {
		const uint8_t root[6] = {0};
		if (xSemaphoreTakeRecursive(s_rel_lock,
			pdMS_TO_TICKS(1000)) != pdTRUE) {
			err = ESP_ERR_TIMEOUT;
		} else {
			err = keemash_rel_send(s_rel, root,
				MESH_V2_TUNNEL_CHANNEL_OTA, wire, wire_len,
				KEEMASH_REL_PRIORITY_OTA);
			xSemaphoreGiveRecursive(s_rel_lock);
		}
	}
	free(wire);
	return err;
}

esp_err_t mesh_v2_node_fabric_identity(keemash_fabric_id_t *node_id,
	uint64_t *boot_session)
{
	if (!node_id || !boot_session || !s_rel) return ESP_ERR_INVALID_ARG;
	uint8_t root[6];
	uint8_t node[6];
	if (!mesh_v2_node_get_root_mac(root)) return ESP_ERR_INVALID_STATE;
	local_mac(node);
	esp_err_t err = keemash_fabric_legacy_node_id(root, node, node_id);
	if (err == ESP_OK) *boot_session = keemash_rel_local_session(s_rel);
	return err;
}

esp_err_t mesh_v2_node_send_event(uint32_t command_id, const char *text)
{
	if (!text || !text[0]) return ESP_ERR_INVALID_ARG;
	if (!s_rel || !s_rel_lock) return ESP_ERR_INVALID_STATE;
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(500)) != pdTRUE) {
		return ESP_ERR_TIMEOUT;
	}
	esp_err_t err = rel_send_control(MESH_V2_CONTROL_EVENT, command_id,
	                               MESH_V2_CONTROL_STATUS_OK, text, NULL);
	xSemaphoreGiveRecursive(s_rel_lock);
	return err;
}

static void handle_ack(uint32_t session_id, uint32_t ack_seq)
{
	bool became_ready = false;

	portENTER_CRITICAL(&s_lock);
	if (session_id == s_session_id) {
		s_last_ack_ms = ms_now();
		if (!s_root_ready) {
			s_root_ready = true;
			became_ready = true;
		}
		ring_ack_locked(ack_seq);
	}
	portEXIT_CRITICAL(&s_lock);

	if (became_ready) {
		ESP_LOGI(TAG, "root confirmed V2 session=%lu", (unsigned long)session_id);
		mesh_v2_node_send_nodeinfo();
		mesh_v2_node_send_topology();
	}
}

static void handle_nack(const mesh_v2_hdr_t *h, const uint8_t *payload)
{
	if (h->payload_len < sizeof(mesh_v2_nack_payload_t)) {
		return;
	}

	const mesh_v2_nack_payload_t *p = (const mesh_v2_nack_payload_t *)payload;
	uint8_t replay[MESH_V2_PACKET_MAX];
	size_t replay_len = 0;
	bool found = false;

	portENTER_CRITICAL(&s_lock);
	if (h->session_id == s_session_id) {
		s_root_ready = true;
		ring_ack_locked(h->ack_seq);
		found = ring_copy_locked(p->missing_seq, replay, &replay_len);
	}
	portEXIT_CRITICAL(&s_lock);

	if (found) {
		mesh_v2_hdr_t *rh = (mesh_v2_hdr_t *)replay;
		rh->flags |= MESH_V2_FLAG_REPLAY;
		rh->crc16 = packet_crc(rh, replay + sizeof(mesh_v2_hdr_t));
		ESP_LOGI(TAG, "replay seq=%lu", (unsigned long)p->missing_seq);
		send_raw_to_root(replay, replay_len);
	} else {
		ESP_LOGW(TAG, "missing seq=%lu is no longer in replay ring",
		         (unsigned long)p->missing_seq);
		send_lost(p->missing_seq);
	}
}

static void handle_tunnel_ack(const mesh_v2_hdr_t *h, const uint8_t *payload)
{
	if (h->payload_len < sizeof(mesh_v2_tunnel_ack_payload_t)) {
		return;
	}

	const mesh_v2_tunnel_ack_payload_t *p =
		(const mesh_v2_tunnel_ack_payload_t *)payload;
	if (p->channel_id == 0 || p->channel_id > MESH_V2_TUNNEL_CHANNEL_MAX) {
		return;
	}

	portENTER_CRITICAL(&s_lock);
	if (h->session_id == s_session_id) {
		s_root_ready = true;
		s_last_ack_ms = ms_now();
		tunnel_ring_ack_locked(p->channel_id, p->ack_seq);
	}
	portEXIT_CRITICAL(&s_lock);
}

static void handle_tunnel_nack(const mesh_v2_hdr_t *h, const uint8_t *payload)
{
	if (h->payload_len < sizeof(mesh_v2_tunnel_nack_payload_t)) {
		return;
	}

	const mesh_v2_tunnel_nack_payload_t *p =
		(const mesh_v2_tunnel_nack_payload_t *)payload;
	uint8_t replay[MESH_V2_PACKET_MAX];
	size_t replay_len = 0;
	bool found = false;

	portENTER_CRITICAL(&s_lock);
	if (h->session_id == s_session_id) {
		s_root_ready = true;
		s_last_ack_ms = ms_now();
		found = tunnel_ring_copy_locked(p->channel_id, p->missing_seq, replay, &replay_len);
		if (found) {
			s_tunnel_replay_count++;
		} else {
			s_tunnel_lost_count++;
		}
	}
	portEXIT_CRITICAL(&s_lock);

	if (found) {
		mesh_v2_hdr_t *rh = (mesh_v2_hdr_t *)replay;
		mesh_v2_tunnel_hdr_t *rt =
			(mesh_v2_tunnel_hdr_t *)(replay + sizeof(mesh_v2_hdr_t));
		rt->flags |= MESH_V2_TUNNEL_FLAG_REPLAY;
		rh->crc16 = packet_crc(rh, replay + sizeof(mesh_v2_hdr_t));
		ESP_LOGI(TAG, "tunnel replay ch=%u seq=%lu",
		         (unsigned)p->channel_id, (unsigned long)p->missing_seq);
		send_raw_to_root(replay, replay_len);
	} else {
		ESP_LOGW(TAG, "tunnel missing ch=%u seq=%lu is no longer in replay ring",
		         (unsigned)p->channel_id, (unsigned long)p->missing_seq);
		send_tunnel_lost(p->channel_id, p->missing_seq);
	}
}

static void deliver_tunnel_payload(const mesh_v2_tunnel_hdr_t *t, const uint8_t *payload)
{
	if (t->channel_id == MESH_V2_TUNNEL_CHANNEL_TASK) {
		if (t->payload_len < sizeof(mesh_v2_task_request_payload_t)) {
			return;
		}
		const mesh_v2_task_request_payload_t *req =
			(const mesh_v2_task_request_payload_t *)payload;
		esp_err_t err = mesh_v2_node_send_task_snapshot(req->request_id);
		(void)mesh_v2_node_send_memory();
		if (err != ESP_OK) {
			ESP_LOGW(TAG, "task snapshot send failed: %s", esp_err_to_name(err));
		}
		return;
	}

	if (t->channel_id != MESH_V2_TUNNEL_CHANNEL_CONTROL) {
		return;
	}

	if (t->payload_len < sizeof(mesh_v2_tunnel_log_ctrl_payload_t)) {
		return;
	}

	const mesh_v2_tunnel_log_ctrl_payload_t *ctrl =
		(const mesh_v2_tunnel_log_ctrl_payload_t *)payload;
	keemash_mesh_node_on_log_ctrl(ctrl->enable ? true : false);
}

static void handle_tunnel_data(const mesh_v2_hdr_t *h, const uint8_t *payload)
{
	if (h->session_id != s_session_id || h->payload_len < sizeof(mesh_v2_tunnel_hdr_t)) {
		recover_root_link_if_needed();
		return;
	}

	const mesh_v2_tunnel_hdr_t *t = (const mesh_v2_tunnel_hdr_t *)payload;
	const uint8_t *inner = payload + sizeof(mesh_v2_tunnel_hdr_t);
	size_t inner_space = h->payload_len - sizeof(mesh_v2_tunnel_hdr_t);
	if (t->channel_id == 0 || t->channel_id > MESH_V2_TUNNEL_CHANNEL_MAX ||
	    t->payload_len > inner_space ||
	    t->payload_len > MESH_V2_TUNNEL_INNER_MAX) {
		return;
	}

	uint8_t self[6];
	local_mac(self);
	if (!mac_is_zero(t->target_mac) && !mac_eq(t->target_mac, self)) {
		return;
	}

	bool deliver = false;
	bool send_nack = false;
	uint32_t ack_seq = 0;
	uint32_t missing_seq = 0;

	portENTER_CRITICAL(&s_lock);
	tunnel_rx_channel_t *rx = &s_tunnel_rx[t->channel_id];
	if (t->seq > rx->highest_seen_seq) {
		rx->highest_seen_seq = t->seq;
	}
	if (t->seq == rx->expected_seq) {
		deliver = true;
		rx->expected_seq++;
		rx->last_ack_seq = t->seq;
		ack_seq = t->seq;
		if (rx->expected_seq <= rx->highest_seen_seq) {
			s_tunnel_gap_count++;
			missing_seq = rx->expected_seq;
			send_nack = true;
		}
	} else if (t->seq < rx->expected_seq) {
		ack_seq = rx->expected_seq - 1;
	} else {
		s_tunnel_gap_count++;
		missing_seq = rx->expected_seq;
		ack_seq = rx->expected_seq ? rx->expected_seq - 1 : 0;
		send_nack = true;
	}
	portEXIT_CRITICAL(&s_lock);

	if (send_nack) {
		send_tunnel_nack(h, t, missing_seq);
	} else {
		send_tunnel_ack(h, t, ack_seq);
	}

	if (deliver) {
		deliver_tunnel_payload(t, inner);
	}
}

esp_err_t mesh_v2_node_handle_rx(const uint8_t from[6], const void *pkt_buf, size_t pkt_len)
{
	if (!from || !pkt_buf) return ESP_ERR_INVALID_ARG;
	if (pkt_buf && pkt_len >= sizeof(mesh_v2_hdr_t)) {
		const mesh_v2_hdr_t *probe = pkt_buf;
		uint8_t expected_root[6] = {0};
		portENTER_CRITICAL(&s_lock);
		mac_copy(expected_root, s_root_origin_mac);
		portEXIT_CRITICAL(&s_lock);
		if (!mac_eq(probe->src_mac, from) ||
		    (!mac_is_zero(expected_root) && !mac_eq(expected_root, from))) {
			return ESP_ERR_INVALID_ARG;
		}
		/* Wedge watchdog heartbeat: any valid V2 frame from the
		 * root proves the node is not wedged. */
		wedge_progress_touch();
		if (probe->magic == MESH_PKT_MAGIC &&
		    probe->version == MESH_PKT_VERSION_V2 &&
		    probe->type >= MESH_V2_TYPE_RELIABLE_HELLO &&
		    probe->type <= MESH_V2_TYPE_RELIABLE_LOST) {
			if (!s_rel) {
				esp_err_t init_err = reliable_init();
				if (init_err != ESP_OK) return init_err;
			}
			if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
				return ESP_ERR_TIMEOUT;
			}
			uint32_t previous_root_session = 0;
			bool was_negotiated = false;
			const uint8_t root[6] = {0};
			keemash_rel_stats_t before = {0};
			if (keemash_rel_stats(s_rel, root, &before)) {
				previous_root_session = before.root_session_id;
			}
			portENTER_CRITICAL(&s_lock);
			was_negotiated = s_lossless_negotiated;
			portEXIT_CRITICAL(&s_lock);
			esp_err_t rel_err = keemash_rel_handle_rx(s_rel, from,
			                                          pkt_buf, pkt_len);
			xSemaphoreGiveRecursive(s_rel_lock);
			if (rel_err == ESP_ERR_INVALID_STATE &&
			    probe->type != MESH_V2_TYPE_RELIABLE_HELLO) {
				uint32_t now = ms_now();
				bool resync_due;
				portENTER_CRITICAL(&s_lock);
				resync_due = s_rel_last_hello_ms == 0 ||
					     (uint32_t)(now - s_rel_last_hello_ms) >=
						     MESH_V2_SESSION_RESYNC_THROTTLE_MS;
				portEXIT_CRITICAL(&s_lock);
				if (resync_due) {
					(void)send_hello(false);
				}
			}
			if (rel_err == ESP_OK &&
			    probe->type == MESH_V2_TYPE_RELIABLE_HELLO_ACK) {
				if (mac_is_zero(expected_root)) mesh_v2_node_set_root_mac(from);
				portENTER_CRITICAL(&s_lock);
				s_lossless_negotiated = true;
				s_hello_retry_count = 0;
				portEXIT_CRITICAL(&s_lock);
				const mesh_v2_reliable_hello_ack_payload_t *ack =
					(const mesh_v2_reliable_hello_ack_payload_t *)
					((const uint8_t *)pkt_buf + sizeof(*probe));
				bool root_session_changed =
					previous_root_session != 0 &&
					previous_root_session != ack->root_session_id;
				if (probe->payload_len >= sizeof(*ack) &&
				    root_session_changed) {
					command_cache_clear();
				}
				if (!was_negotiated || root_session_changed) {
					(void)mesh_v2_node_send_nodeinfo();
					(void)mesh_v2_node_send_topology();
					(void)mesh_v2_node_send_memory();
				}
			}
			return rel_err;
		}
	}

	const mesh_v2_hdr_t *h = NULL;
	const uint8_t *payload = NULL;

	if (!validate_packet(pkt_buf, pkt_len, &h, &payload)) {
		return ESP_ERR_INVALID_ARG;
	}
	if (!mac_eq(h->src_mac, from)) return ESP_ERR_INVALID_ARG;

	if (h->type == MESH_V2_TYPE_PING) {
		if (h->payload_len != sizeof(mesh_v2_ping_payload_t) ||
		    !s_lossless_negotiated) {
			return ESP_ERR_INVALID_STATE;
		}
		const mesh_v2_ping_payload_t *ping =
			(const mesh_v2_ping_payload_t *)payload;
		keemash_rel_stats_t stats = {0};
		if (!mesh_v2_node_reliable_stats(&stats) || !stats.ready ||
		    ping->root_session_id != stats.root_session_id) {
			return ESP_ERR_INVALID_STATE;
		}
		return send_packet(MESH_V2_TYPE_PONG, ping, sizeof(*ping), false);
	}

#if !CONFIG_KEEMASH_V2_COMPAT_TUNNEL_ENABLE
	return ESP_ERR_NOT_SUPPORTED;
#endif

	if (h->type == MESH_V2_TYPE_ACK) {
		handle_ack(h->session_id, h->ack_seq);
		return ESP_OK;
	}

	if (h->type == MESH_V2_TYPE_NACK) {
		handle_nack(h, payload);
		return ESP_OK;
	}

	if (h->type == MESH_V2_TYPE_TUNNEL_ACK) {
		handle_tunnel_ack(h, payload);
		return ESP_OK;
	}

	if (h->type == MESH_V2_TYPE_TUNNEL_NACK) {
		handle_tunnel_nack(h, payload);
		return ESP_OK;
	}

	if (h->type == MESH_V2_TYPE_TUNNEL_DATA) {
		handle_tunnel_data(h, payload);
		return ESP_OK;
	}

	return ESP_OK;
}

bool mesh_v2_node_reliable_ready(void)
{
	if (!s_rel || !s_rel_lock) return false;
	const uint8_t root[6] = {0};
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(100)) != pdTRUE) {
		return false;
	}
	bool ready = keemash_rel_peer_ready(s_rel, root);
	xSemaphoreGiveRecursive(s_rel_lock);
	return ready;
}

bool mesh_v2_node_reliable_stats(keemash_rel_stats_t *out)
{
	if (!out || !s_rel || !s_rel_lock) return false;
	const uint8_t root[6] = {0};
	if (xSemaphoreTakeRecursive(s_rel_lock, pdMS_TO_TICKS(100)) != pdTRUE) {
		return false;
	}
	bool ok = keemash_rel_stats(s_rel, root, out);
	xSemaphoreGiveRecursive(s_rel_lock);
	return ok;
}
