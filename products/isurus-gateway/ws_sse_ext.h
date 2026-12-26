#ifndef ISURUS_GATEWAY_WS_SSE_EXT_H
#define ISURUS_GATEWAY_WS_SSE_EXT_H

/*
 * Isurus API Gateway - WebSocket (RFC 6455) & SSE (/v1/events) Extension
 *
 * Strict ISO C99, header-only, all static inline, zero external deps, NO -lm.
 * Reuses runtime/isurus_ws_full.h and runtime/isurus_sse.h directly:
 *   - RFC 6455 WebSocket upgrade handshake responder (GET /ws -> 101 Switching Protocols)
 *   - Masked text/binary/ping/pong/close frame echo handler
 *   - Server-Sent Events (GET /v1/events) with Content-Type: text/event-stream
 *     and Last-Event-ID replay via isurus_sse_broker
 *   - Optional TLS PEM CLI config validation (--tls-cert / --tls-key)
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "isurus_sse.h"
#include "isurus_ws_full.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_GW_WS_MAX_FRAME      65536u
#define ISURUS_GW_SSE_HISTORY_CAP   64u
#define ISURUS_GW_SSE_SUB_QUEUE_CAP 64u
#define ISURUS_GW_TLS_PATH_CAP      512u

/* ---- Optional TLS CLI configuration validation ---- */

typedef struct {
    int  enabled;
    char cert_path[ISURUS_GW_TLS_PATH_CAP];
    char key_path[ISURUS_GW_TLS_PATH_CAP];
} isurus_gw_tls_config_t;

static inline int isurus_gw_tls_has_ctl(const char *s) {
    size_t i;
    if (!s) return 0;
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) return 1;
    }
    return 0;
}

static inline int isurus_gw_tls_check_pem_file(const char *path,
                                               const char *label,
                                               char *err_buf,
                                               size_t err_cap) {
    FILE *fp;
    char sample[1024];
    size_t nread;

    if (!path || path[0] == '\0') {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "%s path is empty", label);
        }
        return -1;
    }
    if (isurus_gw_tls_has_ctl(path)) {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "%s path contains control characters", label);
        }
        return -1;
    }
    fp = fopen(path, "r");
    if (!fp) {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "%s file not readable: %s", label, path);
        }
        return -1;
    }
    nread = fread(sample, 1u, sizeof(sample) - 1u, fp);
    fclose(fp);
    sample[nread] = '\0';
    if (nread == 0u || strstr(sample, "-----BEGIN ") == NULL) {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "%s file is not valid PEM (missing BEGIN header): %s",
                     label, path);
        }
        return -1;
    }
    return 0;
}

/*
 * Validates optional --tls-cert / --tls-key CLI arguments.
 * Returns:
 *   0  - valid (either both unset, or both set and readable PEM files)
 *  -1  - invalid configuration (err_buf populated if provided)
 */
static inline int isurus_gw_tls_config_validate(isurus_gw_tls_config_t *cfg,
                                                const char *cert_path,
                                                const char *key_path,
                                                char *err_buf,
                                                size_t err_cap) {
    int has_cert = (cert_path && cert_path[0] != '\0');
    int has_key  = (key_path && key_path[0] != '\0');

    if (err_buf && err_cap > 0u) err_buf[0] = '\0';
    if (!cfg) {
        if (err_buf && err_cap > 0u) snprintf(err_buf, err_cap, "NULL tls config");
        return -1;
    }
    memset(cfg, 0, sizeof(*cfg));

    if (!has_cert && !has_key) {
        cfg->enabled = 0;
        return 0;
    }
    if (has_cert != has_key) {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "both --tls-cert and --tls-key must be provided together");
        }
        return -1;
    }
    if (strlen(cert_path) >= ISURUS_GW_TLS_PATH_CAP ||
        strlen(key_path) >= ISURUS_GW_TLS_PATH_CAP) {
        if (err_buf && err_cap > 0u) {
            snprintf(err_buf, err_cap, "TLS path exceeds maximum length (%u)",
                     (unsigned)ISURUS_GW_TLS_PATH_CAP);
        }
        return -1;
    }
    if (isurus_gw_tls_check_pem_file(cert_path, "--tls-cert", err_buf, err_cap) != 0) {
        return -1;
    }
    if (isurus_gw_tls_check_pem_file(key_path, "--tls-key", err_buf, err_cap) != 0) {
        return -1;
    }

    memcpy(cfg->cert_path, cert_path, strlen(cert_path) + 1u);
    memcpy(cfg->key_path, key_path, strlen(key_path) + 1u);
    cfg->enabled = 1;
    return 0;
}

/* ---- HTTP/1.1 request path & header helpers ---- */

static inline int isurus_gw_ext_match_get_path(const char *raw,
                                               size_t raw_len,
                                               const char *target_path) {
    size_t tlen;
    if (!raw || raw_len < 14u || !target_path) return 0;
    if (memcmp(raw, "GET ", 4u) != 0) return 0;
    tlen = strlen(target_path);
    if (4u + tlen >= raw_len) return 0;
    if (memcmp(raw + 4u, target_path, tlen) != 0) return 0;
    /* Exact path match followed by space (HTTP/1.1) or query string '?' */
    return (raw[4u + tlen] == ' ' || raw[4u + tlen] == '?');
}

static inline int isurus_gw_ext_find_header(const char *raw,
                                            size_t raw_len,
                                            const char *name,
                                            char *out,
                                            size_t cap) {
    const char *val = NULL;
    size_t vlen = 0u;
    if (!raw || !name || !out || cap == 0u) return 0;
    out[0] = '\0';
    if (!isurus_wsf_find_header(raw, raw_len, name, &val, &vlen)) return 0;
    if (vlen >= cap) vlen = cap - 1u;
    memcpy(out, val, vlen);
    out[vlen] = '\0';
    return 1;
}

/* ---- RFC 6455 WebSocket upgrade & frame echo ---- */

static inline int isurus_gw_ws_compute_accept(const char *client_key, char out[29]) {
    return isurus_wsf_compute_accept(client_key, out);
}

static inline int isurus_gw_ws_is_upgrade_request(const char *raw, size_t raw_len) {
    char key[64];
    if (!isurus_gw_ext_match_get_path(raw, raw_len, "/ws")) return 0;
    return isurus_wsf_parse_client_handshake(raw, raw_len, key) == ISURUS_WSF_OK;
}

/*
 * Validates an incoming HTTP/1.1 GET /ws Upgrade request and writes a
 * complete RFC 6455 "HTTP/1.1 101 Switching Protocols" response into `out`.
 */
static inline int isurus_gw_ws_build_upgrade_response(const char *raw_req,
                                                      size_t raw_len,
                                                      char *out,
                                                      size_t out_cap,
                                                      size_t *out_len) {
    char client_key[64];
    int rc;

    if (!raw_req || !out || out_cap == 0u) return ISURUS_WSF_ERR_BAD_ARG;
    if (!isurus_gw_ext_match_get_path(raw_req, raw_len, "/ws")) {
        return ISURUS_WSF_ERR_HANDSHAKE;
    }
    rc = isurus_wsf_parse_client_handshake(raw_req, raw_len, client_key);
    if (rc != ISURUS_WSF_OK) return rc;
    return isurus_wsf_build_server_handshake(client_key, out, out_cap, out_len);
}

/*
 * Server-side WebSocket frame echo handler for masked client frames.
 *   - TEXT / BINARY: echoes payload back as an unmasked server frame
 *   - PING:          replies with unmasked PONG carrying identical payload
 *   - PONG:          consumed silently (*out_len = 0)
 *   - CLOSE:         replies with unmasked CLOSE handshake echo
 */
static inline int isurus_gw_ws_echo_frame(isurus_wsf_conn *conn,
                                          const uint8_t *in_buf,
                                          size_t in_len,
                                          uint8_t *out_buf,
                                          size_t out_cap,
                                          size_t *out_len,
                                          size_t *consumed,
                                          isurus_wsf_event_type *ev_type_out) {
    isurus_wsf_event ev;
    int rc;

    if (!conn || !in_buf || !out_len) return ISURUS_WSF_ERR_BAD_ARG;
    *out_len = 0u;
    if (consumed) *consumed = 0u;
    if (ev_type_out) *ev_type_out = ISURUS_WSF_EVENT_NONE;

    rc = isurus_wsf_conn_feed(conn, in_buf, in_len, NULL, out_buf, out_cap, &ev);
    if (rc != ISURUS_WSF_OK) return rc;

    if (consumed) *consumed = ev.bytes_consumed;
    if (ev_type_out) *ev_type_out = ev.type;

    if (ev.type == ISURUS_WSF_EVENT_MESSAGE) {
        size_t enc_len = 0u;
        if (out_buf && out_cap > 0u) {
            rc = isurus_wsf_encode_frame(ev.opcode, true, false, NULL,
                                         ev.data, ev.data_len,
                                         out_buf, out_cap, &enc_len);
            if (rc == ISURUS_WSF_OK) *out_len = enc_len;
        }
        free(ev.data);
        return rc;
    }

    if (ev.type == ISURUS_WSF_EVENT_PING || ev.type == ISURUS_WSF_EVENT_CLOSE) {
        *out_len = ev.reply_len;
    }
    return ISURUS_WSF_OK;
}

/* ---- Server-Sent Events (/v1/events) with Last-Event-ID replay ---- */

typedef struct {
    isurus_sse_broker broker;
    int               initialized;
} isurus_gw_sse_hub_t;

static inline int isurus_gw_sse_hub_init(isurus_gw_sse_hub_t *hub,
                                         size_t history_cap,
                                         size_t sub_queue_cap) {
    int rc;
    if (!hub) return ISURUS_SSE_ERR_BAD_ARG;
    memset(hub, 0, sizeof(*hub));
    if (history_cap == 0u) history_cap = ISURUS_GW_SSE_HISTORY_CAP;
    if (sub_queue_cap == 0u) sub_queue_cap = ISURUS_GW_SSE_SUB_QUEUE_CAP;
    rc = isurus_sse_broker_init(&hub->broker, history_cap, sub_queue_cap);
    if (rc == ISURUS_SSE_OK) hub->initialized = 1;
    return rc;
}

static inline void isurus_gw_sse_hub_destroy(isurus_gw_sse_hub_t *hub) {
    if (!hub || !hub->initialized) return;
    isurus_sse_broker_destroy(&hub->broker);
    hub->initialized = 0;
}

static inline int isurus_gw_sse_hub_publish(isurus_gw_sse_hub_t *hub,
                                            const char *id,
                                            const char *event,
                                            const char *data,
                                            size_t data_len,
                                            char *out_id,
                                            size_t out_id_cap) {
    if (!hub || !hub->initialized) return ISURUS_SSE_ERR_BAD_ARG;
    return isurus_sse_broker_publish_with_id(&hub->broker, id, event, data, data_len,
                                             out_id, out_id_cap);
}

static inline int isurus_gw_sse_is_events_request(const char *raw, size_t raw_len) {
    return isurus_gw_ext_match_get_path(raw, raw_len, "/v1/events");
}

/*
 * Formats an HTTP/1.1 200 OK text/event-stream response for GET /v1/events.
 * When `last_event_id` is non-empty, replays all buffered events strictly
 * after that ID from `hub->broker`. If no events are queued, emits a
 * standard keepalive comment frame (": keepalive\n\n").
 */
static inline int isurus_gw_sse_format_response(isurus_gw_sse_hub_t *hub,
                                                const char *last_event_id,
                                                int64_t retry_ms,
                                                char *out,
                                                size_t out_cap,
                                                size_t *out_len) {
    static const char hdr[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: close\r\n\r\n";
    size_t hdr_len = sizeof(hdr) - 1u;
    size_t pos;
    isurus_sse_sub *sub = NULL;
    isurus_sse_msg msg;
    int replayed = 0;
    int rc;

    if (!hub || !hub->initialized || !out || out_cap <= hdr_len + 1u) {
        return ISURUS_SSE_ERR_BAD_ARG;
    }

    memcpy(out, hdr, hdr_len);
    pos = hdr_len;
    out[pos] = '\0';

    rc = isurus_sse_broker_subscribe(&hub->broker, last_event_id, &sub);
    if (rc != ISURUS_SSE_OK) return rc;

    while (isurus_sse_broker_poll(&hub->broker, sub, &msg) == ISURUS_SSE_OK) {
        size_t ev_len = 0u;
        int erc = isurus_sse_encode_event(msg.event, msg.id,
                                          (replayed == 0 && retry_ms >= 0) ? retry_ms : -1,
                                          msg.data, msg.data_len,
                                          out + pos, out_cap - pos, &ev_len);
        isurus_sse_msg_free(&msg);
        if (erc != ISURUS_SSE_OK) {
            isurus_sse_broker_unsubscribe(&hub->broker, sub);
            return erc;
        }
        pos += ev_len;
        replayed++;
    }
    isurus_sse_broker_unsubscribe(&hub->broker, sub);

    if (replayed == 0) {
        size_t klen = 0u;
        if (retry_ms >= 0) {
            int rn = snprintf(out + pos, out_cap - pos, "retry: %lld\n", (long long)retry_ms);
            if (rn < 0 || (size_t)rn >= out_cap - pos) return ISURUS_SSE_ERR_BUF_TOO_SMALL;
            pos += (size_t)rn;
        }
        rc = isurus_sse_encode_keepalive(out + pos, out_cap - pos, &klen);
        if (rc != ISURUS_SSE_OK) return rc;
        pos += klen;
    }

    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return ISURUS_SSE_OK;
}

static inline int isurus_gw_sse_handle_raw_request(isurus_gw_sse_hub_t *hub,
                                                   const char *raw_req,
                                                   size_t raw_len,
                                                   int64_t retry_ms,
                                                   char *out,
                                                   size_t out_cap,
                                                   size_t *out_len) {
    char last_id[128];
    if (!hub || !raw_req || !out) return ISURUS_SSE_ERR_BAD_ARG;
    last_id[0] = '\0';
    (void)isurus_gw_ext_find_header(raw_req, raw_len, "Last-Event-ID", last_id, sizeof(last_id));
    return isurus_gw_sse_format_response(hub, last_id[0] ? last_id : NULL,
                                         retry_ms, out, out_cap, out_len);
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_GATEWAY_WS_SSE_EXT_H */
