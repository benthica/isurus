#ifndef ISURUS_MQTT_WIRE_H
#define ISURUS_MQTT_WIRE_H

/*
 * isurus_mqtt_wire.h - Native MQTT 5.0 / 3.1.1 Wire Protocol Codec &
 * Topic Wildcard Matcher in strict ISO C99.
 *
 * Features:
 *   - MQTT Variable Byte Integer encoder & decoder (1..4 bytes, max 268435455,
 *     rejects malformed >4B and overlong encodings).
 *   - Fixed-header parser / frame boundary helper.
 *   - Packet encoders & decoders for both MQTT 3.1.1 (level 4) and MQTT 5.0
 *     (level 5):
 *       CONNECT, CONNACK, PUBLISH, PUBACK, PUBREC, PUBREL, PUBCOMP,
 *       SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP,
 *       DISCONNECT.
 *   - MQTT topic name & topic filter validator and wildcard matcher
 *     ('+' single-level, '#' multi-level tail, '$' / '$SYS' system rule).
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 * Co-includable with runtime/isurus_rt.h.
 *
 * Compiles cleanly under:
 *   cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime
 */

#ifndef _WIN32
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants, Status Codes & Packet Types
 * ========================================================================= */

#define ISURUS_MQTT_OK                 0
#define ISURUS_MQTT_NEED_MORE          1
#define ISURUS_MQTT_ERR_ARG           -1
#define ISURUS_MQTT_ERR_BUF_SMALL     -2
#define ISURUS_MQTT_ERR_MALFORMED     -3
#define ISURUS_MQTT_ERR_PROTOCOL      -4
#define ISURUS_MQTT_ERR_TOPIC         -5
#define ISURUS_MQTT_ERR_FLAGS         -6
#define ISURUS_MQTT_ERR_UTF8          -7
#define ISURUS_MQTT_ERR_OVERFLOW      -8

#define ISURUS_MQTT_MAX_VARINT         268435455U /* 0x0FFFFFFF */

#define ISURUS_MQTT_PROTO_311          4U
#define ISURUS_MQTT_PROTO_50           5U

#define ISURUS_MQTT_PKT_CONNECT        1U
#define ISURUS_MQTT_PKT_CONNACK        2U
#define ISURUS_MQTT_PKT_PUBLISH        3U
#define ISURUS_MQTT_PKT_PUBACK         4U
#define ISURUS_MQTT_PKT_PUBREC         5U
#define ISURUS_MQTT_PKT_PUBREL         6U
#define ISURUS_MQTT_PKT_PUBCOMP        7U
#define ISURUS_MQTT_PKT_SUBSCRIBE      8U
#define ISURUS_MQTT_PKT_SUBACK         9U
#define ISURUS_MQTT_PKT_UNSUBSCRIBE   10U
#define ISURUS_MQTT_PKT_UNSUBACK      11U
#define ISURUS_MQTT_PKT_PINGREQ       12U
#define ISURUS_MQTT_PKT_PINGRESP      13U
#define ISURUS_MQTT_PKT_DISCONNECT    14U

/* CONNECT flag bits */
#define ISURUS_MQTT_CF_CLEAN_START     0x02U
#define ISURUS_MQTT_CF_WILL_FLAG       0x04U
#define ISURUS_MQTT_CF_WILL_QOS_SHIFT  3U
#define ISURUS_MQTT_CF_WILL_QOS_MASK   0x18U
#define ISURUS_MQTT_CF_WILL_RETAIN     0x20U
#define ISURUS_MQTT_CF_PASSWORD        0x40U
#define ISURUS_MQTT_CF_USERNAME        0x80U

/* =========================================================================
 * 1. Internal Buffer & Primitive Wire Helpers
 * ========================================================================= */

static inline int isurus_mqtt_put_u8(
    uint8_t *out, size_t out_cap, size_t *pos, uint8_t v) {
    if (*pos >= out_cap) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    out[(*pos)++] = v;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_put_u16(
    uint8_t *out, size_t out_cap, size_t *pos, uint16_t v) {
    if (out_cap - *pos < 2U) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    out[(*pos)++] = (uint8_t)((v >> 8U) & 0xFFU);
    out[(*pos)++] = (uint8_t)(v & 0xFFU);
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_put_bytes(
    uint8_t *out, size_t out_cap, size_t *pos, const void *src, size_t len) {
    if (len > out_cap - *pos) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    if (len > 0 && src != NULL) {
        memcpy(out + *pos, src, len);
    }
    *pos += len;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_has_nul(const uint8_t *s, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (s[i] == 0U) {
            return 1;
        }
    }
    return 0;
}

static inline int isurus_mqtt_put_str(
    uint8_t *out, size_t out_cap, size_t *pos, const char *s, size_t len) {
    int rc;
    if (len > 0xFFFFU) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    if (len > 0 && s == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (len > 0 && isurus_mqtt_has_nul((const uint8_t *)s, len)) {
        return ISURUS_MQTT_ERR_UTF8;
    }
    rc = isurus_mqtt_put_u16(out, out_cap, pos, (uint16_t)len);
    if (rc != ISURUS_MQTT_OK) return rc;
    return isurus_mqtt_put_bytes(out, out_cap, pos, s, len);
}

static inline int isurus_mqtt_put_bin(
    uint8_t *out, size_t out_cap, size_t *pos, const uint8_t *d, size_t len) {
    int rc;
    if (len > 0xFFFFU) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    if (len > 0 && d == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    rc = isurus_mqtt_put_u16(out, out_cap, pos, (uint16_t)len);
    if (rc != ISURUS_MQTT_OK) return rc;
    return isurus_mqtt_put_bytes(out, out_cap, pos, d, len);
}

static inline int isurus_mqtt_get_u8(
    const uint8_t *in, size_t in_len, size_t *pos, uint8_t *out) {
    if (*pos >= in_len) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out = in[(*pos)++];
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_get_u16(
    const uint8_t *in, size_t in_len, size_t *pos, uint16_t *out) {
    if (in_len - *pos < 2U) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out = (uint16_t)(((uint16_t)in[*pos] << 8U) | (uint16_t)in[*pos + 1U]);
    *pos += 2U;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_get_str(
    const uint8_t *in, size_t in_len, size_t *pos,
    const char **out_ptr, size_t *out_len) {
    uint16_t slen = 0;
    int rc = isurus_mqtt_get_u16(in, in_len, pos, &slen);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (in_len - *pos < (size_t)slen) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    if (slen > 0 && isurus_mqtt_has_nul(in + *pos, (size_t)slen)) {
        return ISURUS_MQTT_ERR_UTF8;
    }
    *out_ptr = (const char *)(in + *pos);
    *out_len = (size_t)slen;
    *pos += (size_t)slen;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_get_bin(
    const uint8_t *in, size_t in_len, size_t *pos,
    const uint8_t **out_ptr, size_t *out_len) {
    uint16_t blen = 0;
    int rc = isurus_mqtt_get_u16(in, in_len, pos, &blen);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (in_len - *pos < (size_t)blen) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_ptr = in + *pos;
    *out_len = (size_t)blen;
    *pos += (size_t)blen;
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 2. MQTT Variable Byte Integer (1..4 bytes, max 268,435,455)
 * ========================================================================= */

static inline size_t isurus_mqtt_varint_len(uint32_t value) {
    if (value <= 127U) return 1U;
    if (value <= 16383U) return 2U;
    if (value <= 2097151U) return 3U;
    if (value <= ISURUS_MQTT_MAX_VARINT) return 4U;
    return 0U;
}

static inline int isurus_mqtt_encode_varint(
    uint32_t value, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t n = 0;
    if (out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (value > ISURUS_MQTT_MAX_VARINT) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    do {
        uint8_t byte = (uint8_t)(value & 0x7FU);
        value >>= 7U;
        if (value > 0U) {
            byte |= 0x80U;
        }
        if (n >= out_cap) {
            return ISURUS_MQTT_ERR_BUF_SMALL;
        }
        out[n++] = byte;
    } while (value > 0U);
    *out_len = n;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_varint(
    const uint8_t *in, size_t in_len, uint32_t *out_val, size_t *out_consumed) {
    uint32_t val = 0;
    uint32_t shift = 0;
    size_t i;

    if (out_val == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (in == NULL && in_len > 0U) {
        return ISURUS_MQTT_ERR_ARG;
    }

    for (i = 0; i < 4U; i++) {
        uint8_t b;
        if (i >= in_len) {
            return ISURUS_MQTT_NEED_MORE;
        }
        b = in[i];
        val |= ((uint32_t)(b & 0x7FU)) << shift;
        if ((b & 0x80U) == 0U) {
            /* Reject overlong encodings (e.g. 0x80 0x00 for 0). */
            if (i > 0U && b == 0U) {
                return ISURUS_MQTT_ERR_MALFORMED;
            }
            *out_val = val;
            *out_consumed = i + 1U;
            return ISURUS_MQTT_OK;
        }
        shift += 7U;
    }

    /* 4th byte still had continuation bit set -> > 4 bytes, malformed. */
    return ISURUS_MQTT_ERR_MALFORMED;
}

/* =========================================================================
 * 3. Fixed Header Helper
 * ========================================================================= */

typedef struct isurus_mqtt_fixed_header {
    uint8_t packet_type;
    uint8_t flags;
    uint32_t remaining_len;
    size_t header_len;
} isurus_mqtt_fixed_header;

static inline int isurus_mqtt_write_fixed_header(
    uint8_t packet_type, uint8_t flags, uint32_t remaining_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t vlen = 0;
    int rc;
    if (out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (remaining_len > ISURUS_MQTT_MAX_VARINT) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    if (out_cap < 2U) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    out[0] = (uint8_t)(((packet_type & 0x0FU) << 4U) | (flags & 0x0FU));
    rc = isurus_mqtt_encode_varint(remaining_len, out + 1U, out_cap - 1U, &vlen);
    if (rc != ISURUS_MQTT_OK) {
        return rc;
    }
    *out_len = 1U + vlen;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_fixed_header(
    const uint8_t *in, size_t in_len, isurus_mqtt_fixed_header *hdr) {
    uint32_t rem = 0;
    size_t vlen = 0;
    int rc;
    if (hdr == NULL || (in == NULL && in_len > 0U)) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (in_len < 2U) {
        return ISURUS_MQTT_NEED_MORE;
    }
    hdr->packet_type = (uint8_t)((in[0] >> 4U) & 0x0FU);
    hdr->flags = (uint8_t)(in[0] & 0x0FU);
    rc = isurus_mqtt_decode_varint(in + 1U, in_len - 1U, &rem, &vlen);
    if (rc != ISURUS_MQTT_OK) {
        return rc;
    }
    hdr->remaining_len = rem;
    hdr->header_len = 1U + vlen;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_put_props(
    uint8_t protocol_level, const uint8_t *props, uint32_t props_len,
    uint8_t *out, size_t out_cap, size_t *pos) {
    size_t vlen = 0;
    int rc;
    if (protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_OK;
    }
    if (props_len > 0U && props == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    rc = isurus_mqtt_encode_varint(props_len, out + *pos, out_cap - *pos, &vlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    *pos += vlen;
    return isurus_mqtt_put_bytes(out, out_cap, pos, props, (size_t)props_len);
}

static inline int isurus_mqtt_get_props(
    uint8_t protocol_level, const uint8_t *in, size_t in_len, size_t *pos,
    const uint8_t **out_props, uint32_t *out_props_len) {
    uint32_t plen = 0;
    size_t vlen = 0;
    int rc;
    *out_props = NULL;
    *out_props_len = 0U;
    if (protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_OK;
    }
    rc = isurus_mqtt_decode_varint(in + *pos, in_len - *pos, &plen, &vlen);
    if (rc == ISURUS_MQTT_NEED_MORE) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    if (rc != ISURUS_MQTT_OK) {
        return rc;
    }
    *pos += vlen;
    if (in_len - *pos < (size_t)plen) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_props = (plen > 0U) ? (in + *pos) : NULL;
    *out_props_len = plen;
    *pos += (size_t)plen;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_finalize_packet(
    uint8_t packet_type, uint8_t flags, size_t body_len,
    const uint8_t *body, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen = 0;
    int rc;
    if (body_len > ISURUS_MQTT_MAX_VARINT) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    rc = isurus_mqtt_write_fixed_header(
        packet_type, flags, (uint32_t)body_len, out, out_cap, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (body_len > out_cap - hlen) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    if (body_len > 0U && body != NULL) {
        memcpy(out + hlen, body, body_len);
    }
    *out_len = hlen + body_len;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_check_frame(
    const uint8_t *in, size_t in_len,
    uint8_t expected_type, uint8_t expected_flags, int check_flags,
    isurus_mqtt_fixed_header *hdr, size_t *total_len) {
    int rc = isurus_mqtt_decode_fixed_header(in, in_len, hdr);
    if (rc != ISURUS_MQTT_OK) {
        return rc;
    }
    if (hdr->packet_type != expected_type) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (check_flags && hdr->flags != expected_flags) {
        return ISURUS_MQTT_ERR_FLAGS;
    }
    if ((size_t)hdr->remaining_len > SIZE_MAX - hdr->header_len) {
        return ISURUS_MQTT_ERR_OVERFLOW;
    }
    *total_len = hdr->header_len + (size_t)hdr->remaining_len;
    if (in_len < *total_len) {
        return ISURUS_MQTT_NEED_MORE;
    }
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 4. MQTT Topic Name / Filter Validator & Wildcard Matcher
 * ========================================================================= */

static inline int isurus_mqtt_validate_topic_name(const char *topic, size_t len) {
    size_t i;
    if (topic == NULL || len == 0U || len > 0xFFFFU) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    for (i = 0; i < len; i++) {
        char c = topic[i];
        if (c == '\0' || c == '+' || c == '#') {
            return ISURUS_MQTT_ERR_TOPIC;
        }
    }
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_validate_topic_name_cstr(const char *topic) {
    if (topic == NULL) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    return isurus_mqtt_validate_topic_name(topic, strlen(topic));
}

static inline int isurus_mqtt_validate_topic_filter(const char *filter, size_t len) {
    size_t i;
    size_t level_start = 0U;

    if (filter == NULL || len == 0U || len > 0xFFFFU) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    for (i = 0; i <= len; i++) {
        if (i < len && filter[i] == '\0') {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        if (i == len || filter[i] == '/') {
            size_t level_len = i - level_start;
            size_t j;
            for (j = level_start; j < i; j++) {
                if (filter[j] == '+') {
                    if (level_len != 1U) {
                        return ISURUS_MQTT_ERR_TOPIC;
                    }
                } else if (filter[j] == '#') {
                    if (level_len != 1U || i != len) {
                        return ISURUS_MQTT_ERR_TOPIC;
                    }
                }
            }
            level_start = i + 1U;
        }
    }
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_validate_topic_filter_cstr(const char *filter) {
    if (filter == NULL) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    return isurus_mqtt_validate_topic_filter(filter, strlen(filter));
}

static inline int isurus_mqtt_topic_matches(
    const char *filter, size_t filter_len,
    const char *topic, size_t topic_len) {
    size_t fi = 0U;
    size_t ti = 0U;

    if (isurus_mqtt_validate_topic_filter(filter, filter_len) != ISURUS_MQTT_OK) {
        return 0;
    }
    if (isurus_mqtt_validate_topic_name(topic, topic_len) != ISURUS_MQTT_OK) {
        return 0;
    }

    /* MQTT [MQTT-4.7.2-1]: leading '#' or '+' MUST NOT match topics starting with '$'. */
    if (topic[0] == '$' && (filter[0] == '#' || filter[0] == '+')) {
        return 0;
    }

    for (;;) {
        size_t f_start = fi;
        size_t t_start = ti;
        size_t f_len;
        size_t t_len;

        while (fi < filter_len && filter[fi] != '/') {
            fi++;
        }
        f_len = fi - f_start;

        if (f_len == 1U && filter[f_start] == '#') {
            return 1;
        }

        while (ti < topic_len && topic[ti] != '/') {
            ti++;
        }
        t_len = ti - t_start;

        if (!(f_len == 1U && filter[f_start] == '+')) {
            if (f_len != t_len ||
                (f_len > 0U && memcmp(filter + f_start, topic + t_start, f_len) != 0)) {
                return 0;
            }
        }

        if (fi == filter_len && ti == topic_len) {
            return 1;
        }

        /* Handle parent-level match: "a/b/#" matches "a/b". */
        if (ti == topic_len && fi < filter_len && filter[fi] == '/' &&
            fi + 1U < filter_len && filter[fi + 1U] == '#' &&
            fi + 2U == filter_len) {
            return 1;
        }

        if (fi == filter_len || ti == topic_len) {
            return 0;
        }

        /* Consume '/' separator in both strings. */
        fi++;
        ti++;

        /* If filter ends with "/#" right after '/', it matches trailing empty level too. */
        if (fi < filter_len && filter[fi] == '#' && fi + 1U == filter_len) {
            return 1;
        }
    }
}

static inline int isurus_mqtt_topic_matches_cstr(
    const char *filter, const char *topic) {
    if (filter == NULL || topic == NULL) {
        return 0;
    }
    return isurus_mqtt_topic_matches(filter, strlen(filter), topic, strlen(topic));
}

/* =========================================================================
 * 5. CONNECT / CONNACK
 * ========================================================================= */

typedef struct isurus_mqtt_connect {
    uint8_t protocol_level; /* ISURUS_MQTT_PROTO_311 or ISURUS_MQTT_PROTO_50 */
    uint8_t clean_start;    /* clean_session in v3.1.1 */
    uint16_t keep_alive;
    const char *client_id;
    size_t client_id_len;
    const uint8_t *properties;
    uint32_t properties_len;
    uint8_t has_will;
    uint8_t will_qos;
    uint8_t will_retain;
    const uint8_t *will_properties;
    uint32_t will_properties_len;
    const char *will_topic;
    size_t will_topic_len;
    const uint8_t *will_payload;
    size_t will_payload_len;
    uint8_t has_username;
    const char *username;
    size_t username_len;
    uint8_t has_password;
    const uint8_t *password;
    size_t password_len;
} isurus_mqtt_connect;

static inline int isurus_mqtt_encode_connect(
    const isurus_mqtt_connect *c,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t flags = 0U;
    size_t pos = 0U;
    size_t hlen_est = 5U; /* max fixed header size */
    size_t body_cap;
    uint8_t *body;
    int rc;

    if (c == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (c->protocol_level != ISURUS_MQTT_PROTO_311 &&
        c->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    if (c->clean_start) flags |= ISURUS_MQTT_CF_CLEAN_START;
    if (c->has_will) {
        if (c->will_qos > 2U) return ISURUS_MQTT_ERR_FLAGS;
        if (isurus_mqtt_validate_topic_name(c->will_topic, c->will_topic_len) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        flags |= ISURUS_MQTT_CF_WILL_FLAG;
        flags |= (uint8_t)((c->will_qos & 0x03U) << ISURUS_MQTT_CF_WILL_QOS_SHIFT);
        if (c->will_retain) flags |= ISURUS_MQTT_CF_WILL_RETAIN;
    }
    if (c->has_username) flags |= ISURUS_MQTT_CF_USERNAME;
    if (c->has_password) flags |= ISURUS_MQTT_CF_PASSWORD;

    /* Encode body starting at offset 5, then shift fixed header flush against it. */
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_str(body, body_cap, &pos, "MQTT", 4U);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_u8(body, body_cap, &pos, c->protocol_level);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_u8(body, body_cap, &pos, flags);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_u16(body, body_cap, &pos, c->keep_alive);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_props(c->protocol_level, c->properties, c->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_str(body, body_cap, &pos, c->client_id, c->client_id_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    if (c->has_will) {
        rc = isurus_mqtt_put_props(c->protocol_level, c->will_properties, c->will_properties_len, body, body_cap, &pos);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_put_str(body, body_cap, &pos, c->will_topic, c->will_topic_len);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_put_bin(body, body_cap, &pos, c->will_payload, c->will_payload_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    if (c->has_username) {
        rc = isurus_mqtt_put_str(body, body_cap, &pos, c->username, c->username_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    if (c->has_password) {
        rc = isurus_mqtt_put_bin(body, body_cap, &pos, c->password, c->password_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }

    {
        size_t hlen = 0;
        rc = isurus_mqtt_write_fixed_header(
            ISURUS_MQTT_PKT_CONNECT, 0U, (uint32_t)pos, out, hlen_est, &hlen);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (hlen < hlen_est && pos > 0U) {
            memmove(out + hlen, body, pos);
        }
        *out_len = hlen + pos;
    }
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_connect(
    const uint8_t *in, size_t in_len,
    isurus_mqtt_connect *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    const char *proto_name = NULL;
    size_t proto_name_len = 0U;
    uint8_t flags = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_CONNECT, 0U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;

    rc = isurus_mqtt_get_str(body, body_len, &pos, &proto_name, &proto_name_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (proto_name_len != 4U || memcmp(proto_name, "MQTT", 4U) != 0) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    rc = isurus_mqtt_get_u8(body, body_len, &pos, &out->protocol_level);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (out->protocol_level != ISURUS_MQTT_PROTO_311 &&
        out->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    rc = isurus_mqtt_get_u8(body, body_len, &pos, &flags);
    if (rc != ISURUS_MQTT_OK) return rc;
    if ((flags & 0x01U) != 0U) {
        return ISURUS_MQTT_ERR_FLAGS; /* Reserved bit 0 must be 0. */
    }
    out->clean_start = (uint8_t)((flags & ISURUS_MQTT_CF_CLEAN_START) ? 1U : 0U);
    out->has_will = (uint8_t)((flags & ISURUS_MQTT_CF_WILL_FLAG) ? 1U : 0U);
    out->will_qos = (uint8_t)((flags & ISURUS_MQTT_CF_WILL_QOS_MASK) >> ISURUS_MQTT_CF_WILL_QOS_SHIFT);
    out->will_retain = (uint8_t)((flags & ISURUS_MQTT_CF_WILL_RETAIN) ? 1U : 0U);
    out->has_username = (uint8_t)((flags & ISURUS_MQTT_CF_USERNAME) ? 1U : 0U);
    out->has_password = (uint8_t)((flags & ISURUS_MQTT_CF_PASSWORD) ? 1U : 0U);

    if (!out->has_will) {
        if (out->will_qos != 0U || out->will_retain != 0U) {
            return ISURUS_MQTT_ERR_FLAGS;
        }
    } else if (out->will_qos > 2U) {
        return ISURUS_MQTT_ERR_FLAGS;
    }

    rc = isurus_mqtt_get_u16(body, body_len, &pos, &out->keep_alive);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_props(
        out->protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_str(body, body_len, &pos, &out->client_id, &out->client_id_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    if (out->has_will) {
        rc = isurus_mqtt_get_props(
            out->protocol_level, body, body_len, &pos,
            &out->will_properties, &out->will_properties_len);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_get_str(body, body_len, &pos, &out->will_topic, &out->will_topic_len);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (isurus_mqtt_validate_topic_name(out->will_topic, out->will_topic_len) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        rc = isurus_mqtt_get_bin(body, body_len, &pos, &out->will_payload, &out->will_payload_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    if (out->has_username) {
        rc = isurus_mqtt_get_str(body, body_len, &pos, &out->username, &out->username_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    if (out->has_password) {
        rc = isurus_mqtt_get_bin(body, body_len, &pos, &out->password, &out->password_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    if (pos != body_len) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }

    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

typedef struct isurus_mqtt_connack {
    uint8_t protocol_level;
    uint8_t session_present;
    uint8_t reason_code;
    const uint8_t *properties;
    uint32_t properties_len;
} isurus_mqtt_connack;

static inline int isurus_mqtt_encode_connack(
    const isurus_mqtt_connack *c,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (c == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (c->protocol_level != ISURUS_MQTT_PROTO_311 &&
        c->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u8(body, body_cap, &pos, c->session_present ? 1U : 0U);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_u8(body, body_cap, &pos, c->reason_code);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_props(c->protocol_level, c->properties, c->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_CONNACK, 0U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_connack(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_connack *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    uint8_t ack_flags = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_CONNACK, 0U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u8(body, body_len, &pos, &ack_flags);
    if (rc != ISURUS_MQTT_OK) return rc;
    if ((ack_flags & 0xFEU) != 0U) {
        return ISURUS_MQTT_ERR_FLAGS;
    }
    out->session_present = ack_flags & 0x01U;
    rc = isurus_mqtt_get_u8(body, body_len, &pos, &out->reason_code);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_props(
        protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (pos != body_len) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 6. PUBLISH
 * ========================================================================= */

typedef struct isurus_mqtt_publish {
    uint8_t protocol_level;
    uint8_t dup;
    uint8_t qos;
    uint8_t retain;
    const char *topic;
    size_t topic_len;
    uint16_t packet_id; /* used iff qos > 0 */
    const uint8_t *properties;
    uint32_t properties_len;
    const uint8_t *payload;
    size_t payload_len;
} isurus_mqtt_publish;

static inline int isurus_mqtt_encode_publish(
    const isurus_mqtt_publish *p,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t flags = 0U;
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (p == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (p->protocol_level != ISURUS_MQTT_PROTO_311 &&
        p->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (p->qos > 2U) {
        return ISURUS_MQTT_ERR_FLAGS;
    }
    if (p->qos == 0U && p->dup != 0U) {
        return ISURUS_MQTT_ERR_FLAGS; /* [MQTT-3.3.1-2] DUP must be 0 for QoS 0. */
    }
    if (isurus_mqtt_validate_topic_name(p->topic, p->topic_len) != ISURUS_MQTT_OK) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    flags = (uint8_t)(((p->dup ? 1U : 0U) << 3U) |
                      ((p->qos & 0x03U) << 1U) |
                      (p->retain ? 1U : 0U));

    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_str(body, body_cap, &pos, p->topic, p->topic_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (p->qos > 0U) {
        rc = isurus_mqtt_put_u16(body, body_cap, &pos, p->packet_id);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    rc = isurus_mqtt_put_props(p->protocol_level, p->properties, p->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (p->payload_len > 0U && p->payload == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    rc = isurus_mqtt_put_bytes(body, body_cap, &pos, p->payload, p->payload_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_PUBLISH, flags, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_publish(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_publish *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_PUBLISH, 0U, 0, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    out->dup = (uint8_t)((hdr.flags >> 3U) & 0x01U);
    out->qos = (uint8_t)((hdr.flags >> 1U) & 0x03U);
    out->retain = (uint8_t)(hdr.flags & 0x01U);
    if (out->qos > 2U) {
        return ISURUS_MQTT_ERR_FLAGS;
    }
    if (out->qos == 0U && out->dup != 0U) {
        return ISURUS_MQTT_ERR_FLAGS;
    }

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;

    rc = isurus_mqtt_get_str(body, body_len, &pos, &out->topic, &out->topic_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (isurus_mqtt_validate_topic_name(out->topic, out->topic_len) != ISURUS_MQTT_OK) {
        return ISURUS_MQTT_ERR_TOPIC;
    }
    if (out->qos > 0U) {
        rc = isurus_mqtt_get_u16(body, body_len, &pos, &out->packet_id);
        if (rc != ISURUS_MQTT_OK) return rc;
    }
    rc = isurus_mqtt_get_props(
        protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    out->payload_len = body_len - pos;
    out->payload = (out->payload_len > 0U) ? (body + pos) : NULL;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 7. PUBACK / PUBREC / PUBREL / PUBCOMP
 * ========================================================================= */

typedef struct isurus_mqtt_pub_ack {
    uint8_t protocol_level;
    uint16_t packet_id;
    uint8_t reason_code;
    const uint8_t *properties;
    uint32_t properties_len;
} isurus_mqtt_pub_ack;

static inline int isurus_mqtt_encode_pub_ctrl(
    uint8_t pkt_type, uint8_t pkt_flags, const isurus_mqtt_pub_ack *a,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (a == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (a->protocol_level != ISURUS_MQTT_PROTO_311 &&
        a->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u16(body, body_cap, &pos, a->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (a->protocol_level == ISURUS_MQTT_PROTO_50 &&
        (a->reason_code != 0U || a->properties_len > 0U)) {
        rc = isurus_mqtt_put_u8(body, body_cap, &pos, a->reason_code);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (a->properties_len > 0U) {
            rc = isurus_mqtt_put_props(
                a->protocol_level, a->properties, a->properties_len, body, body_cap, &pos);
            if (rc != ISURUS_MQTT_OK) return rc;
        }
    }

    rc = isurus_mqtt_write_fixed_header(pkt_type, pkt_flags, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_pub_ctrl(
    uint8_t pkt_type, uint8_t pkt_flags,
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_pub_ack *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, pkt_type, pkt_flags, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u16(body, body_len, &pos, &out->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;

    if (protocol_level == ISURUS_MQTT_PROTO_311) {
        if (pos != body_len) return ISURUS_MQTT_ERR_MALFORMED;
    } else if (pos < body_len) {
        rc = isurus_mqtt_get_u8(body, body_len, &pos, &out->reason_code);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (pos < body_len) {
            rc = isurus_mqtt_get_props(
                protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
            if (rc != ISURUS_MQTT_OK) return rc;
        }
        if (pos != body_len) return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_encode_puback(const isurus_mqtt_pub_ack *a, uint8_t *out, size_t cap, size_t *len) {
    return isurus_mqtt_encode_pub_ctrl(ISURUS_MQTT_PKT_PUBACK, 0x00U, a, out, cap, len);
}
static inline int isurus_mqtt_decode_puback(const uint8_t *in, size_t in_len, uint8_t proto, isurus_mqtt_pub_ack *out, size_t *consumed) {
    return isurus_mqtt_decode_pub_ctrl(ISURUS_MQTT_PKT_PUBACK, 0x00U, in, in_len, proto, out, consumed);
}

static inline int isurus_mqtt_encode_pubrec(const isurus_mqtt_pub_ack *a, uint8_t *out, size_t cap, size_t *len) {
    return isurus_mqtt_encode_pub_ctrl(ISURUS_MQTT_PKT_PUBREC, 0x00U, a, out, cap, len);
}
static inline int isurus_mqtt_decode_pubrec(const uint8_t *in, size_t in_len, uint8_t proto, isurus_mqtt_pub_ack *out, size_t *consumed) {
    return isurus_mqtt_decode_pub_ctrl(ISURUS_MQTT_PKT_PUBREC, 0x00U, in, in_len, proto, out, consumed);
}

static inline int isurus_mqtt_encode_pubrel(const isurus_mqtt_pub_ack *a, uint8_t *out, size_t cap, size_t *len) {
    return isurus_mqtt_encode_pub_ctrl(ISURUS_MQTT_PKT_PUBREL, 0x02U, a, out, cap, len);
}
static inline int isurus_mqtt_decode_pubrel(const uint8_t *in, size_t in_len, uint8_t proto, isurus_mqtt_pub_ack *out, size_t *consumed) {
    return isurus_mqtt_decode_pub_ctrl(ISURUS_MQTT_PKT_PUBREL, 0x02U, in, in_len, proto, out, consumed);
}

static inline int isurus_mqtt_encode_pubcomp(const isurus_mqtt_pub_ack *a, uint8_t *out, size_t cap, size_t *len) {
    return isurus_mqtt_encode_pub_ctrl(ISURUS_MQTT_PKT_PUBCOMP, 0x00U, a, out, cap, len);
}
static inline int isurus_mqtt_decode_pubcomp(const uint8_t *in, size_t in_len, uint8_t proto, isurus_mqtt_pub_ack *out, size_t *consumed) {
    return isurus_mqtt_decode_pub_ctrl(ISURUS_MQTT_PKT_PUBCOMP, 0x00U, in, in_len, proto, out, consumed);
}

/* =========================================================================
 * 8. SUBSCRIBE / SUBACK
 * ========================================================================= */

typedef struct isurus_mqtt_sub_topic {
    const char *filter;
    size_t filter_len;
    uint8_t options; /* QoS in bits 1..0; v5.0 NL/RAP/RetainHandling in bits 5..2 */
} isurus_mqtt_sub_topic;

typedef struct isurus_mqtt_subscribe {
    uint8_t protocol_level;
    uint16_t packet_id;
    const uint8_t *properties;
    uint32_t properties_len;
    const isurus_mqtt_sub_topic *topics;
    size_t topic_count;
} isurus_mqtt_subscribe;

static inline int isurus_mqtt_encode_subscribe(
    const isurus_mqtt_subscribe *s,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    size_t i;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (s == NULL || out == NULL || out_len == NULL || s->topics == NULL || s->topic_count == 0U) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (s->protocol_level != ISURUS_MQTT_PROTO_311 &&
        s->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u16(body, body_cap, &pos, s->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_props(s->protocol_level, s->properties, s->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;

    for (i = 0; i < s->topic_count; i++) {
        uint8_t opts = s->topics[i].options;
        if ((opts & 0x03U) > 2U) return ISURUS_MQTT_ERR_FLAGS;
        if (s->protocol_level == ISURUS_MQTT_PROTO_311 && (opts & 0xFCU) != 0U) {
            return ISURUS_MQTT_ERR_FLAGS;
        }
        if (s->protocol_level == ISURUS_MQTT_PROTO_50 && (opts & 0xC0U) != 0U) {
            return ISURUS_MQTT_ERR_FLAGS;
        }
        if (isurus_mqtt_validate_topic_filter(s->topics[i].filter, s->topics[i].filter_len) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        rc = isurus_mqtt_put_str(body, body_cap, &pos, s->topics[i].filter, s->topics[i].filter_len);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_put_u8(body, body_cap, &pos, opts);
        if (rc != ISURUS_MQTT_OK) return rc;
    }

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_SUBSCRIBE, 0x02U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_subscribe(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    uint16_t *out_packet_id,
    const uint8_t **out_props, uint32_t *out_props_len,
    isurus_mqtt_sub_topic *out_topics, size_t topics_cap, size_t *out_topic_count,
    size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    size_t count = 0U;
    int rc;

    if (out_packet_id == NULL || out_props == NULL || out_props_len == NULL ||
        out_topic_count == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_SUBSCRIBE, 0x02U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u16(body, body_len, &pos, out_packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_props(protocol_level, body, body_len, &pos, out_props, out_props_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    while (pos < body_len) {
        const char *flt = NULL;
        size_t flen = 0U;
        uint8_t opts = 0U;
        rc = isurus_mqtt_get_str(body, body_len, &pos, &flt, &flen);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_get_u8(body, body_len, &pos, &opts);
        if (rc != ISURUS_MQTT_OK) return rc;
        if ((opts & 0x03U) > 2U) return ISURUS_MQTT_ERR_FLAGS;
        if (protocol_level == ISURUS_MQTT_PROTO_311 && (opts & 0xFCU) != 0U) {
            return ISURUS_MQTT_ERR_FLAGS;
        }
        if (protocol_level == ISURUS_MQTT_PROTO_50 && (opts & 0xC0U) != 0U) {
            return ISURUS_MQTT_ERR_FLAGS;
        }
        if (isurus_mqtt_validate_topic_filter(flt, flen) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        if (count >= topics_cap) {
            return ISURUS_MQTT_ERR_BUF_SMALL;
        }
        out_topics[count].filter = flt;
        out_topics[count].filter_len = flen;
        out_topics[count].options = opts;
        count++;
    }
    if (count == 0U) {
        return ISURUS_MQTT_ERR_MALFORMED; /* [MQTT-3.8.3-2] at least one filter. */
    }
    *out_topic_count = count;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

typedef struct isurus_mqtt_suback {
    uint8_t protocol_level;
    uint16_t packet_id;
    const uint8_t *properties;
    uint32_t properties_len;
    const uint8_t *reason_codes;
    size_t reason_code_count;
} isurus_mqtt_suback;

static inline int isurus_mqtt_encode_suback(
    const isurus_mqtt_suback *s,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (s == NULL || out == NULL || out_len == NULL ||
        s->reason_codes == NULL || s->reason_code_count == 0U) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (s->protocol_level != ISURUS_MQTT_PROTO_311 &&
        s->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u16(body, body_cap, &pos, s->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_props(s->protocol_level, s->properties, s->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_bytes(body, body_cap, &pos, s->reason_codes, s->reason_code_count);
    if (rc != ISURUS_MQTT_OK) return rc;

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_SUBACK, 0x00U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_suback(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_suback *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_SUBACK, 0x00U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u16(body, body_len, &pos, &out->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_props(
        protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (pos >= body_len) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    out->reason_codes = body + pos;
    out->reason_code_count = body_len - pos;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 9. UNSUBSCRIBE / UNSUBACK
 * ========================================================================= */

typedef struct isurus_mqtt_topic_ref {
    const char *topic;
    size_t topic_len;
} isurus_mqtt_topic_ref;

typedef struct isurus_mqtt_unsubscribe {
    uint8_t protocol_level;
    uint16_t packet_id;
    const uint8_t *properties;
    uint32_t properties_len;
    const isurus_mqtt_topic_ref *topics;
    size_t topic_count;
} isurus_mqtt_unsubscribe;

static inline int isurus_mqtt_encode_unsubscribe(
    const isurus_mqtt_unsubscribe *u,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    size_t i;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (u == NULL || out == NULL || out_len == NULL || u->topics == NULL || u->topic_count == 0U) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (u->protocol_level != ISURUS_MQTT_PROTO_311 &&
        u->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u16(body, body_cap, &pos, u->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_put_props(u->protocol_level, u->properties, u->properties_len, body, body_cap, &pos);
    if (rc != ISURUS_MQTT_OK) return rc;

    for (i = 0; i < u->topic_count; i++) {
        if (isurus_mqtt_validate_topic_filter(u->topics[i].topic, u->topics[i].topic_len) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        rc = isurus_mqtt_put_str(body, body_cap, &pos, u->topics[i].topic, u->topics[i].topic_len);
        if (rc != ISURUS_MQTT_OK) return rc;
    }

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_UNSUBSCRIBE, 0x02U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_unsubscribe(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    uint16_t *out_packet_id,
    const uint8_t **out_props, uint32_t *out_props_len,
    isurus_mqtt_topic_ref *out_topics, size_t topics_cap, size_t *out_topic_count,
    size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    size_t count = 0U;
    int rc;

    if (out_packet_id == NULL || out_props == NULL || out_props_len == NULL ||
        out_topic_count == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_UNSUBSCRIBE, 0x02U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u16(body, body_len, &pos, out_packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    rc = isurus_mqtt_get_props(protocol_level, body, body_len, &pos, out_props, out_props_len);
    if (rc != ISURUS_MQTT_OK) return rc;

    while (pos < body_len) {
        const char *flt = NULL;
        size_t flen = 0U;
        rc = isurus_mqtt_get_str(body, body_len, &pos, &flt, &flen);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (isurus_mqtt_validate_topic_filter(flt, flen) != ISURUS_MQTT_OK) {
            return ISURUS_MQTT_ERR_TOPIC;
        }
        if (count >= topics_cap) {
            return ISURUS_MQTT_ERR_BUF_SMALL;
        }
        out_topics[count].topic = flt;
        out_topics[count].topic_len = flen;
        count++;
    }
    if (count == 0U) {
        return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_topic_count = count;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

typedef struct isurus_mqtt_unsuback {
    uint8_t protocol_level;
    uint16_t packet_id;
    const uint8_t *properties;
    uint32_t properties_len;
    const uint8_t *reason_codes; /* empty in v3.1.1 */
    size_t reason_code_count;
} isurus_mqtt_unsuback;

static inline int isurus_mqtt_encode_unsuback(
    const isurus_mqtt_unsuback *u,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (u == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (u->protocol_level != ISURUS_MQTT_PROTO_311 &&
        u->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (u->protocol_level == ISURUS_MQTT_PROTO_50 &&
        (u->reason_codes == NULL || u->reason_code_count == 0U)) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u16(body, body_cap, &pos, u->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (u->protocol_level == ISURUS_MQTT_PROTO_50) {
        rc = isurus_mqtt_put_props(u->protocol_level, u->properties, u->properties_len, body, body_cap, &pos);
        if (rc != ISURUS_MQTT_OK) return rc;
        rc = isurus_mqtt_put_bytes(body, body_cap, &pos, u->reason_codes, u->reason_code_count);
        if (rc != ISURUS_MQTT_OK) return rc;
    }

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_UNSUBACK, 0x00U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_unsuback(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_unsuback *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_UNSUBACK, 0x00U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    rc = isurus_mqtt_get_u16(body, body_len, &pos, &out->packet_id);
    if (rc != ISURUS_MQTT_OK) return rc;

    if (protocol_level == ISURUS_MQTT_PROTO_311) {
        if (pos != body_len) return ISURUS_MQTT_ERR_MALFORMED;
    } else {
        rc = isurus_mqtt_get_props(
            protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (pos >= body_len) return ISURUS_MQTT_ERR_MALFORMED;
        out->reason_codes = body + pos;
        out->reason_code_count = body_len - pos;
    }
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

/* =========================================================================
 * 10. PINGREQ / PINGRESP / DISCONNECT
 * ========================================================================= */

static inline int isurus_mqtt_encode_pingreq(
    uint8_t *out, size_t out_cap, size_t *out_len) {
    return isurus_mqtt_write_fixed_header(ISURUS_MQTT_PKT_PINGREQ, 0x00U, 0U, out, out_cap, out_len);
}

static inline int isurus_mqtt_decode_pingreq(
    const uint8_t *in, size_t in_len, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    int rc;
    if (out_consumed == NULL) return ISURUS_MQTT_ERR_ARG;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_PINGREQ, 0x00U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (hdr.remaining_len != 0U) return ISURUS_MQTT_ERR_MALFORMED;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_encode_pingresp(
    uint8_t *out, size_t out_cap, size_t *out_len) {
    return isurus_mqtt_write_fixed_header(ISURUS_MQTT_PKT_PINGRESP, 0x00U, 0U, out, out_cap, out_len);
}

static inline int isurus_mqtt_decode_pingresp(
    const uint8_t *in, size_t in_len, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    int rc;
    if (out_consumed == NULL) return ISURUS_MQTT_ERR_ARG;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_PINGRESP, 0x00U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (hdr.remaining_len != 0U) return ISURUS_MQTT_ERR_MALFORMED;
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

typedef struct isurus_mqtt_disconnect {
    uint8_t protocol_level;
    uint8_t reason_code;
    const uint8_t *properties;
    uint32_t properties_len;
} isurus_mqtt_disconnect;

static inline int isurus_mqtt_encode_disconnect(
    const isurus_mqtt_disconnect *d,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t hlen_est = 5U;
    size_t pos = 0U;
    size_t hlen = 0U;
    uint8_t *body;
    size_t body_cap;
    int rc;

    if (d == NULL || out == NULL || out_len == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (d->protocol_level != ISURUS_MQTT_PROTO_311 &&
        d->protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    if (d->protocol_level == ISURUS_MQTT_PROTO_311 ||
        (d->reason_code == 0U && d->properties_len == 0U)) {
        return isurus_mqtt_write_fixed_header(
            ISURUS_MQTT_PKT_DISCONNECT, 0x00U, 0U, out, out_cap, out_len);
    }
    if (out_cap <= hlen_est) {
        return ISURUS_MQTT_ERR_BUF_SMALL;
    }
    body = out + hlen_est;
    body_cap = out_cap - hlen_est;

    rc = isurus_mqtt_put_u8(body, body_cap, &pos, d->reason_code);
    if (rc != ISURUS_MQTT_OK) return rc;
    if (d->properties_len > 0U) {
        rc = isurus_mqtt_put_props(
            d->protocol_level, d->properties, d->properties_len, body, body_cap, &pos);
        if (rc != ISURUS_MQTT_OK) return rc;
    }

    rc = isurus_mqtt_write_fixed_header(
        ISURUS_MQTT_PKT_DISCONNECT, 0x00U, (uint32_t)pos, out, hlen_est, &hlen);
    if (rc != ISURUS_MQTT_OK) return rc;
    memmove(out + hlen, body, pos);
    *out_len = hlen + pos;
    return ISURUS_MQTT_OK;
}

static inline int isurus_mqtt_decode_disconnect(
    const uint8_t *in, size_t in_len, uint8_t protocol_level,
    isurus_mqtt_disconnect *out, size_t *out_consumed) {
    isurus_mqtt_fixed_header hdr;
    size_t total = 0U;
    const uint8_t *body;
    size_t body_len;
    size_t pos = 0U;
    int rc;

    if (out == NULL || out_consumed == NULL) {
        return ISURUS_MQTT_ERR_ARG;
    }
    if (protocol_level != ISURUS_MQTT_PROTO_311 &&
        protocol_level != ISURUS_MQTT_PROTO_50) {
        return ISURUS_MQTT_ERR_PROTOCOL;
    }
    memset(out, 0, sizeof(*out));
    out->protocol_level = protocol_level;
    rc = isurus_mqtt_check_frame(in, in_len, ISURUS_MQTT_PKT_DISCONNECT, 0x00U, 1, &hdr, &total);
    if (rc != ISURUS_MQTT_OK) return rc;

    body = in + hdr.header_len;
    body_len = (size_t)hdr.remaining_len;
    if (protocol_level == ISURUS_MQTT_PROTO_311) {
        if (body_len != 0U) return ISURUS_MQTT_ERR_MALFORMED;
    } else if (body_len > 0U) {
        rc = isurus_mqtt_get_u8(body, body_len, &pos, &out->reason_code);
        if (rc != ISURUS_MQTT_OK) return rc;
        if (pos < body_len) {
            rc = isurus_mqtt_get_props(
                protocol_level, body, body_len, &pos, &out->properties, &out->properties_len);
            if (rc != ISURUS_MQTT_OK) return rc;
        }
        if (pos != body_len) return ISURUS_MQTT_ERR_MALFORMED;
    }
    *out_consumed = total;
    return ISURUS_MQTT_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_MQTT_WIRE_H */
