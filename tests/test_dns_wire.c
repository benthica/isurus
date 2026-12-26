#include "isurus_rt.h"
#include "isurus_dns_wire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t append_u16(uint8_t *buf, size_t off, uint16_t v) {
    buf[off++] = (uint8_t)((v >> 8) & 0xFFu);
    buf[off++] = (uint8_t)(v & 0xFFu);
    return off;
}

static size_t append_u32(uint8_t *buf, size_t off, uint32_t v) {
    buf[off++] = (uint8_t)((v >> 24) & 0xFFu);
    buf[off++] = (uint8_t)((v >> 16) & 0xFFu);
    buf[off++] = (uint8_t)((v >> 8) & 0xFFu);
    buf[off++] = (uint8_t)(v & 0xFFu);
    return off;
}

static void test_query_encoding(void) {
    uint8_t buf[512];
    size_t len = 0u;
    isurus_dns_header_t hdr;
    isurus_dns_status_t st;
    char decoded[ISURUS_DNS_NAME_BUF_LEN];
    size_t next_off = 0u;
    size_t dec_len = 0u;
    uint16_t types[5] = {
        ISURUS_DNS_TYPE_A,
        ISURUS_DNS_TYPE_CNAME,
        ISURUS_DNS_TYPE_TXT,
        ISURUS_DNS_TYPE_AAAA,
        ISURUS_DNS_TYPE_SRV
    };
    size_t i;

    for (i = 0u; i < 5u; i++) {
        st = isurus_dns_encode_query(
            (uint16_t)(0x1230u + i),
            "api.example.com.",
            types[i],
            ISURUS_DNS_CLASS_IN,
            true,
            buf, sizeof(buf), &len
        );
        assert(st == ISURUS_DNS_OK);
        assert(len == 12u + 17u + 4u);

        st = isurus_dns_decode_header(buf, len, &hdr);
        assert(st == ISURUS_DNS_OK);
        assert(hdr.id == (uint16_t)(0x1230u + i));
        assert((hdr.flags & ISURUS_DNS_FLAG_RD) != 0u);
        assert(hdr.qdcount == 1u);
        assert(hdr.ancount == 0u);

        st = isurus_dns_decode_name(buf, len, 12u, decoded, sizeof(decoded), &next_off, &dec_len);
        assert(st == ISURUS_DNS_OK);
        assert(strcmp(decoded, "api.example.com") == 0);
        assert(dec_len == 15u);
        assert(next_off == 12u + 17u);
        assert(isurus_dns__get_u16(buf + next_off) == types[i]);
        assert(isurus_dns__get_u16(buf + next_off + 2u) == ISURUS_DNS_CLASS_IN);
    }

    /* RD flag off */
    st = isurus_dns_encode_query(0x0042u, "root.local", ISURUS_DNS_TYPE_A, 0u, false, buf, sizeof(buf), &len);
    assert(st == ISURUS_DNS_OK);
    assert(isurus_dns_decode_header(buf, len, &hdr) == ISURUS_DNS_OK);
    assert(hdr.flags == 0u);

    /* Label > 63 rejected */
    {
        char long_label[80];
        memset(long_label, 'a', 64u);
        long_label[64] = '\0';
        assert(isurus_dns_encode_name(long_label, buf, sizeof(buf), &len) == ISURUS_DNS_ERR_LABEL_TOO_LONG);
    }

    /* Total name > 253 rejected */
    {
        char long_name[300];
        size_t pos = 0u;
        size_t k;
        for (k = 0u; k < 5u; k++) {
            memset(long_name + pos, 'x', 50u);
            pos += 50u;
            long_name[pos++] = (k == 4u) ? '\0' : '.';
        }
        assert(strlen(long_name) == 254u);
        assert(isurus_dns_encode_name(long_name, buf, sizeof(buf), &len) == ISURUS_DNS_ERR_NAME_TOO_LONG);
    }

    printf("[PASS] test_query_encoding\n");
}

static void test_parse_a_aaaa_cname_txt_srv(void) {
    uint8_t pkt[512];
    size_t off = 0u;
    size_t qname_off = 12u;
    isurus_dns_response_t resp;
    isurus_dns_status_t st;

    memset(pkt, 0, sizeof(pkt));
    /* Header: ID=0xBEEF, QR|RD|RA, QD=1, AN=5 */
    off = append_u16(pkt, off, 0xBEEFu);
    off = append_u16(pkt, off, ISURUS_DNS_FLAG_QR | ISURUS_DNS_FLAG_RD | ISURUS_DNS_FLAG_RA);
    off = append_u16(pkt, off, 1u);
    off = append_u16(pkt, off, 5u);
    off = append_u16(pkt, off, 0u);
    off = append_u16(pkt, off, 0u);

    /* Question: "_http._tcp.example.com" (SRV) */
    {
        size_t nlen = 0u;
        st = isurus_dns_encode_name("_http._tcp.example.com", pkt + off, sizeof(pkt) - off, &nlen);
        assert(st == ISURUS_DNS_OK);
        off += nlen;
        off = append_u16(pkt, off, ISURUS_DNS_TYPE_SRV);
        off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
    }

    /* Record 0: A (compressed owner -> qname_off), TTL=120, 203.0.113.42 */
    off = append_u16(pkt, off, (uint16_t)(0xC000u | qname_off));
    off = append_u16(pkt, off, ISURUS_DNS_TYPE_A);
    off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
    off = append_u32(pkt, off, 120u);
    off = append_u16(pkt, off, 4u);
    pkt[off++] = 203u; pkt[off++] = 0u; pkt[off++] = 113u; pkt[off++] = 42u;

    /* Record 1: AAAA, TTL=60, 2001:db8::1 */
    off = append_u16(pkt, off, (uint16_t)(0xC000u | qname_off));
    off = append_u16(pkt, off, ISURUS_DNS_TYPE_AAAA);
    off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
    off = append_u32(pkt, off, 60u);
    off = append_u16(pkt, off, 16u);
    pkt[off + 0] = 0x20u; pkt[off + 1] = 0x01u;
    pkt[off + 2] = 0x0Du; pkt[off + 3] = 0xB8u;
    pkt[off + 15] = 0x01u;
    off += 16u;

    /* Record 2: CNAME -> "edge." + pointer to "example.com" (offset qname_off + 11) */
    {
        size_t rdlen_off;
        size_t rdata_start;
        off = append_u16(pkt, off, (uint16_t)(0xC000u | qname_off));
        off = append_u16(pkt, off, ISURUS_DNS_TYPE_CNAME);
        off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
        off = append_u32(pkt, off, 300u);
        rdlen_off = off;
        off += 2u;
        rdata_start = off;
        pkt[off++] = 4u;
        memcpy(pkt + off, "edge", 4u);
        off += 4u;
        off = append_u16(pkt, off, (uint16_t)(0xC000u | (qname_off + 11u)));
        isurus_dns__put_u16(pkt + rdlen_off, (uint16_t)(off - rdata_start));
    }

    /* Record 3: TXT with two chunks: "v=1;" + "role=primary" */
    {
        const char *c1 = "v=1;";
        const char *c2 = "role=primary";
        size_t l1 = strlen(c1);
        size_t l2 = strlen(c2);
        off = append_u16(pkt, off, (uint16_t)(0xC000u | qname_off));
        off = append_u16(pkt, off, ISURUS_DNS_TYPE_TXT);
        off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
        off = append_u32(pkt, off, 90u);
        off = append_u16(pkt, off, (uint16_t)(1u + l1 + 1u + l2));
        pkt[off++] = (uint8_t)l1;
        memcpy(pkt + off, c1, l1);
        off += l1;
        pkt[off++] = (uint8_t)l2;
        memcpy(pkt + off, c2, l2);
        off += l2;
    }

    /* Record 4: SRV priority=10, weight=20, port=8443, target="svc." + ptr("example.com") */
    {
        size_t rdlen_off;
        size_t rdata_start;
        off = append_u16(pkt, off, (uint16_t)(0xC000u | qname_off));
        off = append_u16(pkt, off, ISURUS_DNS_TYPE_SRV);
        off = append_u16(pkt, off, ISURUS_DNS_CLASS_IN);
        off = append_u32(pkt, off, 45u);
        rdlen_off = off;
        off += 2u;
        rdata_start = off;
        off = append_u16(pkt, off, 10u);
        off = append_u16(pkt, off, 20u);
        off = append_u16(pkt, off, 8443u);
        pkt[off++] = 3u;
        memcpy(pkt + off, "svc", 3u);
        off += 3u;
        off = append_u16(pkt, off, (uint16_t)(0xC000u | (qname_off + 11u)));
        isurus_dns__put_u16(pkt + rdlen_off, (uint16_t)(off - rdata_start));
    }

    st = isurus_dns_parse_response(pkt, off, &resp);
    assert(st == ISURUS_DNS_OK);
    assert(resp.header.id == 0xBEEFu);
    assert(resp.rcode == ISURUS_DNS_RCODE_NOERROR);
    assert(!resp.truncated);
    assert(resp.question_count == 1u);
    assert(strcmp(resp.questions[0].name, "_http._tcp.example.com") == 0);
    assert(resp.answer_count == 5u);
    assert(resp.min_ttl == 45u);

    /* A */
    assert(resp.answers[0].type == ISURUS_DNS_TYPE_A);
    assert(strcmp(resp.answers[0].name, "_http._tcp.example.com") == 0);
    assert(resp.answers[0].ipv4[0] == 203u && resp.answers[0].ipv4[1] == 0u &&
           resp.answers[0].ipv4[2] == 113u && resp.answers[0].ipv4[3] == 42u);

    /* AAAA */
    assert(resp.answers[1].type == ISURUS_DNS_TYPE_AAAA);
    assert(resp.answers[1].ipv6[0] == 0x20u && resp.answers[1].ipv6[1] == 0x01u &&
           resp.answers[1].ipv6[2] == 0x0Du && resp.answers[1].ipv6[3] == 0xB8u &&
           resp.answers[1].ipv6[15] == 0x01u);

    /* CNAME */
    assert(resp.answers[2].type == ISURUS_DNS_TYPE_CNAME);
    assert(strcmp(resp.answers[2].cname, "edge.example.com") == 0);

    /* TXT */
    assert(resp.answers[3].type == ISURUS_DNS_TYPE_TXT);
    assert(resp.answers[3].txt_len == strlen("v=1;role=primary"));
    assert(strcmp(resp.answers[3].txt, "v=1;role=primary") == 0);

    /* SRV */
    assert(resp.answers[4].type == ISURUS_DNS_TYPE_SRV);
    assert(resp.answers[4].srv.priority == 10u);
    assert(resp.answers[4].srv.weight == 20u);
    assert(resp.answers[4].srv.port == 8443u);
    assert(strcmp(resp.answers[4].srv.target, "svc.example.com") == 0);

    /* Truncated packet check */
    assert(isurus_dns_parse_response(pkt, off - 1u, &resp) == ISURUS_DNS_ERR_TRUNCATED);
    assert(isurus_dns_parse_response(pkt, 11u, &resp) == ISURUS_DNS_ERR_TRUNCATED);

    printf("[PASS] test_parse_a_aaaa_cname_txt_srv\n");
}

static void test_pointer_dos_and_malformed(void) {
    char name[ISURUS_DNS_NAME_BUF_LEN];
    size_t next_off = 0u;
    size_t out_len = 0u;

    /* 1. Self-loop pointer at offset 12 -> 12 */
    {
        uint8_t pkt[16];
        memset(pkt, 0, sizeof(pkt));
        pkt[12] = 0xC0u;
        pkt[13] = 0x0Cu;
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 12u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_PTR_LOOP);
    }

    /* 2. Forward pointer at offset 12 -> 14 */
    {
        uint8_t pkt[20];
        memset(pkt, 0, sizeof(pkt));
        pkt[12] = 0xC0u;
        pkt[13] = 0x0Eu;
        pkt[14] = 0x00u;
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 12u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_PTR_LOOP);
    }

    /* 3. Out-of-bounds pointer */
    {
        uint8_t pkt[16];
        memset(pkt, 0, sizeof(pkt));
        pkt[12] = 0xC1u;
        pkt[13] = 0x00u;
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 12u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_PTR_OOB);
    }

    /* 4. Jump chain exceeding ISURUS_DNS_MAX_PTR_JUMPS (16) */
    {
        uint8_t pkt[128];
        size_t i;
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0u; /* root terminator at offset 0 */
        /* Build a chain of 18 backward jumps: 2 -> 0, 4 -> 2, ..., 36 -> 34 */
        for (i = 0u; i < 18u; i++) {
            size_t pos = 2u + i * 2u;
            size_t prev = (i == 0u) ? 0u : (pos - 2u);
            pkt[pos] = 0xC0u;
            pkt[pos + 1u] = (uint8_t)prev;
        }
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 36u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_PTR_LIMIT);
    }

    /* 5. Reserved label type (0x40) */
    {
        uint8_t pkt[16];
        memset(pkt, 0, sizeof(pkt));
        pkt[12] = 0x40u;
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 12u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_MALFORMED);
    }

    /* 6. Truncated compression pointer (single 0xC0 byte at end) */
    {
        uint8_t pkt[13];
        memset(pkt, 0, sizeof(pkt));
        pkt[12] = 0xC0u;
        assert(isurus_dns_decode_name(pkt, sizeof(pkt), 12u, name, sizeof(name), &next_off, &out_len)
               == ISURUS_DNS_ERR_TRUNCATED);
    }

    /* 7. Full response with pointer-loop in answer section rejected */
    {
        uint8_t pkt[26];
        size_t off = 0u;
        isurus_dns_response_t resp;
        memset(pkt, 0, sizeof(pkt));
        off = append_u16(pkt, off, 1u);
        off = append_u16(pkt, off, ISURUS_DNS_FLAG_QR);
        off = append_u16(pkt, off, 0u);
        off = append_u16(pkt, off, 1u);
        off = append_u16(pkt, off, 0u);
        off = append_u16(pkt, off, 0u);
        pkt[off] = 0xC0u;
        pkt[off + 1u] = (uint8_t)off;
        off += 2u;
        assert(isurus_dns_parse_response(pkt, off, &resp) == ISURUS_DNS_ERR_PTR_LOOP);
    }

    printf("[PASS] test_pointer_dos_and_malformed\n");
}

static void test_srv_sorting(void) {
    isurus_dns_srv_t list[5];
    memset(list, 0, sizeof(list));

    list[0].priority = 20u; list[0].weight = 10u; list[0].port = 443u; strcpy(list[0].target, "c.example.com");
    list[1].priority = 10u; list[1].weight = 5u;  list[1].port = 443u; strcpy(list[1].target, "b.example.com");
    list[2].priority = 10u; list[2].weight = 50u; list[2].port = 443u; strcpy(list[2].target, "a.example.com");
    list[3].priority = 5u;  list[3].weight = 1u;  list[3].port = 8080u; strcpy(list[3].target, "z.example.com");
    list[4].priority = 10u; list[4].weight = 50u; list[4].port = 443u; strcpy(list[4].target, "0.example.com");

    isurus_dns_sort_srv(list, 5u);

    assert(strcmp(list[0].target, "z.example.com") == 0); /* prio 5 */
    assert(strcmp(list[1].target, "0.example.com") == 0); /* prio 10, wt 50, target tie-break */
    assert(strcmp(list[2].target, "a.example.com") == 0); /* prio 10, wt 50 */
    assert(strcmp(list[3].target, "b.example.com") == 0); /* prio 10, wt 5 */
    assert(strcmp(list[4].target, "c.example.com") == 0); /* prio 20 */

    printf("[PASS] test_srv_sorting\n");
}

static void test_ttl_lru_cache(void) {
    isurus_dns_cache_t cache;
    isurus_dns_record_t rec;
    isurus_dns_cache_entry_t out;
    size_t i;

    isurus_dns_cache_init(&cache);
    memset(&rec, 0, sizeof(rec));
    rec.type = ISURUS_DNS_TYPE_A;
    rec.rclass = ISURUS_DNS_CLASS_IN;
    rec.ttl = 30u;
    rec.rdlength = 4u;
    rec.ipv4[0] = 10u; rec.ipv4[1] = 0u; rec.ipv4[2] = 0u; rec.ipv4[3] = 1u;

    /* Put & case-insensitive / trailing-dot hit */
    assert(isurus_dns_cache_put(&cache, "Api.Example.COM.", ISURUS_DNS_TYPE_A, ISURUS_DNS_CLASS_IN,
                                &rec, 1u, 30u, 1000u) == ISURUS_DNS_OK);
    assert(cache.count == 1u);
    assert(isurus_dns_cache_get(&cache, "api.example.com", ISURUS_DNS_TYPE_A, ISURUS_DNS_CLASS_IN,
                                1029u, &out) == true);
    assert(!out.negative);
    assert(out.record_count == 1u);
    assert(out.records[0].ipv4[3] == 1u);

    /* Expired at now == 1030 */
    assert(isurus_dns_cache_get(&cache, "api.example.com", ISURUS_DNS_TYPE_A, ISURUS_DNS_CLASS_IN,
                                1030u, &out) == false);
    assert(cache.count == 0u);

    /* Negative / NXDOMAIN cache */
    assert(isurus_dns_cache_put_negative(&cache, "missing.example.com", ISURUS_DNS_TYPE_A,
                                         ISURUS_DNS_CLASS_IN, ISURUS_DNS_RCODE_NXDOMAIN,
                                         15u, 2000u) == ISURUS_DNS_OK);
    assert(isurus_dns_cache_get(&cache, "MISSING.example.com.", ISURUS_DNS_TYPE_A,
                                ISURUS_DNS_CLASS_IN, 2010u, &out) == true);
    assert(out.negative);
    assert(out.rcode == ISURUS_DNS_RCODE_NXDOMAIN);
    assert(isurus_dns_cache_get(&cache, "missing.example.com", ISURUS_DNS_TYPE_A,
                                ISURUS_DNS_CLASS_IN, 2015u, &out) == false);

    /* Explicit evict_expired */
    assert(isurus_dns_cache_put(&cache, "short.local", ISURUS_DNS_TYPE_A, 1u, &rec, 1u, 5u, 3000u) == ISURUS_DNS_OK);
    assert(isurus_dns_cache_put(&cache, "long.local", ISURUS_DNS_TYPE_A, 1u, &rec, 1u, 50u, 3000u) == ISURUS_DNS_OK);
    assert(isurus_dns_cache_evict_expired(&cache, 3010u) == 1u);
    assert(cache.count == 1u);

    /* LRU eviction when cache is full */
    isurus_dns_cache_init(&cache);
    for (i = 0u; i < ISURUS_DNS_CACHE_CAP; i++) {
        char host[64];
        sprintf(host, "h%lu.example.com", (unsigned long)i);
        assert(isurus_dns_cache_put(&cache, host, ISURUS_DNS_TYPE_A, 1u, &rec, 1u, 600u, 5000u) == ISURUS_DNS_OK);
    }
    assert(cache.count == ISURUS_DNS_CACHE_CAP);

    /* Touch h0 so h1 becomes the least recently used */
    assert(isurus_dns_cache_get(&cache, "h0.example.com", ISURUS_DNS_TYPE_A, 1u, 5001u, NULL) == true);

    /* Insert one more: h1 must be evicted, h0 must remain */
    assert(isurus_dns_cache_put(&cache, "hnew.example.com", ISURUS_DNS_TYPE_A, 1u, &rec, 1u, 600u, 5002u) == ISURUS_DNS_OK);
    assert(cache.count == ISURUS_DNS_CACHE_CAP);
    assert(isurus_dns_cache_get(&cache, "h0.example.com", ISURUS_DNS_TYPE_A, 1u, 5003u, NULL) == true);
    assert(isurus_dns_cache_get(&cache, "h1.example.com", ISURUS_DNS_TYPE_A, 1u, 5003u, NULL) == false);
    assert(isurus_dns_cache_get(&cache, "hnew.example.com", ISURUS_DNS_TYPE_A, 1u, 5003u, NULL) == true);

    /* Zero TTL does not retain */
    assert(isurus_dns_cache_put(&cache, "noretain.local", ISURUS_DNS_TYPE_A, 1u, &rec, 1u, 0u, 6000u) == ISURUS_DNS_OK);
    assert(isurus_dns_cache_get(&cache, "noretain.local", ISURUS_DNS_TYPE_A, 1u, 6000u, NULL) == false);

    printf("[PASS] test_ttl_lru_cache\n");
}

static void test_rt_coinclusion(void) {
    /* Confirm runtime helpers from isurus_rt.h coexist cleanly. */
    isurus_print("coinclusion_ok");
    printf("[PASS] test_rt_coinclusion\n");
}

int main(void) {
    test_query_encoding();
    test_parse_a_aaaa_cname_txt_srv();
    test_pointer_dos_and_malformed();
    test_srv_sorting();
    test_ttl_lru_cache();
    test_rt_coinclusion();
    printf("ALL DNS WIRE TESTS PASSED\n");
    return 0;
}
