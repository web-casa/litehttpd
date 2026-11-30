/**
 * fuzz_cidr.cpp — Fuzzing harness for IPv4/IPv6 CIDR parsing, matching,
 * IPv4-mapped IPv6 unwrapping, and IP canonicalization.
 */
extern "C" {
#include "htaccess_cidr.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 128)
        return 0; /* IP/CIDR literals are short by nature */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    if (size > 0)
        memcpy(buf, data, size);
    buf[size] = '\0';

    /* 1. IPv4 CIDR parse & match */
    cidr_v4_t c4;
    if (cidr_parse(buf, &c4) == 0) {
        uint32_t probe = c4.network;
        (void)cidr_match(&c4, probe);
        (void)cidr_match(&c4, probe ^ 0xffffffffu);
        (void)cidr_match(&c4, 0u);
        (void)cidr_match(&c4, 0xffffffffu);
        /* Invariant: network bits outside mask must be zeroed */
        if ((c4.network & c4.mask) != c4.network)
            __builtin_trap();
    }

    uint32_t v4 = 0;
    (void)ip_parse(buf, &v4);

    /* 2. IPv6 CIDR parse & match */
    cidr_v6_t c6;
    if (cidr_v6_parse(buf, &c6) == 0) {
        if (c6.prefix_len < 0 || c6.prefix_len > 128)
            __builtin_trap();
        uint8_t flipped[16];
        for (int i = 0; i < 16; i++)
            flipped[i] = (uint8_t)(c6.addr[i] ^ 0xffu);
        if (cidr_v6_match(&c6, c6.addr) != 1)
            __builtin_trap();
        (void)cidr_v6_match(&c6, flipped);
    }

    /* 3. IPv6 literal parse & ::ffff: IPv4-mapped unwrap */
    uint8_t v6[16];
    if (ip_parse_v6(buf, v6) == 0) {
        uint32_t mapped = 0;
        (void)cidr_unwrap_v4_mapped(v6, &mapped);
    }

    /* 4. IP normalization idempotency */
    char norm1[64];
    char norm2[64];
    if (cidr_normalize_ip(buf, norm1, sizeof(norm1)) == 0) {
        if (cidr_normalize_ip(norm1, norm2, sizeof(norm2)) != 0 || strcmp(norm1, norm2) != 0)
            __builtin_trap();
    }

    free(buf);
    return 0;
}
