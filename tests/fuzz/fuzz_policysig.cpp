/**
 * fuzz_policysig.cpp — Clang libFuzzer + ASan/UBSan harness for v2.11.0
 * Ed25519 signature verification, LHTSIG-V1 bundle parser, keyring parser, and
 * manifest parser across the C <-> Rust FFI boundary.
 *
 * Invariant: NO attacker-controlled input may ever produce LHT_RS_ERR_PANIC (-99)
 * or trigger ASan/UBSan violations.
 */

extern "C" {
#include "litehttpd_rs.h"
}

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void check_no_panic(int rc)
{
    if (rc == LHT_RS_ERR_PANIC)
        __builtin_trap();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 4096)
        return 0;

    uint8_t mode = data[0] % 4u;
    const uint8_t *payload = data + 1;
    size_t len = size - 1;

    switch (mode) {
    case 0: {
        /* Raw Ed25519 verify on attacker-supplied pubkey + sig + message */
        uint8_t pub[32] = {0};
        uint8_t sig[64] = {0};
        if (len >= 96) {
            memcpy(pub, payload, 32);
            memcpy(sig, payload + 32, 64);
            check_no_panic(lht_ed25519_verify(pub, payload + 96, len - 96, sig));
        } else {
            check_no_panic(lht_ed25519_verify(pub, payload, len, sig));
        }
        break;
    }
    case 1: {
        /* Keyring parser */
        lht_policy_pubkey_t keys[16];
        memset(keys, 0, sizeof(keys));
        size_t cnt = 0;
        check_no_panic(lht_policysig_parse_keyring(payload, len, keys, 16, &cnt));
        break;
    }
    case 2: {
        /* Manifest parser */
        lht_policy_manifest_entry_t entries[16];
        memset(entries, 0, sizeof(entries));
        size_t cnt = 0;
        check_no_panic(lht_policysig_parse_manifest(payload, len, entries, 16, &cnt));
        break;
    }
    default: {
        /* Full LHTSIG-V1 verify against a fixed 1-key keyring */
        static const uint8_t kSeed[32] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
        lht_policy_pubkey_t key;
        memset(&key, 0, sizeof(key));
        snprintf(key.kid, sizeof(key.kid), "k1");
        (void)lht_ed25519_pubkey_from_seed(kSeed, key.pubkey);
        (void)lht_sha256(key.pubkey, 32, key.pubkey_fp);

        lht_policy_verify_out_t vout;
        memset(&vout, 0, sizeof(vout));
        size_t mid = len / 2;
        check_no_panic(lht_policysig_verify_bundle(payload, mid, payload + mid, len - mid,
                                                   "fuzz-dom", 8, "/.htaccess", 10, &key, 1,
                                                   1700000100, 300, &vout));
        break;
    }
    }

    return 0;
}
