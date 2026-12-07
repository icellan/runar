/*
 * Extra vectors from xmss-reference 171ccbd (XMSS-SHA2_10_256, OID 1).
 *
 *   ./extra random <count> <seed>   deterministic random WOTS+ / L-tree vectors,
 *                                   same JSON shape as xmss-reference-vectors.json
 *   ./extra xmss                    real XMSS signatures (xmss_core_sign) at leaf
 *                                   indices 0, 1, 777, 1022 from a fixed-seed key.
 *                                   Not 1023: on the last index xmss_core_sign
 *                                   wipes the key before signing (zeroed secrets,
 *                                   index 0xffffffff), so it is no valid signature.
 *
 * Build (from the xmss-reference checkout):
 *   cc -O2 -I. -I$OPENSSL/include -o extra xmss-reference-extra-driver.c params.c \
 *      hash.c fips202.c hash_address.c wots.c xmss_commons.c xmss_core.c \
 *      randombytes.c utils.c -L$OPENSSL/lib -lcrypto
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "wots.h"
#include "xmss_core.h"
#include "xmss_commons.h"
#include "utils.h"

static uint64_t rng;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static void fill(unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (unsigned char)next(); }

static void hex(const char *k, const unsigned char *b, size_t n, int last) {
    printf("    \"%s\": \"", k);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\"%s\n", last ? "" : ",");
}
static void addrhex(const char *k, const uint32_t a[8]) {
    unsigned char b[32];
    for (int i = 0; i < 8; i++) { b[4*i]=a[i]>>24; b[4*i+1]=a[i]>>16; b[4*i+2]=a[i]>>8; b[4*i+3]=a[i]; }
    hex(k, b, 32, 0);
}

static int random_vectors(const xmss_params *p, int count) {
    printf("[\n");
    for (int v = 0; v < count; v++) {
        unsigned char sk[32], seed[32], msg[32];
        unsigned char pk[p->wots_sig_bytes], sig[p->wots_sig_bytes], leaf[p->n];
        uint32_t ots[8] = {0}, lt[8] = {0}, a[8];
        fill(sk, 32); fill(seed, 32); fill(msg, 32);
        for (int i = 0; i < 5; i++) { ots[i] = (uint32_t)next(); lt[i] = (uint32_t)next(); }
        /* every 8th vector pins an edge digest: all 00 / all ff */
        if (v % 8 == 6) memset(msg, 0x00, 32);
        if (v % 8 == 7) memset(msg, 0xff, 32);
        memcpy(a, ots, 32); wots_pkgen(p, pk, sk, seed, a);
        memcpy(a, ots, 32); wots_sign(p, sig, msg, sk, seed, a);
        uint32_t l2[8], o2[8]; memcpy(l2, lt, 32); memcpy(o2, ots, 32);
        gen_leaf_wots(p, leaf, sk, seed, l2, o2);
        printf("  {\n    \"name\": \"random-%d\",\n", v);
        hex("skSeed", sk, 32, 0); hex("pubSeed", seed, 32, 0); hex("msg", msg, 32, 0);
        addrhex("otsAddr", ots); addrhex("ltreeAddr", lt);
        hex("pk", pk, p->wots_sig_bytes, 0); hex("sig", sig, p->wots_sig_bytes, 0);
        hex("leaf", leaf, p->n, 1);
        printf("  }%s\n", v + 1 == count ? "" : ",");
    }
    printf("]\n");
    return 0;
}

static int xmss_vectors(const xmss_params *p) {
    unsigned char pk[p->pk_bytes], sk[p->sk_bytes], seed[3 * p->n];
    for (unsigned i = 0; i < 3 * p->n; i++) seed[i] = (unsigned char)(0x10 + i);
    if (xmssmt_core_seed_keypair(p, pk, sk, seed)) return 1;
    const unsigned long long idxs[] = {0, 1, 777, 1022};
    printf("{\n  \"oid\": 1,\n");
    hex("pk", pk, p->pk_bytes, 0); /* root || pub_seed */
    printf("  \"signatures\": [\n");
    for (int k = 0; k < 4; k++) {
        unsigned char m[40];
        snprintf((char *)m, sizeof m, "runar verifyWOTSPlus xmss leaf %04llu", idxs[k]);
        unsigned long long mlen = strlen((char *)m), smlen;
        unsigned char sm[p->sig_bytes + mlen];
        ull_to_bytes(sk, p->index_bytes, idxs[k]); /* leaf index lives at the front of sk */
        if (xmss_core_sign(p, sk, sm, &smlen, m, mlen)) return 1;
        printf("    {\n");
        hex("msg", m, mlen, 0);
        hex("sig", sm, p->sig_bytes, 1); /* idx(4) || r(32) || wots sig(2144) || auth path(10*32) */
        printf("    }%s\n", k == 3 ? "" : ",");
    }
    printf("  ]\n}\n");
    return 0;
}

int main(int argc, char **argv) {
    xmss_params p;
    if (xmss_parse_oid(&p, 0x00000001)) return 1;
    if (argc >= 4 && !strcmp(argv[1], "random")) { rng = strtoull(argv[3], 0, 10) | 1; return random_vectors(&p, atoi(argv[2])); }
    if (argc >= 2 && !strcmp(argv[1], "xmss")) return xmss_vectors(&p);
    fprintf(stderr, "usage: extra random <count> <seed> | extra xmss\n");
    return 2;
}
