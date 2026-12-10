/* Emit full-byte WOTS+ / L-tree vectors from xmss-reference (XMSS-SHA2_10_256, OID 1). */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "wots.h"
#include "hash_address.h"
#include "xmss_commons.h"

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

static void vector(const xmss_params *p, const char *name, const unsigned char *sk,
                   const unsigned char *seed, const unsigned char *msg,
                   const uint32_t ots_in[8], const uint32_t lt_in[8], int last) {
    unsigned char pk[p->wots_sig_bytes], sig[p->wots_sig_bytes], pk2[p->wots_sig_bytes], leaf[p->n];
    uint32_t a[8];
    memcpy(a, ots_in, 32); wots_pkgen(p, pk, sk, seed, a);
    memcpy(a, ots_in, 32); wots_sign(p, sig, msg, sk, seed, a);
    memcpy(a, ots_in, 32); wots_pk_from_sig(p, pk2, sig, msg, seed, a);
    uint32_t lt[8], ot[8]; memcpy(lt, lt_in, 32); memcpy(ot, ots_in, 32);
    gen_leaf_wots(p, leaf, sk, seed, lt, ot);
    printf("  {\n    \"name\": \"%s\",\n", name);
    hex("skSeed", sk, 32, 0); hex("pubSeed", seed, 32, 0); hex("msg", msg, 32, 0);
    addrhex("otsAddr", ots_in); addrhex("ltreeAddr", lt_in);
    hex("pk", pk, p->wots_sig_bytes, 0); hex("sig", sig, p->wots_sig_bytes, 0);
    printf("    \"pkFromSigMatches\": %s,\n", memcmp(pk, pk2, p->wots_sig_bytes) ? "false" : "true");
    hex("leaf", leaf, p->n, 1);
    printf("  }%s\n", last ? "" : ",");
}

int main(void) {
    xmss_params p;
    if (xmss_parse_oid(&p, 0x00000001)) return 1;
    unsigned char sk[32], seed[32], msg[32];
    uint32_t a1[8], a2[8];
    /* Case 1: go-xmssmt TestWotsGenPk/Sign/Ltree inputs. */
    for (int i = 0; i < 32; i++) { sk[i] = i; seed[i] = 2*i; msg[i] = 3*i; }
    for (int i = 0; i < 8; i++) { a1[i] = 500000000u*i; a2[i] = 400000000u*i; }
    printf("[\n");
    vector(&p, "go-xmssmt-kat (ots=a1, ltree=a1)", sk, seed, msg, a1, a1, 0);
    /* leaf fingerprint fc27...: pk under a2, L-tree under a1 */
    vector(&p, "go-xmssmt-ltree-kat (ots=a2, ltree=a1)", sk, seed, msg, a2, a1, 0);
    /* Case 3/4: realistic XMSS addresses, edge digests. */
    uint32_t ots[8] = {0}, lt[8] = {0};
    ots[3] = XMSS_ADDR_TYPE_OTS; ots[4] = 7; lt[3] = XMSS_ADDR_TYPE_LTREE; lt[4] = 7;
    for (int i = 0; i < 32; i++) { sk[i] = 0xa0 ^ i; seed[i] = 0x5b ^ (7*i); msg[i] = 0x00; }
    vector(&p, "xmss-leaf-7 msg=00..00", sk, seed, msg, ots, lt, 0);
    memset(msg, 0xff, 32);
    vector(&p, "xmss-leaf-7 msg=ff..ff", sk, seed, msg, ots, lt, 0);
    /* Case 5: nonzero layer/tree words, mixed digest. */
    ots[0] = 3; ots[1] = 0x01020304; ots[2] = 0x05060708; ots[4] = 1023;
    lt[0] = 3; lt[1] = 0x01020304; lt[2] = 0x05060708; lt[4] = 1023;
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(i * 37 + 11);
    vector(&p, "xmssmt layer=3 tree=0x0102030405060708 leaf=1023", sk, seed, msg, ots, lt, 1);
    printf("]\n");
    return 0;
}
