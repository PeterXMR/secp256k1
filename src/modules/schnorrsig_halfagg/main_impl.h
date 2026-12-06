#ifndef SECP256K1_MODULE_SCHNORRSIG_HALFAGG_MAIN_H
#define SECP256K1_MODULE_SCHNORRSIG_HALFAGG_MAIN_H

#include "../../../include/secp256k1.h"
#include "../../../include/secp256k1_schnorrsig.h"
#include "../../../include/secp256k1_schnorrsig_halfagg.h"
#include "../../hash.h"

/* Initializes SHA256 with fixed midstate. This midstate was computed by applying
 * SHA256 to SHA256("BIP0458/randomizer")||SHA256("BIP0458/randomizer"). */
static void secp256k1_schnorrsig_sha256_tagged_aggregation(secp256k1_sha256 *sha) {
    static const uint32_t midstate[8] = {
        0x296922a5ul, 0xdf58ca21ul, 0xbaf01b5cul, 0x7b0fe578ul,
        0x6f56025cul, 0x962979eaul, 0xeac84bf6ul, 0xe6c22681ul
    };
    secp256k1_sha256_initialize_midstate(sha, 64, midstate);
}

/* Aggregates n_new signatures into the aggregate signature of n_before
 * signatures. If has_input_aggsig is 1, the input aggregate signature is read
 * from aggsig. If it is 0, the input is the empty aggregate signature (with
 * n_before = 0 and s = 0) and aggsig is only written to. */
static int secp256k1_schnorrsig_inc_aggregate_internal(const secp256k1_context *ctx, unsigned char *aggsig, size_t *aggsig_len, const secp256k1_xonly_pubkey *all_pubkeys, const unsigned char *all_msgs32, const unsigned char *new_sigs64, size_t n_before, size_t n_new, int has_input_aggsig) {
    size_t i;
    size_t n;
    secp256k1_sha256 hash;
    secp256k1_scalar s;
    int overflow;
    const secp256k1_hash_ctx *hash_ctx;

    VERIFY_CHECK(ctx != NULL);
    VERIFY_CHECK(has_input_aggsig || n_before == 0);
    hash_ctx = &ctx->hash_ctx;
    ARG_CHECK(aggsig != NULL);
    ARG_CHECK(aggsig_len != NULL);
    ARG_CHECK(new_sigs64 != NULL || n_new == 0);

    /* Check that aggsig_len is large enough, i.e. aggsig_len >= 32*(n+1) */
    n = n_before + n_new;
    ARG_CHECK(n >= n_before);
    ARG_CHECK(all_pubkeys != NULL || n == 0);
    ARG_CHECK(all_msgs32 != NULL || n == 0);
    if ((*aggsig_len / 32) <= 0 || ((*aggsig_len / 32) - 1) < n) {
        return 0;
    }

    /* Prepare hash with common prefix. The prefix is the tag and       */
    /* r_0 || pk_0 || m_0 || .... ||  r_{n'-1} || pk_{n'-1} || m_{n'-1} */
    /* where n' = n_before                                              */
    secp256k1_schnorrsig_sha256_tagged_aggregation(&hash);
    for (i = 0; i < n_before; ++i) {
        /* serialize pk_i */
        unsigned char pk_ser[32];
        if (!secp256k1_xonly_pubkey_serialize(ctx, pk_ser, &all_pubkeys[i])) {
            return 0;
        }
        /* write r_i */
        secp256k1_sha256_write(hash_ctx, &hash, &aggsig[i*32], 32);
        /* write pk_i */
        secp256k1_sha256_write(hash_ctx, &hash, pk_ser, 32);
        /* write m_i*/
        secp256k1_sha256_write(hash_ctx, &hash, &all_msgs32[i*32], 32);
    }

    /* Compute s = s_old + sum_{i = n_before}^{n} z_i*s_i */
    /* where s_old = 0 for the empty aggregate signature */
    secp256k1_scalar_set_int(&s, 0);
    if (has_input_aggsig) {
        /* Fail if the s in the input aggsig is out of range, i.e. >= n. */
        secp256k1_scalar_set_b32(&s, &aggsig[n_before*32], &overflow);
        if (overflow) {
            return 0;
        }
    }
    for (i = n_before; i < n; ++i) {
        unsigned char pk_ser[32];
        unsigned char hashoutput[32];
        secp256k1_sha256 hashcopy;
        secp256k1_scalar si;
        secp256k1_scalar zi;

        /* Step 0: Serialize pk_i into pk_ser   */
        if (!secp256k1_xonly_pubkey_serialize(ctx, pk_ser, &all_pubkeys[i])) {
            return 0;
        }

        /* Step 1: z_i = TaggedHash(...) */
        /* 1.a) Write into hash r_i, pk_i, m_i */
        secp256k1_sha256_write(hash_ctx, &hash, &new_sigs64[(i-n_before)*64], 32);
        secp256k1_sha256_write(hash_ctx, &hash, pk_ser, 32);
        secp256k1_sha256_write(hash_ctx, &hash, &all_msgs32[i*32], 32);
        /* 1.b) Copy the hash */
        hashcopy = hash;
        /* 1.c) Finalize the copy to get zi*/
        secp256k1_sha256_finalize(hash_ctx, &hashcopy, hashoutput);
        /* Note: No need to check overflow, comes from hash */
        secp256k1_scalar_set_b32(&zi, hashoutput, NULL);

        /* Step 2: s := s + zi*si */
        /* except if i == 0, then zi = 1 implicitly */
        /* Fail if the s in the input signature is out of range, i.e. >= n. */
        secp256k1_scalar_set_b32(&si, &new_sigs64[(i-n_before)*64+32], &overflow);
        if (overflow) {
            return 0;
        }
        if (i != 0) secp256k1_scalar_mul(&si, &si, &zi);
        secp256k1_scalar_add(&s, &s, &si);
    }

    /* copy new rs into aggsig */
    for (i = n_before; i < n; ++i) {
        memcpy(&aggsig[i*32], &new_sigs64[(i-n_before)*64], 32);
    }
    /* copy new s into aggsig */
    secp256k1_scalar_get_b32(&aggsig[n*32], &s);
    *aggsig_len = 32 * (1 + n);
    return 1;
}

int secp256k1_schnorrsig_inc_aggregate(const secp256k1_context *ctx, unsigned char *aggsig, size_t *aggsig_len, const secp256k1_xonly_pubkey *all_pubkeys, const unsigned char *all_msgs32, const unsigned char *new_sigs64, size_t n_before, size_t n_new) {
    return secp256k1_schnorrsig_inc_aggregate_internal(ctx, aggsig, aggsig_len, all_pubkeys, all_msgs32, new_sigs64, n_before, n_new, 1);
}

int secp256k1_schnorrsig_aggregate(const secp256k1_context *ctx, unsigned char *aggsig, size_t *aggsig_len, const secp256k1_xonly_pubkey *pubkeys, const unsigned char *msgs32, const unsigned char *sigs64, size_t n) {
    return secp256k1_schnorrsig_inc_aggregate_internal(ctx, aggsig, aggsig_len, pubkeys, msgs32, sigs64, 0, n, 0);
}

#ifndef SECP256K1_HALFAGG_VERIFY_CHUNK
#define SECP256K1_HALFAGG_VERIFY_CHUNK 8
#endif

static int secp256k1_schnorrsig_aggverify_parse_s(secp256k1_scalar *s, const unsigned char *aggsig, size_t aggsig_len, size_t n) {
    int overflow;

    /* Check that aggsig_len is correct, i.e., aggsig_len = 32*(n+1) */
    if ((aggsig_len / 32) <= 0 || ((aggsig_len / 32)-1) != n || (aggsig_len % 32) != 0) {
        return 0;
    }
    secp256k1_scalar_set_b32(s, &aggsig[n*32], &overflow);
    return !overflow;
}

static int secp256k1_schnorrsig_aggverify_term(const secp256k1_context *ctx, secp256k1_sha256 *hash, const secp256k1_xonly_pubkey *pubkey, const unsigned char *msg32, const unsigned char *r32, int first, secp256k1_ge *rp, secp256k1_ge *pp, secp256k1_scalar *zi, secp256k1_scalar *zei) {
    const secp256k1_hash_ctx *hash_ctx = &ctx->hash_ctx;
    secp256k1_fe rx;
    secp256k1_scalar ei;
    unsigned char pk_ser[32];

    /* Step 0: Serialize pk_i into pk_ser   */
    /* We need that in Step 1 and in Step 2 */
    if (!secp256k1_xonly_pubkey_load(ctx, pp, pubkey)) {
        return 0;
    }
    secp256k1_fe_get_b32(pk_ser, &pp->x);

    /* Step 1: z_i = TaggedHash(...) */
    /* 1.a) Write into hash r_i, pk_i, m_i */
    secp256k1_sha256_write(hash_ctx, hash, r32, 32);
    secp256k1_sha256_write(hash_ctx, hash, pk_ser, 32);
    secp256k1_sha256_write(hash_ctx, hash, msg32, 32);
    if (first) {
        *zi = secp256k1_scalar_one;
    } else {
        unsigned char hashoutput[32];
        secp256k1_sha256 hashcopy = *hash;
        secp256k1_sha256_finalize(hash_ctx, &hashcopy, hashoutput);
        secp256k1_scalar_set_b32(zi, hashoutput, NULL);
    }

    /* 2.a) R_i = lift_x(int(r_i)); fail if that fails */
    if (!secp256k1_fe_set_b32_limit(&rx, r32)) {
        return 0;
    }
    if (!secp256k1_ge_set_xo_var(rp, &rx, 0)) {
        return 0;
    }

    /* 2.b) e_i = int(hash_{BIP0340/challenge}(bytes(r_i) || pk_i || m_i)) mod n */
    secp256k1_schnorrsig_challenge(hash_ctx, &ei, r32, msg32, 32, pk_ser);
    secp256k1_scalar_mul(zei, zi, &ei);
    return 1;
}

static int secp256k1_schnorrsig_aggverify_stack(const secp256k1_context *ctx, const secp256k1_xonly_pubkey *pubkeys, const unsigned char *msgs32, size_t n, const unsigned char *aggsig, const secp256k1_scalar *s) {
    secp256k1_gej pts[2 * SECP256K1_HALFAGG_VERIFY_CHUNK];
    secp256k1_scalar scs[2 * SECP256K1_HALFAGG_VERIFY_CHUNK];
    secp256k1_fe aux[2 * SECP256K1_HALFAGG_VERIFY_CHUNK * ECMULT_TABLE_SIZE(WINDOW_A)];
    secp256k1_ge pre_a[2 * SECP256K1_HALFAGG_VERIFY_CHUNK * ECMULT_TABLE_SIZE(WINDOW_A)];
    struct secp256k1_strauss_point_state ps[2 * SECP256K1_HALFAGG_VERIFY_CHUNK];
    struct secp256k1_strauss_state state;
    secp256k1_gej acc, part;
    secp256k1_scalar neg_s;
    const secp256k1_scalar *g_sc;
    secp256k1_sha256 hash;
    size_t i, k;

    if (n == 0) {
        return secp256k1_scalar_is_zero(s);
    }
    secp256k1_scalar_negate(&neg_s, s);
    g_sc = &neg_s;
    state.aux = aux;
    state.pre_a = pre_a;
    state.ps = ps;

    secp256k1_gej_set_infinity(&acc);
    secp256k1_schnorrsig_sha256_tagged_aggregation(&hash);
    k = 0;
    for (i = 0; i < n; ++i) {
        secp256k1_ge rp, pp;

        if (!secp256k1_schnorrsig_aggverify_term(ctx, &hash, &pubkeys[i], &msgs32[i*32], &aggsig[i*32], i == 0, &rp, &pp, &scs[2*k], &scs[2*k + 1])) {
            return 0;
        }
        secp256k1_gej_set_ge(&pts[2*k], &rp);
        secp256k1_gej_set_ge(&pts[2*k + 1], &pp);
        ++k;

        if (k == SECP256K1_HALFAGG_VERIFY_CHUNK || i == n - 1) {
            secp256k1_ecmult_strauss_wnaf(&state, &part, 2*k, pts, scs, g_sc);
            secp256k1_gej_add_var(&acc, &acc, &part, NULL);
            g_sc = NULL;
            k = 0;
        }
    }
    return secp256k1_gej_is_infinity(&acc);
}

typedef struct {
    const secp256k1_ge *pts;
    const secp256k1_scalar *scs;
} secp256k1_schnorrsig_aggverify_ecmult_data;

static int secp256k1_schnorrsig_aggverify_ecmult_cb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *data) {
    const secp256k1_schnorrsig_aggverify_ecmult_data *d = (const secp256k1_schnorrsig_aggverify_ecmult_data *)data;
    *sc = d->scs[idx];
    *pt = d->pts[idx];
    return 1;
}

static size_t secp256k1_schnorrsig_aggverify_arrays_size(size_t n) {
    return ROUND_TO_ALIGN(2 * n * sizeof(secp256k1_ge)) + ROUND_TO_ALIGN(2 * n * sizeof(secp256k1_scalar));
}

size_t secp256k1_schnorrsig_aggverify_buffer_size(size_t n) {
    size_t n_points, msm;

    if (n == 0) {
        return 0;
    }
    if (n > (SIZE_MAX / 4) / (sizeof(secp256k1_ge) + sizeof(secp256k1_scalar) + 4096)) {
        return 0;
    }
    n_points = 2 * n;
    if (n_points >= ECMULT_PIPPENGER_THRESHOLD) {
        msm = secp256k1_pippenger_scratch_size(n_points, secp256k1_pippenger_bucket_window(n_points));
    } else {
        msm = secp256k1_strauss_scratch_size(n_points);
    }
    return ALIGNMENT + secp256k1_schnorrsig_aggverify_arrays_size(n) + msm + 16 * ALIGNMENT;
}

int secp256k1_schnorrsig_aggverify_with_buffer(const secp256k1_context *ctx, void *buf, size_t buf_len, const secp256k1_xonly_pubkey *pubkeys, const unsigned char *msgs32, size_t n, const unsigned char *aggsig, size_t aggsig_len) {
    secp256k1_scratch scratch;
    secp256k1_schnorrsig_aggverify_ecmult_data data;
    secp256k1_ge *pts;
    secp256k1_scalar *scs;
    secp256k1_scalar s, neg_s;
    secp256k1_sha256 hash;
    secp256k1_gej acc;
    size_t i, misalign;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL || n == 0);
    ARG_CHECK(msgs32 != NULL || n == 0);
    ARG_CHECK(aggsig != NULL);
    ARG_CHECK(buf != NULL || buf_len == 0);

    if (!secp256k1_schnorrsig_aggverify_parse_s(&s, aggsig, aggsig_len, n)) {
        return 0;
    }
    if (n == 0) {
        return secp256k1_scalar_is_zero(&s);
    }

    misalign = buf == NULL ? 0 : (size_t)((uintptr_t)buf % ALIGNMENT);
    misalign = misalign == 0 ? 0 : ALIGNMENT - misalign;
    if (buf_len <= misalign || buf_len - misalign < secp256k1_schnorrsig_aggverify_arrays_size(n) + secp256k1_strauss_scratch_size(2) + 8 * ALIGNMENT) {
        return secp256k1_schnorrsig_aggverify_stack(ctx, pubkeys, msgs32, n, aggsig, &s);
    }
    memcpy(scratch.magic, "scratch", 8);
    scratch.data = (unsigned char *)buf + misalign;
    scratch.alloc_size = 0;
    scratch.max_size = buf_len - misalign;

    pts = (secp256k1_ge *)secp256k1_scratch_alloc(&ctx->error_callback, &scratch, 2 * n * sizeof(secp256k1_ge));
    scs = (secp256k1_scalar *)secp256k1_scratch_alloc(&ctx->error_callback, &scratch, 2 * n * sizeof(secp256k1_scalar));
    if (pts == NULL || scs == NULL) {
        return secp256k1_schnorrsig_aggverify_stack(ctx, pubkeys, msgs32, n, aggsig, &s);
    }

    secp256k1_schnorrsig_sha256_tagged_aggregation(&hash);
    for (i = 0; i < n; ++i) {
        if (!secp256k1_schnorrsig_aggverify_term(ctx, &hash, &pubkeys[i], &msgs32[i*32], &aggsig[i*32], i == 0, &pts[2*i], &pts[2*i + 1], &scs[2*i], &scs[2*i + 1])) {
            return 0;
        }
    }

    data.pts = pts;
    data.scs = scs;
    secp256k1_scalar_negate(&neg_s, &s);
    if (!secp256k1_ecmult_multi_var(&ctx->error_callback, &scratch, &acc, &neg_s, secp256k1_schnorrsig_aggverify_ecmult_cb, &data, 2 * n)) {
        return 0;
    }
    return secp256k1_gej_is_infinity(&acc);
}

int secp256k1_schnorrsig_aggverify(const secp256k1_context *ctx, const secp256k1_xonly_pubkey *pubkeys, const unsigned char *msgs32, size_t n, const unsigned char *aggsig, size_t aggsig_len) {
    secp256k1_scalar s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL || n == 0);
    ARG_CHECK(msgs32 != NULL || n == 0);
    ARG_CHECK(aggsig != NULL);

    if (!secp256k1_schnorrsig_aggverify_parse_s(&s, aggsig, aggsig_len, n)) {
        return 0;
    }
    return secp256k1_schnorrsig_aggverify_stack(ctx, pubkeys, msgs32, n, aggsig, &s);
}

#endif
