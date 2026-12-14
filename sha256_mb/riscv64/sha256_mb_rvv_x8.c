/**********************************************************************
   Copyright (c) 2026 ZTE Corporation.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions
  are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in
      the documentation and/or other materials provided with the
      distribution.
    * Neither the name of ZTE Corporation nor the names of their
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
  "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
  LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
  A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
  OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
  SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
  LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
  DATA, OR PROFITS; OR BUSINESS INTERRUPTION HOWEVER CAUSED AND ON ANY
  THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
  (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
  OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
**********************************************************************/

/*
 * SHA256 multi-buffer RVV compression kernel (up to 8 streams, SEW=32).
 * Message words are byte-swapped to big-endian during the scalar
 * transposition stage; the rolling W expansion runs in vector form:
 * W[j] = sig1(W[(j+14)&15]) + W[(j+9)&15] + sig0(W[(j+1)&15]) + W[j].
 */

#include <stdint.h>
#include "sha256_mb_internal.h"

#if HAVE_RVV

#include <riscv_vector.h>

#define SHA256_RVV_MAX_LANES 8

static inline vuint32m1_t
sha256_rvv_rotr(vuint32m1_t x, unsigned int r, size_t vl)
{
#ifdef __riscv_zvbb
        return __riscv_vror_vx_u32m1(x, r, vl);
#else
        return __riscv_vor_vv_u32m1(__riscv_vsrl_vx_u32m1(x, r, vl),
                                    __riscv_vsll_vx_u32m1(x, 32 - r, vl), vl);
#endif
}

static inline vuint32m1_t
add2(vuint32m1_t a, vuint32m1_t b, size_t vl)
{
        return __riscv_vadd_vv_u32m1(a, b, vl);
}
static inline vuint32m1_t
add3(vuint32m1_t a, vuint32m1_t b, vuint32m1_t c, size_t vl)
{
        return __riscv_vadd_vv_u32m1(__riscv_vadd_vv_u32m1(a, b, vl), c, vl);
}
static inline vuint32m1_t
add4(vuint32m1_t a, vuint32m1_t b, vuint32m1_t c, vuint32m1_t d, size_t vl)
{
        return __riscv_vadd_vv_u32m1(__riscv_vadd_vv_u32m1(__riscv_vadd_vv_u32m1(a, b, vl), c, vl),
                                     d, vl);
}

static inline vuint32m1_t
SIG0(vuint32m1_t x, size_t vl)
{
        return __riscv_vxor_vv_u32m1(
                __riscv_vxor_vv_u32m1(sha256_rvv_rotr(x, 2, vl), sha256_rvv_rotr(x, 13, vl), vl),
                sha256_rvv_rotr(x, 22, vl), vl);
}
static inline vuint32m1_t
SIG1(vuint32m1_t x, size_t vl)
{
        return __riscv_vxor_vv_u32m1(
                __riscv_vxor_vv_u32m1(sha256_rvv_rotr(x, 6, vl), sha256_rvv_rotr(x, 11, vl), vl),
                sha256_rvv_rotr(x, 25, vl), vl);
}
static inline vuint32m1_t
lsig0(vuint32m1_t x, size_t vl)
{
        return __riscv_vxor_vv_u32m1(
                __riscv_vxor_vv_u32m1(sha256_rvv_rotr(x, 7, vl), sha256_rvv_rotr(x, 18, vl), vl),
                __riscv_vsrl_vx_u32m1(x, 3, vl), vl);
}
static inline vuint32m1_t
lsig1(vuint32m1_t x, size_t vl)
{
        return __riscv_vxor_vv_u32m1(
                __riscv_vxor_vv_u32m1(sha256_rvv_rotr(x, 17, vl), sha256_rvv_rotr(x, 19, vl), vl),
                __riscv_vsrl_vx_u32m1(x, 10, vl), vl);
}

/* T1 = h + SIG1(e) + Ch(e,f,g) + k + w ; T2 = SIG0(a) + Maj(a,b,c) */
#define SHA256_RVV_STEP(A, B, C, D, E, F, G, H, k, w, vl)                                                      \
        do {                                                                                                   \
                vuint32m1_t _ch = __riscv_vxor_vv_u32m1(                                                       \
                        __riscv_vand_vv_u32m1((E), (F), vl),                                                   \
                        __riscv_vand_vv_u32m1(__riscv_vnot_v_u32m1((E), vl), (G), vl), vl);                    \
                vuint32m1_t _t1 = add3((H), SIG1((E), vl), _ch, vl);                                           \
                _t1 = add3(_t1, __riscv_vmv_v_x_u32m1((k), vl), (w), vl);                                      \
                vuint32m1_t _maj = __riscv_vxor_vv_u32m1(                                                       \
                        __riscv_vxor_vv_u32m1(__riscv_vand_vv_u32m1((A), (B), vl),                              \
                                              __riscv_vand_vv_u32m1((A), (C), vl), vl),                         \
                        __riscv_vand_vv_u32m1((B), (C), vl), vl);                                               \
                vuint32m1_t _t2 = add2(SIG0((A), vl), _maj, vl);                                               \
                (D) = __riscv_vadd_vv_u32m1((D), _t1, vl);                                                     \
                (H) = __riscv_vadd_vv_u32m1(_t1, _t2, vl);                                                     \
        } while (0)

/* W slot rolling update for rounds 16..63:
 * Wj += sig1(Wjj14) + Wjj9 + sig0(Wjj1) */
#define SHA256_RVV_WUPD(j0, j1, j9, j14, vl)                                                                   \
        do {                                                                                                   \
                w##j0 = add4(w##j0, lsig1(w##j14, vl), w##j9, lsig0(w##j1, vl), vl);                            \
        } while (0)

static const uint32_t sha256_k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/**
 * @brief Compress one 64-byte block for vl streams at once.
 *
 * state[k][j] holds digest word k of stream j on entry; updated in place.
 * W[16][j] must be filled with big-endian message words for this block.
 */
static inline void
sha256_rvv_compress(uint32_t state[8][SHA256_RVV_MAX_LANES], uint32_t W[16][SHA256_RVV_MAX_LANES],
                    size_t vl)
{
        vuint32m1_t a = __riscv_vle32_v_u32m1(state[0], vl);
        vuint32m1_t b = __riscv_vle32_v_u32m1(state[1], vl);
        vuint32m1_t c = __riscv_vle32_v_u32m1(state[2], vl);
        vuint32m1_t d = __riscv_vle32_v_u32m1(state[3], vl);
        vuint32m1_t e = __riscv_vle32_v_u32m1(state[4], vl);
        vuint32m1_t f = __riscv_vle32_v_u32m1(state[5], vl);
        vuint32m1_t g = __riscv_vle32_v_u32m1(state[6], vl);
        vuint32m1_t h = __riscv_vle32_v_u32m1(state[7], vl);
        vuint32m1_t a0 = a, b0 = b, c0 = c, d0 = d, e0 = e, f0 = f, g0 = g, h0 = h;

        vuint32m1_t w0 = __riscv_vle32_v_u32m1(W[0], vl);
        vuint32m1_t w1 = __riscv_vle32_v_u32m1(W[1], vl);
        vuint32m1_t w2 = __riscv_vle32_v_u32m1(W[2], vl);
        vuint32m1_t w3 = __riscv_vle32_v_u32m1(W[3], vl);
        vuint32m1_t w4 = __riscv_vle32_v_u32m1(W[4], vl);
        vuint32m1_t w5 = __riscv_vle32_v_u32m1(W[5], vl);
        vuint32m1_t w6 = __riscv_vle32_v_u32m1(W[6], vl);
        vuint32m1_t w7 = __riscv_vle32_v_u32m1(W[7], vl);
        vuint32m1_t w8 = __riscv_vle32_v_u32m1(W[8], vl);
        vuint32m1_t w9 = __riscv_vle32_v_u32m1(W[9], vl);
        vuint32m1_t w10 = __riscv_vle32_v_u32m1(W[10], vl);
        vuint32m1_t w11 = __riscv_vle32_v_u32m1(W[11], vl);
        vuint32m1_t w12 = __riscv_vle32_v_u32m1(W[12], vl);
        vuint32m1_t w13 = __riscv_vle32_v_u32m1(W[13], vl);
        vuint32m1_t w14 = __riscv_vle32_v_u32m1(W[14], vl);
        vuint32m1_t w15 = __riscv_vle32_v_u32m1(W[15], vl);

        /* Rounds 0..15 */
        SHA256_RVV_STEP(a, b, c, d, e, f, g, h, sha256_k[0], w0, vl);
        SHA256_RVV_STEP(h, a, b, c, d, e, f, g, sha256_k[1], w1, vl);
        SHA256_RVV_STEP(g, h, a, b, c, d, e, f, sha256_k[2], w2, vl);
        SHA256_RVV_STEP(f, g, h, a, b, c, d, e, sha256_k[3], w3, vl);
        SHA256_RVV_STEP(e, f, g, h, a, b, c, d, sha256_k[4], w4, vl);
        SHA256_RVV_STEP(d, e, f, g, h, a, b, c, sha256_k[5], w5, vl);
        SHA256_RVV_STEP(c, d, e, f, g, h, a, b, sha256_k[6], w6, vl);
        SHA256_RVV_STEP(b, c, d, e, f, g, h, a, sha256_k[7], w7, vl);
        SHA256_RVV_STEP(a, b, c, d, e, f, g, h, sha256_k[8], w8, vl);
        SHA256_RVV_STEP(h, a, b, c, d, e, f, g, sha256_k[9], w9, vl);
        SHA256_RVV_STEP(g, h, a, b, c, d, e, f, sha256_k[10], w10, vl);
        SHA256_RVV_STEP(f, g, h, a, b, c, d, e, sha256_k[11], w11, vl);
        SHA256_RVV_STEP(e, f, g, h, a, b, c, d, sha256_k[12], w12, vl);
        SHA256_RVV_STEP(d, e, f, g, h, a, b, c, sha256_k[13], w13, vl);
        SHA256_RVV_STEP(c, d, e, f, g, h, a, b, sha256_k[14], w14, vl);
        SHA256_RVV_STEP(b, c, d, e, f, g, h, a, sha256_k[15], w15, vl);

        /* Rounds 16..63 with rolling W update: for round r=16+k16+j,
         * slot j is updated using slots (j+14)&15, (j+9)&15, (j+1)&15 */
        for (int k16 = 0; k16 < 3; k16++) {
                SHA256_RVV_WUPD(0, 1, 9, 14, vl);
                SHA256_RVV_STEP(a, b, c, d, e, f, g, h, sha256_k[16 + k16 * 16 + 0], w0, vl);
                SHA256_RVV_WUPD(1, 2, 10, 15, vl);
                SHA256_RVV_STEP(h, a, b, c, d, e, f, g, sha256_k[16 + k16 * 16 + 1], w1, vl);
                SHA256_RVV_WUPD(2, 3, 11, 0, vl);
                SHA256_RVV_STEP(g, h, a, b, c, d, e, f, sha256_k[16 + k16 * 16 + 2], w2, vl);
                SHA256_RVV_WUPD(3, 4, 12, 1, vl);
                SHA256_RVV_STEP(f, g, h, a, b, c, d, e, sha256_k[16 + k16 * 16 + 3], w3, vl);
                SHA256_RVV_WUPD(4, 5, 13, 2, vl);
                SHA256_RVV_STEP(e, f, g, h, a, b, c, d, sha256_k[16 + k16 * 16 + 4], w4, vl);
                SHA256_RVV_WUPD(5, 6, 14, 3, vl);
                SHA256_RVV_STEP(d, e, f, g, h, a, b, c, sha256_k[16 + k16 * 16 + 5], w5, vl);
                SHA256_RVV_WUPD(6, 7, 15, 4, vl);
                SHA256_RVV_STEP(c, d, e, f, g, h, a, b, sha256_k[16 + k16 * 16 + 6], w6, vl);
                SHA256_RVV_WUPD(7, 8, 0, 5, vl);
                SHA256_RVV_STEP(b, c, d, e, f, g, h, a, sha256_k[16 + k16 * 16 + 7], w7, vl);
                SHA256_RVV_WUPD(8, 9, 1, 6, vl);
                SHA256_RVV_STEP(a, b, c, d, e, f, g, h, sha256_k[16 + k16 * 16 + 8], w8, vl);
                SHA256_RVV_WUPD(9, 10, 2, 7, vl);
                SHA256_RVV_STEP(h, a, b, c, d, e, f, g, sha256_k[16 + k16 * 16 + 9], w9, vl);
                SHA256_RVV_WUPD(10, 11, 3, 8, vl);
                SHA256_RVV_STEP(g, h, a, b, c, d, e, f, sha256_k[16 + k16 * 16 + 10], w10, vl);
                SHA256_RVV_WUPD(11, 12, 4, 9, vl);
                SHA256_RVV_STEP(f, g, h, a, b, c, d, e, sha256_k[16 + k16 * 16 + 11], w11, vl);
                SHA256_RVV_WUPD(12, 13, 5, 10, vl);
                SHA256_RVV_STEP(e, f, g, h, a, b, c, d, sha256_k[16 + k16 * 16 + 12], w12, vl);
                SHA256_RVV_WUPD(13, 14, 6, 11, vl);
                SHA256_RVV_STEP(d, e, f, g, h, a, b, c, sha256_k[16 + k16 * 16 + 13], w13, vl);
                SHA256_RVV_WUPD(14, 15, 7, 12, vl);
                SHA256_RVV_STEP(c, d, e, f, g, h, a, b, sha256_k[16 + k16 * 16 + 14], w14, vl);
                SHA256_RVV_WUPD(15, 0, 8, 13, vl);
                SHA256_RVV_STEP(b, c, d, e, f, g, h, a, sha256_k[16 + k16 * 16 + 15], w15, vl);
        }

        __riscv_vse32_v_u32m1(state[0], __riscv_vadd_vv_u32m1(a0, a, vl), vl);
        __riscv_vse32_v_u32m1(state[1], __riscv_vadd_vv_u32m1(b0, b, vl), vl);
        __riscv_vse32_v_u32m1(state[2], __riscv_vadd_vv_u32m1(c0, c, vl), vl);
        __riscv_vse32_v_u32m1(state[3], __riscv_vadd_vv_u32m1(d0, d, vl), vl);
        __riscv_vse32_v_u32m1(state[4], __riscv_vadd_vv_u32m1(e0, e, vl), vl);
        __riscv_vse32_v_u32m1(state[5], __riscv_vadd_vv_u32m1(f0, f, vl), vl);
        __riscv_vse32_v_u32m1(state[6], __riscv_vadd_vv_u32m1(g0, g, vl), vl);
        __riscv_vse32_v_u32m1(state[7], __riscv_vadd_vv_u32m1(h0, h, vl), vl);
}

/**
 * @brief Compress len 64-byte blocks from each of njobs SHA256 streams.
 *
 * @param jobs  Array of njobs job pointers (buffer advanced by len blocks,
 *              len reduced, result_digest updated).
 * @param njobs Number of active streams (1..8).
 * @param len   Number of 64-byte blocks to compress on every stream.
 */
void
sha256_mb_rvv_x8(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t len)
{
        const size_t vl = __riscv_vsetvl_e32m1(
                njobs < SHA256_RVV_MAX_LANES ? njobs : SHA256_RVV_MAX_LANES);
        uint32_t state[8][SHA256_RVV_MAX_LANES];
        uint32_t W[16][SHA256_RVV_MAX_LANES];
        const uint8_t *buf[SHA256_RVV_MAX_LANES];

        for (uint32_t base = 0; base < njobs; base += vl) {
                const uint32_t g = (njobs - base < vl) ? (njobs - base) : vl;

                for (uint32_t j = 0; j < g; j++) {
                        ISAL_SHA256_JOB *job = jobs[base + j];
                        for (uint32_t k = 0; k < 8; k++)
                                state[k][j] = job->result_digest[k];
                        buf[j] = job->buffer;
                }

                for (uint32_t blk = 0; blk < len; blk++) {
                        for (uint32_t j = 0; j < g; j++) {
                                const uint32_t *src = (const uint32_t *) (buf[j] + blk * ISAL_SHA256_BLOCK_SIZE);
                                for (uint32_t i = 0; i < 16; i++)
                                        W[i][j] = __builtin_bswap32(src[i]);
                        }
                        sha256_rvv_compress(state, W, g);
                }

                for (uint32_t j = 0; j < g; j++) {
                        ISAL_SHA256_JOB *job = jobs[base + j];
                        for (uint32_t k = 0; k < 8; k++)
                                job->result_digest[k] = state[k][j];
                        job->buffer += len * ISAL_SHA256_BLOCK_SIZE;
                        job->len -= len;
                }
        }
}

#else /* !HAVE_RVV */

/* ISO C requires at least one declaration in a translation unit. */
typedef int sha256_rvv_x8_dummy_t;

#endif /* HAVE_RVV */
