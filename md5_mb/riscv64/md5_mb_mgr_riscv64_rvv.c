/**********************************************************************
  Copyright(c) 2026 ZTE Corporation All rights reserved.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions
  are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in
      the documentation and/or other materials provided with the
      distribution.
    * Neither the name of the copyright holders nor the names of their
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
  "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
  LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
  A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
  OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
  SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
  LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
  DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
  THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
  (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
  OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
**********************************************************************/

/*
 * Multi-buffer job manager for the RISC-V RVV MD5 implementation.
 * Mirrors md5_mb/aarch64/md5_mb_mgr_aarch64_asimd.c: jobs are queued
 * into lanes; when all lanes hold data the RVV kernel compresses the
 * minimum number of pending blocks across the lanes.
 */

#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#if defined(__has_include)
#if __has_include(<asm/hwprobe.h>)
#include <asm/hwprobe.h>
#endif
#endif
#include "md5_mb_internal.h"

/* Same guard rationale as md5_ctx_riscv64_rvv.c. */
#if HAVE_RVV

#define MD5_RVV_MGR_LANES 32

void
md5_mb_rvv_x32(ISAL_MD5_JOB **jobs, uint32_t njobs, uint32_t len);

/* Weak reference: NULL unless the Zvbb variant was linked in, so no
 * compile-time define plumbing is needed to know which case we got. */
extern void
md5_mb_rvv_x32_zvbb(ISAL_MD5_JOB **jobs, uint32_t njobs, uint32_t len) __attribute__((weak));

/*
 * Zvbb/Zvkb runtime detection: both extensions provide the
 * single-instruction rotate (vrol) that the generic kernel emulates
 * with two shifts and an xor.  hwprobe is tried first, the ISA string
 * in /proc/cpuinfo second (covers kernels whose hwprobe predates the
 * ZVBB/ZVKB bits).
 */
#ifndef __NR_riscv_hwprobe
#define __NR_riscv_hwprobe 258
#endif
#define MD5_RVV_HWPROBE_KEY_IMA_EXT_0 4

/* Accept whichever rotate-extension bit the build-time uapi header
 * knows about; older headers may define neither, one, or both. */
#if defined(RISCV_HWPROBE_EXT_ZVBB) && defined(RISCV_HWPROBE_EXT_ZVKB)
#define MD5_RVV_HWPROBE_ZVROT (RISCV_HWPROBE_EXT_ZVBB | RISCV_HWPROBE_EXT_ZVKB)
#elif defined(RISCV_HWPROBE_EXT_ZVBB)
#define MD5_RVV_HWPROBE_ZVROT (RISCV_HWPROBE_EXT_ZVBB)
#elif defined(RISCV_HWPROBE_EXT_ZVKB)
#define MD5_RVV_HWPROBE_ZVROT (RISCV_HWPROBE_EXT_ZVKB)
#endif

static int
md5_rvv_zvbb_hwprobe(void)
{
#ifdef MD5_RVV_HWPROBE_ZVROT
        struct {
                long key;
                unsigned long value;
        } pair = { MD5_RVV_HWPROBE_KEY_IMA_EXT_0, 0 };
        long ret = syscall(__NR_riscv_hwprobe, &pair, 1, 0, NULL, 0);

        if (ret != 0)
                return -1; /* hwprobe syscall not available */
        return (pair.value & MD5_RVV_HWPROBE_ZVROT) ? 1 : 0;
#else
        return -1; /* no kernel uapi header at build time */
#endif
}

/* Match tok in buf as a standalone ISA-string token: bounded by '_' on
 * both sides (or the buffer edges / end of line), so "zvbb" matches
 * itself but not a longer extension name containing it. */
static int
md5_rvv_cpuinfo_has_token(const char *buf, const char *tok)
{
        const size_t len = strlen(tok);
        const char *p;

        for (p = strstr(buf, tok); p != NULL; p = strstr(p + 1, tok)) {
                if ((p == buf || p[-1] == '_') &&
                    (p[len] == '_' || p[len] == '\0' || p[len] == '\n' || p[len] == ' '))
                        return 1;
        }
        return 0;
}

static int
md5_rvv_zvbb_cpuinfo(void)
{
        char buf[4096];
        int fd;
        ssize_t n = -1;

        fd = open("/proc/cpuinfo", O_RDONLY);
        if (fd >= 0) {
                n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
        }
        if (n <= 0)
                return 0;
        buf[n] = '\0';

        /* The ISA string is the only cpuinfo line carrying extension
         * names, but its field layout differs across kernels
         * ("isa\t\t:" vs "isa        :"), so scan the whole buffer for
         * the rotate-extension tokens with boundaries on both sides. */
        return md5_rvv_cpuinfo_has_token(buf, "zvbb") || md5_rvv_cpuinfo_has_token(buf, "zvkb");
}

/*
 * Kernel pointer, resolved once on first use.  Concurrent resolution
 * is benign: every thread computes the same target.
 */
static void (*md5_rvv_kernel)(ISAL_MD5_JOB **jobs, uint32_t njobs, uint32_t len);

static void
md5_rvv_kernel_select(void)
{
        int zvbb = 0;

        /* The weak reference is non-NULL only when the Zvbb variant was
         * actually linked in (assembler support detected at build time). */
        if (md5_mb_rvv_x32_zvbb != NULL) {
                zvbb = md5_rvv_zvbb_hwprobe();

                /* A zero from hwprobe is ambiguous: the running kernel
                 * may simply predate the ZVBB bit, so confirm with the
                 * ISA string. */
                if (zvbb <= 0)
                        zvbb = md5_rvv_zvbb_cpuinfo();
        }

        md5_rvv_kernel = zvbb ? md5_mb_rvv_x32_zvbb : md5_mb_rvv_x32;
}

/*
 * Scalar fallback for the few-stream case.  A vector block costs
 * roughly the same regardless of how many lanes are active (measured
 * on SpacemiT X60: ~1.2us per block at 2 lanes, ~1.6us at 32, versus
 * ~0.18us for a scalar block), so with only a handful of streams the
 * vector kernel pays the full m4-wide step chain plus the W staging
 * and digest parking to process very little data.  The break-even
 * against n scalar blocks sits around seven active streams on that
 * core; at seven streams measured scalar throughput still stays ahead
 * (~375 vs ~361 MB/s aggregate), so the threshold includes it.
 */
#define MD5_RVV_SCALAR_MAX_JOBS 7

static inline uint32_t
md5_rvv_rol32(uint32_t x, unsigned int r)
{
        return (x << r) | (x >> (32 - r));
}

/* MD5 auxiliary functions, mirroring the vector kernel's F1..F4. */
#define MD5_RVV_SF1(b, c, d) ((d) ^ ((b) & ((c) ^ (d))))
#define MD5_RVV_SF2(b, c, d) ((c) ^ ((d) & ((b) ^ (c))))
#define MD5_RVV_SF3(b, c, d) ((b) ^ (c) ^ (d))
#define MD5_RVV_SF4(b, c, d) ((c) ^ ((b) | ~(d)))

/* v_a = v_b + rol32(v_a + F(v_b,v_c,v_d) + w + k, r) */
#define MD5_RVV_SSTEP(v_a, v_b, v_c, v_d, F, k, w, r)                                              \
        do {                                                                                       \
                (v_a) = (v_b) + md5_rvv_rol32((v_a) + F((v_b), (v_c), (v_d)) + (k) + (w), (r));    \
        } while (0)

#define MD5_RVV_T1(a, b, c, d, k, w, r) MD5_RVV_SSTEP(a, b, c, d, MD5_RVV_SF1, k, w, r)
#define MD5_RVV_T2(a, b, c, d, k, w, r) MD5_RVV_SSTEP(a, b, c, d, MD5_RVV_SF2, k, w, r)
#define MD5_RVV_T3(a, b, c, d, k, w, r) MD5_RVV_SSTEP(a, b, c, d, MD5_RVV_SF3, k, w, r)
#define MD5_RVV_T4(a, b, c, d, k, w, r) MD5_RVV_SSTEP(a, b, c, d, MD5_RVV_SF4, k, w, r)

static void
md5_mb_rvv_scalar(ISAL_MD5_JOB **jobs, uint32_t njobs, uint32_t len)
{
        for (uint32_t j = 0; j < njobs; j++) {
                ISAL_MD5_JOB *job = jobs[j];
                uint32_t a = job->result_digest[0];
                uint32_t b = job->result_digest[1];
                uint32_t c = job->result_digest[2];
                uint32_t d = job->result_digest[3];

                for (uint32_t blk = 0; blk < len; blk++) {
                        const uint32_t *w =
                                (const uint32_t *) (job->buffer + blk * ISAL_MD5_BLOCK_SIZE);
                        uint32_t aa = a, bb = b, cc = c, dd = d;

                        /* Round 1 */
                        MD5_RVV_T1(aa, bb, cc, dd, 0xd76aa478, w[0], 7);
                        MD5_RVV_T1(dd, aa, bb, cc, 0xe8c7b756, w[1], 12);
                        MD5_RVV_T1(cc, dd, aa, bb, 0x242070db, w[2], 17);
                        MD5_RVV_T1(bb, cc, dd, aa, 0xc1bdceee, w[3], 22);
                        MD5_RVV_T1(aa, bb, cc, dd, 0xf57c0faf, w[4], 7);
                        MD5_RVV_T1(dd, aa, bb, cc, 0x4787c62a, w[5], 12);
                        MD5_RVV_T1(cc, dd, aa, bb, 0xa8304613, w[6], 17);
                        MD5_RVV_T1(bb, cc, dd, aa, 0xfd469501, w[7], 22);
                        MD5_RVV_T1(aa, bb, cc, dd, 0x698098d8, w[8], 7);
                        MD5_RVV_T1(dd, aa, bb, cc, 0x8b44f7af, w[9], 12);
                        MD5_RVV_T1(cc, dd, aa, bb, 0xffff5bb1, w[10], 17);
                        MD5_RVV_T1(bb, cc, dd, aa, 0x895cd7be, w[11], 22);
                        MD5_RVV_T1(aa, bb, cc, dd, 0x6b901122, w[12], 7);
                        MD5_RVV_T1(dd, aa, bb, cc, 0xfd987193, w[13], 12);
                        MD5_RVV_T1(cc, dd, aa, bb, 0xa679438e, w[14], 17);
                        MD5_RVV_T1(bb, cc, dd, aa, 0x49b40821, w[15], 22);

                        /* Round 2 */
                        MD5_RVV_T2(aa, bb, cc, dd, 0xf61e2562, w[1], 5);
                        MD5_RVV_T2(dd, aa, bb, cc, 0xc040b340, w[6], 9);
                        MD5_RVV_T2(cc, dd, aa, bb, 0x265e5a51, w[11], 14);
                        MD5_RVV_T2(bb, cc, dd, aa, 0xe9b6c7aa, w[0], 20);
                        MD5_RVV_T2(aa, bb, cc, dd, 0xd62f105d, w[5], 5);
                        MD5_RVV_T2(dd, aa, bb, cc, 0x02441453, w[10], 9);
                        MD5_RVV_T2(cc, dd, aa, bb, 0xd8a1e681, w[15], 14);
                        MD5_RVV_T2(bb, cc, dd, aa, 0xe7d3fbc8, w[4], 20);
                        MD5_RVV_T2(aa, bb, cc, dd, 0x21e1cde6, w[9], 5);
                        MD5_RVV_T2(dd, aa, bb, cc, 0xc33707d6, w[14], 9);
                        MD5_RVV_T2(cc, dd, aa, bb, 0xf4d50d87, w[3], 14);
                        MD5_RVV_T2(bb, cc, dd, aa, 0x455a14ed, w[8], 20);
                        MD5_RVV_T2(aa, bb, cc, dd, 0xa9e3e905, w[13], 5);
                        MD5_RVV_T2(dd, aa, bb, cc, 0xfcefa3f8, w[2], 9);
                        MD5_RVV_T2(cc, dd, aa, bb, 0x676f02d9, w[7], 14);
                        MD5_RVV_T2(bb, cc, dd, aa, 0x8d2a4c8a, w[12], 20);

                        /* Round 3 */
                        MD5_RVV_T3(aa, bb, cc, dd, 0xfffa3942, w[5], 4);
                        MD5_RVV_T3(dd, aa, bb, cc, 0x8771f681, w[8], 11);
                        MD5_RVV_T3(cc, dd, aa, bb, 0x6d9d6122, w[11], 16);
                        MD5_RVV_T3(bb, cc, dd, aa, 0xfde5380c, w[14], 23);
                        MD5_RVV_T3(aa, bb, cc, dd, 0xa4beea44, w[1], 4);
                        MD5_RVV_T3(dd, aa, bb, cc, 0x4bdecfa9, w[4], 11);
                        MD5_RVV_T3(cc, dd, aa, bb, 0xf6bb4b60, w[7], 16);
                        MD5_RVV_T3(bb, cc, dd, aa, 0xbebfbc70, w[10], 23);
                        MD5_RVV_T3(aa, bb, cc, dd, 0x289b7ec6, w[13], 4);
                        MD5_RVV_T3(dd, aa, bb, cc, 0xeaa127fa, w[0], 11);
                        MD5_RVV_T3(cc, dd, aa, bb, 0xd4ef3085, w[3], 16);
                        MD5_RVV_T3(bb, cc, dd, aa, 0x04881d05, w[6], 23);
                        MD5_RVV_T3(aa, bb, cc, dd, 0xd9d4d039, w[9], 4);
                        MD5_RVV_T3(dd, aa, bb, cc, 0xe6db99e5, w[12], 11);
                        MD5_RVV_T3(cc, dd, aa, bb, 0x1fa27cf8, w[15], 16);
                        MD5_RVV_T3(bb, cc, dd, aa, 0xc4ac5665, w[2], 23);

                        /* Round 4 */
                        MD5_RVV_T4(aa, bb, cc, dd, 0xf4292244, w[0], 6);
                        MD5_RVV_T4(dd, aa, bb, cc, 0x432aff97, w[7], 10);
                        MD5_RVV_T4(cc, dd, aa, bb, 0xab9423a7, w[14], 15);
                        MD5_RVV_T4(bb, cc, dd, aa, 0xfc93a039, w[5], 21);
                        MD5_RVV_T4(aa, bb, cc, dd, 0x655b59c3, w[12], 6);
                        MD5_RVV_T4(dd, aa, bb, cc, 0x8f0ccc92, w[3], 10);
                        MD5_RVV_T4(cc, dd, aa, bb, 0xffeff47d, w[10], 15);
                        MD5_RVV_T4(bb, cc, dd, aa, 0x85845dd1, w[1], 21);
                        MD5_RVV_T4(aa, bb, cc, dd, 0x6fa87e4f, w[8], 6);
                        MD5_RVV_T4(dd, aa, bb, cc, 0xfe2ce6e0, w[15], 10);
                        MD5_RVV_T4(cc, dd, aa, bb, 0xa3014314, w[6], 15);
                        MD5_RVV_T4(bb, cc, dd, aa, 0x4e0811a1, w[13], 21);
                        MD5_RVV_T4(aa, bb, cc, dd, 0xf7537e82, w[4], 6);
                        MD5_RVV_T4(dd, aa, bb, cc, 0xbd3af235, w[11], 10);
                        MD5_RVV_T4(cc, dd, aa, bb, 0x2ad7d2bb, w[2], 15);
                        MD5_RVV_T4(bb, cc, dd, aa, 0xeb86d391, w[9], 21);

                        a += aa;
                        b += bb;
                        c += cc;
                        d += dd;
                }

                job->result_digest[0] = a;
                job->result_digest[1] = b;
                job->result_digest[2] = c;
                job->result_digest[3] = d;
                job->buffer += len * ISAL_MD5_BLOCK_SIZE;
                job->len -= len;
        }
}

#define LANE_IS_NOT_FINISHED(state, i)                                                             \
        ((state->lens[i] != 0) && state->ldata[i].job_in_lane != NULL)
#define LANE_IS_FINISHED(state, i) ((state->lens[i] == 0) && state->ldata[i].job_in_lane != NULL)
#define LANE_IS_FREE(state, i)     ((state->lens[i] == 0) && state->ldata[i].job_in_lane == NULL)

void
md5_mb_mgr_init_rvv(ISAL_MD5_MB_JOB_MGR *state)
{
        unsigned int i;

        state->unused_lanes[0] = 0;
        state->unused_lanes[1] = 0;
        state->unused_lanes[2] = 0;
        state->unused_lanes[3] = 0;
        state->num_lanes_inuse = 0;
        for (i = 0; i < MD5_RVV_MGR_LANES; i++) {
                /* 256-bit lane stack across unused_lanes[3..0]: the top
                 * byte lives in unused_lanes[0], so pops stay in [0]. */
                state->unused_lanes[3] =
                        (state->unused_lanes[3] << 8) | (state->unused_lanes[2] >> 56);
                state->unused_lanes[2] =
                        (state->unused_lanes[2] << 8) | (state->unused_lanes[1] >> 56);
                state->unused_lanes[1] =
                        (state->unused_lanes[1] << 8) | (state->unused_lanes[0] >> 56);
                state->unused_lanes[0] <<= 8;
                state->unused_lanes[0] |= MD5_RVV_MGR_LANES - 1 - i;
                state->lens[i] = 0;
                state->ldata[i].job_in_lane = 0;
        }

        // lanes >= MD5_RVV_MGR_LANES are invalid lanes
        for (; i < ISAL_MD5_MAX_LANES; i++) {
                state->lens[i] = 0;
                state->ldata[i].job_in_lane = 0;
        }
}

static int
md5_mb_mgr_do_jobs(ISAL_MD5_MB_JOB_MGR *state)
{
        ISAL_MD5_JOB *jobs[MD5_RVV_MGR_LANES];
        uint32_t njobs = 0;
        uint32_t min_len = 0xffffffff;
        int i, first_done = -1;

        if (state->num_lanes_inuse == 0)
                return -1;

        for (i = 0; i < MD5_RVV_MGR_LANES; i++) {
                if (LANE_IS_NOT_FINISHED(state, i)) {
                        jobs[njobs++] = state->ldata[i].job_in_lane;
                        if (state->lens[i] < min_len)
                                min_len = state->lens[i];
                }
        }

        if (njobs == 0 || min_len == 0)
                return -1;

        /* Few-stream case: see MD5_RVV_SCALAR_MAX_JOBS above. */
        if (njobs <= MD5_RVV_SCALAR_MAX_JOBS) {
                md5_mb_rvv_scalar(jobs, njobs, min_len);
        } else {
                if (md5_rvv_kernel == NULL)
                        md5_rvv_kernel_select();

                md5_rvv_kernel(jobs, njobs, min_len);
        }

        for (i = 0; i < MD5_RVV_MGR_LANES; i++) {
                if (LANE_IS_NOT_FINISHED(state, i)) {
                        state->lens[i] -= min_len;
                        if (first_done < 0 && state->lens[i] == 0)
                                first_done = i;
                }
        }
        return first_done;
}

static ISAL_MD5_JOB *
md5_mb_mgr_free_lane(ISAL_MD5_MB_JOB_MGR *state)
{
        int i;
        ISAL_MD5_JOB *ret = NULL;

        for (i = 0; i < MD5_RVV_MGR_LANES; i++) {
                if (LANE_IS_FINISHED(state, i)) {
                        state->unused_lanes[3] =
                                (state->unused_lanes[3] << 8) | (state->unused_lanes[2] >> 56);
                        state->unused_lanes[2] =
                                (state->unused_lanes[2] << 8) | (state->unused_lanes[1] >> 56);
                        state->unused_lanes[1] =
                                (state->unused_lanes[1] << 8) | (state->unused_lanes[0] >> 56);
                        state->unused_lanes[0] = (state->unused_lanes[0] << 8) | i;
                        state->num_lanes_inuse--;
                        ret = state->ldata[i].job_in_lane;
                        ret->status = ISAL_STS_COMPLETED;
                        state->ldata[i].job_in_lane = NULL;
                        break;
                }
        }
        return ret;
}

static void
md5_mb_mgr_insert_job(ISAL_MD5_MB_JOB_MGR *state, ISAL_MD5_JOB *job)
{
        int lane_idx;

        lane_idx = state->unused_lanes[0] & 0xff;
        assert(lane_idx < MD5_RVV_MGR_LANES);
        state->lens[lane_idx] = job->len;
        state->ldata[lane_idx].job_in_lane = job;
        /* Pop = shift the whole 256-bit stack right by one byte, so
         * entries flow byte-wise across the words.  A word-granular
         * "refill when the low word reads zero" cannot distinguish an
         * exhausted low word from a pending lane-0 byte and would drop
         * that entry. */
        state->unused_lanes[0] = (state->unused_lanes[0] >> 8) | (state->unused_lanes[1] << 56);
        state->unused_lanes[1] = (state->unused_lanes[1] >> 8) | (state->unused_lanes[2] << 56);
        state->unused_lanes[2] = (state->unused_lanes[2] >> 8) | (state->unused_lanes[3] << 56);
        state->unused_lanes[3] >>= 8;
        state->num_lanes_inuse++;
}

ISAL_MD5_JOB *
md5_mb_mgr_submit_rvv(ISAL_MD5_MB_JOB_MGR *state, ISAL_MD5_JOB *job)
{
        ISAL_MD5_JOB *ret;

        // add job into lanes
        md5_mb_mgr_insert_job(state, job);

        ret = md5_mb_mgr_free_lane(state);
        if (ret != NULL)
                return ret;

        // wait until every lane holds data before running the kernel
        if (state->num_lanes_inuse < MD5_RVV_MGR_LANES)
                return NULL;

        md5_mb_mgr_do_jobs(state);

        return md5_mb_mgr_free_lane(state);
}

ISAL_MD5_JOB *
md5_mb_mgr_flush_rvv(ISAL_MD5_MB_JOB_MGR *state)
{
        ISAL_MD5_JOB *ret;

        ret = md5_mb_mgr_free_lane(state);
        if (ret)
                return ret;

        md5_mb_mgr_do_jobs(state);

        return md5_mb_mgr_free_lane(state);
}

#else /* !HAVE_RVV */

/* ISO C requires at least one declaration in a translation unit. */
typedef int md5_rvv_disabled_dummy_t;

#endif /* HAVE_RVV */
