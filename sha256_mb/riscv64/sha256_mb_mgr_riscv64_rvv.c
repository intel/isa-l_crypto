/**********************************************************************
  Copyright(c) 2026 Arm Corporation All rights reserved.

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions
  are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in
      the documentation and/or other materials provided with the
      distribution.
    * Neither the name of Arm Corporation nor the names of its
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
 * Multi-buffer job manager for the RISC-V RVV SHA256 implementation.
 * Mirrors md5_mb/aarch64/md5_mb_mgr_aarch64_asimd.c: jobs are queued
 * into lanes; when all lanes hold data the RVV kernel compresses the
 * minimum number of pending blocks across the lanes.
 */

#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include "sha256_mb_internal.h"

#if HAVE_RVV


#define SHA256_RVV_MGR_LANES 8

void sha256_mb_rvv_x8(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t len);
void sha256_mb_x1_vsha2(ISAL_SHA256_JOB *job, uint32_t nblocks);
void sha256_mb_x2_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1, uint32_t nblocks);
void sha256_mb_x3_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1, ISAL_SHA256_JOB *job2,
                        uint32_t nblocks);
void sha256_mb_x4_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1, ISAL_SHA256_JOB *job2,
                        ISAL_SHA256_JOB *job3, uint32_t nblocks);

/* Compression of one batch, chosen once by the dispatcher so that the batch
 * loop holds no test of its own. A vsha2 stream fills a register by itself, so
 * these kernels do not lose width the way the lane-packed kernel does. They
 * only compress, so their wrappers advance the jobs here; the generic kernel
 * advances the jobs itself.
 *
 *   compress_1   a batch of exactly one stream
 *   compress_3   a batch of exactly three streams, or NULL
 *   compress_4   a batch of exactly four streams, or NULL
 *   compress_n   every other batch
 *
 * All start on the generic kernel and are set by sha256_mb_rvv_set_vsha2()
 * before any batch is compressed. */
static void compress_1_generic(ISAL_SHA256_JOB *job, uint32_t min_len);
static void compress_n_generic(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);
static void compress_1_vsha2(ISAL_SHA256_JOB *job, uint32_t min_len);
static void compress_n_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);
static void compress_3_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);
static void compress_4_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);

static void (*compress_1)(ISAL_SHA256_JOB *job, uint32_t min_len) = compress_1_generic;
static void (*compress_n)(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len) = compress_n_generic;
/* Set only in the "interleave" mode: batches of three and four streams then go
 * to the x3 and x4 kernels. When NULL, compress_n_vsha2 splits them into x2
 * and x1 calls instead. */
static void (*compress_3)(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);
static void (*compress_4)(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len);

/* Called by the dispatcher once it has asked the kernel whether Zvknhb and
 * Zvkb are present. With interleave, batches of three and four streams go to
 * the x3 and x4 kernels; without it they are split into x2 and x1 calls by
 * compress_n_vsha2(). Until the call, batches take the generic kernel. */
void
sha256_mb_rvv_set_vsha2(int enable, int interleave)
{
        compress_3 = NULL;
        compress_4 = NULL;
        if (!enable) {
                compress_1 = compress_1_generic;
                compress_n = compress_n_generic;
                return;
        }
        compress_1 = compress_1_vsha2;
        compress_n = compress_n_vsha2;
        if (interleave) {
                compress_3 = compress_3_vsha2;
                compress_4 = compress_4_vsha2;
        }
}

static void
compress_1_generic(ISAL_SHA256_JOB *job, uint32_t min_len)
{
        ISAL_SHA256_JOB *jobs[1] = { job };

        sha256_mb_rvv_x8(jobs, 1, min_len);
}

static void
compress_n_generic(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len)
{
        sha256_mb_rvv_x8(jobs, njobs, min_len);
}

/* Compress one batch of a stream with a vsha2 kernel and advance the job. */
static inline void
advance_job(ISAL_SHA256_JOB *job, uint32_t min_len)
{
        job->buffer += (uint64_t) min_len * ISAL_SHA256_BLOCK_SIZE;
        job->len -= min_len;
}

static void
compress_1_vsha2(ISAL_SHA256_JOB *job, uint32_t min_len)
{
        sha256_mb_x1_vsha2(job, min_len);
        advance_job(job, min_len);
}

static void
compress_3_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len)
{
        sha256_mb_x3_vsha2(jobs[0], jobs[1], jobs[2], min_len);
        advance_job(jobs[0], min_len);
        advance_job(jobs[1], min_len);
        advance_job(jobs[2], min_len);
}

static void
compress_4_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len)
{
        sha256_mb_x4_vsha2(jobs[0], jobs[1], jobs[2], jobs[3], min_len);
        advance_job(jobs[0], min_len);
        advance_job(jobs[1], min_len);
        advance_job(jobs[2], min_len);
        advance_job(jobs[3], min_len);
}

/* Every batch goes to a vsha2 kernel: they compress one stream per
 * dependency chain, and the chains interleave, so each stream costs ~312
 * cycles per block regardless of batch size. The lane-packed kernel shares
 * one chain across all its lanes and needs several instructions per round,
 * which measured several times slower per stream, so it is no longer used
 * once vsha2 is available. Batches larger than four are split into groups
 * of four (the widest vsha2 kernel), then a three, a pair and a single.
 * advance_job is applied per stream right after its group is compressed. */
static void
compress_n_vsha2(ISAL_SHA256_JOB **jobs, uint32_t njobs, uint32_t min_len)
{
        uint32_t n = 0;

        while (njobs - n >= 4) {
                sha256_mb_x4_vsha2(jobs[n], jobs[n + 1], jobs[n + 2], jobs[n + 3], min_len);
                advance_job(jobs[n], min_len);
                advance_job(jobs[n + 1], min_len);
                advance_job(jobs[n + 2], min_len);
                advance_job(jobs[n + 3], min_len);
                n += 4;
        }

        if (njobs - n == 3) {
                sha256_mb_x3_vsha2(jobs[n], jobs[n + 1], jobs[n + 2], min_len);
                advance_job(jobs[n], min_len);
                advance_job(jobs[n + 1], min_len);
                advance_job(jobs[n + 2], min_len);
        } else if (njobs - n == 2) {
                sha256_mb_x2_vsha2(jobs[n], jobs[n + 1], min_len);
                advance_job(jobs[n], min_len);
                advance_job(jobs[n + 1], min_len);
        } else if (njobs - n == 1) {
                sha256_mb_x1_vsha2(jobs[n], min_len);
                advance_job(jobs[n], min_len);
        }
}
#define LANE_IS_NOT_FINISHED(state, i)                                                               \
        ((state->lens[i] != 0) && state->ldata[i].job_in_lane != NULL)
#define LANE_IS_FINISHED(state, i)                                                                   \
        ((state->lens[i] == 0) && state->ldata[i].job_in_lane != NULL)
#define LANE_IS_FREE(state, i)                                                                       \
        ((state->lens[i] == 0) && state->ldata[i].job_in_lane == NULL)

void
sha256_mb_mgr_init_rvv(ISAL_SHA256_MB_JOB_MGR *state)
{
        unsigned int i;

        state->unused_lanes = 0;
        state->num_lanes_inuse = 0;
        for (i = 0; i < SHA256_RVV_MGR_LANES; i++) {
                state->unused_lanes <<= 8;
                state->unused_lanes |= SHA256_RVV_MGR_LANES - 1 - i;
                state->lens[i] = 0;
                state->ldata[i].job_in_lane = 0;
        }

        // lanes >= SHA256_RVV_MGR_LANES are invalid lanes
        for (; i < ISAL_SHA256_MAX_LANES; i++) {
                state->lens[i] = 0;
                state->ldata[i].job_in_lane = 0;
        }
}

static int
sha256_mb_mgr_do_jobs(ISAL_SHA256_MB_JOB_MGR *state)
{
        ISAL_SHA256_JOB *jobs[SHA256_RVV_MGR_LANES];
        uint32_t njobs = 0;
        uint32_t min_len = 0xffffffff;
        int i, first_done = -1;

        if (state->num_lanes_inuse == 0)
                return -1;

        for (i = 0; i < SHA256_RVV_MGR_LANES; i++) {
                if (LANE_IS_NOT_FINISHED(state, i)) {
                        jobs[njobs++] = state->ldata[i].job_in_lane;
                        if (state->lens[i] < min_len)
                                min_len = state->lens[i];
                }
        }

        if (njobs == 0 || min_len == 0)
                return -1;

        if (njobs == 1)
                compress_1(jobs[0], min_len);
        else
                compress_n(jobs, njobs, min_len);

        for (i = 0; i < SHA256_RVV_MGR_LANES; i++) {
                if (LANE_IS_NOT_FINISHED(state, i)) {
                        state->lens[i] -= min_len;
                        if (first_done < 0 && state->lens[i] == 0)
                                first_done = i;
                }
        }
        return first_done;
}

static ISAL_SHA256_JOB *
sha256_mb_mgr_free_lane(ISAL_SHA256_MB_JOB_MGR *state)
{
        int i;
        ISAL_SHA256_JOB *ret = NULL;

        for (i = 0; i < SHA256_RVV_MGR_LANES; i++) {
                if (LANE_IS_FINISHED(state, i)) {
                        state->unused_lanes <<= 8;
                        state->unused_lanes |= i;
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
sha256_mb_mgr_insert_job(ISAL_SHA256_MB_JOB_MGR *state, ISAL_SHA256_JOB *job)
{
        int lane_idx;

        lane_idx = state->unused_lanes & 0xff;
        assert(lane_idx < SHA256_RVV_MGR_LANES);
        state->lens[lane_idx] = job->len;
        state->ldata[lane_idx].job_in_lane = job;
        state->unused_lanes >>= 8;
        state->num_lanes_inuse++;
}

ISAL_SHA256_JOB *
sha256_mb_mgr_submit_rvv(ISAL_SHA256_MB_JOB_MGR *state, ISAL_SHA256_JOB *job)
{
        ISAL_SHA256_JOB *ret;

        // add job into lanes
        sha256_mb_mgr_insert_job(state, job);

        ret = sha256_mb_mgr_free_lane(state);
        if (ret != NULL)
                return ret;

        // wait until every lane holds data before running the kernel
        if (state->num_lanes_inuse < SHA256_RVV_MGR_LANES)
                return NULL;

        sha256_mb_mgr_do_jobs(state);

        return sha256_mb_mgr_free_lane(state);
}

ISAL_SHA256_JOB *
sha256_mb_mgr_flush_rvv(ISAL_SHA256_MB_JOB_MGR *state)
{
        ISAL_SHA256_JOB *ret;

        ret = sha256_mb_mgr_free_lane(state);
        if (ret)
                return ret;

        sha256_mb_mgr_do_jobs(state);

        return sha256_mb_mgr_free_lane(state);
}

#else /* !HAVE_RVV */

/* ISO C requires at least one declaration in a translation unit. */
typedef int sha256_rvv_disabled_dummy_t;

#endif /* HAVE_RVV */
