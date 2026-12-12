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
 * MD5 multi-buffer RVV compression kernel (hand-written assembly).
 *
 * Assembly keeps the fast path buildable with any
 * compiler: vector instructions emitted under ".option arch, +v" only
 * need an assembler (binutils >= 2.38) -- exactly what the HAVE_RVV
 * build probe tests -- while the intrinsics API requires GCC >= 14 /
 * Clang >= 17.
 *
 * Design:
 *  - Up to 32 independent MD5 streams, one vector register group
 *    (LMUL=4, SEW=32) per state word; the vector length is selected
 *    dynamically so the same code scales from VLEN=128 (16 lanes) to
 *    VLEN >= 256 (32 lanes).
 *  - The running digest stays in vector registers across all blocks of
 *    a group; only the message words are re-gathered per block.
 *  - Message words live in a stream-major W[lane][word] layout, so
 *    gathering one block is a 64-byte copy per stream and the
 *    compression reads the word it needs with a strided (64-byte)
 *    load instead of keeping all 16 words in registers.
 *  - The gather is double-buffered: block n+1 is copied while block n
 *    is compressed.
 *
 * Register conventions:
 *   s1 = jobs, s2 = njobs, s3 = len (blocks), s4 = base lane,
 *   s5 = g (lanes of the current group = active vl),
 *   s6 = blk, s7 = W base of the block being compressed
 *   v8/v12/v16/v20 = digest a/b/c/d (e32, m4 groups)
 *   v4  = strided W word / rotate scratch, v24 = F() scratch,
 *   v28 = step accumulator
 *   Inside MD5_COMPRESS: t0 = round constant, t1 = W word address,
 *   t2 = W row stride (64); t3..t6 = left rotate amounts of the
 *   current round, a0..a3 = the matching right amounts (32 - r).
 *   RVV arithmetic has no immediate operands, so the four shift pairs
 *   of each round are preloaded into these registers.
 *
 * Stack frame (sp 16-byte aligned, every data area 64-byte aligned so
 * each state row / W lane sits in one cache line):
 *    0    ra, s1..s7                     64 B
 *   64    buf[32]   const uint8_t *       256 B
 *  320    state[4][32]  (row k @ +k*128)  512 B
 *  832    keep[4][32]   (row k @ +k*128)  512 B
 * 1344    W[2][32][16]  (buf i @ +i*2048, lane j @ +j*64)  4096 B
 * 5440    total (does not fit addi's 12-bit immediate: use li/sub)
 */

/* Fallback for build paths that do not pass -DHAVE_RVV to the
 * assembler (e.g. plain "make -f Makefile.unx"): assemble to an empty
 * object, the dispatcher then resolves the base implementation. */
#ifndef HAVE_RVV
#define HAVE_RVV 0
#endif

#if HAVE_RVV

#ifdef MD5_RVV_ZVBB_VARIANT
#define MD5_RVV_ENTRY md5_mb_rvv_x32_zvbb
#else
#define MD5_RVV_ENTRY md5_mb_rvv_x32
#endif

/* ISAL_MD5_JOB field offsets, see include/isa-l_crypto/md5_mb.h:
 *   uint8_t *buffer             @ 0
 *   uint32_t len (in blocks)    @ 8
 *   uint32_t result_digest[4]   @ 64 (member is 64-byte aligned) */
#define JOB_BUFFER 0
#define JOB_LEN    8
#define JOB_DIGEST 64

#define MD5_RVV_BLOCK_SIZE 64
#define MD5_RVV_MAX_LANES  32

#define FRAME    5440
#define SAVE_RA  0
#define SAVE_S1  8
#define SAVE_S2  16
#define SAVE_S3  24
#define SAVE_S4  32
#define SAVE_S5  40
#define SAVE_S6  48
#define SAVE_S7  56
#define BUFS     64
#define STATE    320
#define KEEP     832
#define WBUF     1344

    .text
    .p2align 4
    .option push
    .option arch, +v
#ifdef MD5_RVV_ZVBB_VARIANT
    .option arch, +zvbb
#endif

/* rol32 of an e32/m4 register.  The shift amounts arrive in GPRs
 * (\sl = left amount, \sr = 32 - amount): Zvbb/Zvkb vrol in the
 * variant, the shift/xor identity otherwise. */
.macro MD5_ROL x, sl, sr
#ifdef MD5_RVV_ZVBB_VARIANT
    vrol.vx  \x, \x, \sl
#else
    vsrl.vx  v4, \x, \sr
    vsll.vx  \x, \x, \sl
    vxor.vv  \x, \x, v4
#endif
.endm

/* v_a = v_b + rol32(v_a + F(v_b, v_c, v_d) + k + W[.., wi], r).
 * The W word arrives through one strided load: base = &W[0][wi],
 * stride = 64 bytes (one W row).  \sl/\sr name the registers holding
 * the rotate amounts of the current round position. */
.macro MD5_STEP_F1 A, B, C, D, k, wi, sl, sr
    vxor.vv  v24, \C,  \D            /* c ^ d */
    vand.vv  v24, \B,  v24           /* b & (c ^ d) */
    vxor.vv  v24, \D,  v24           /* F1 = d ^ (b & (c ^ d)) */
    vadd.vv  v28, \A,  v24
    li       t0, \k
    vadd.vx  v28, v28, t0
    addi     t1, s7, (\wi) * 4
    vlse32.v v4,  (t1), t2
    vadd.vv  v28, v28, v4
    MD5_ROL  v28, \sl, \sr
    vadd.vv  \A,  v28, \B
.endm

.macro MD5_STEP_F2 A, B, C, D, k, wi, sl, sr
    vxor.vv  v24, \B,  \C            /* b ^ c */
    vand.vv  v24, \D,  v24           /* d & (b ^ c) */
    vxor.vv  v24, \C,  v24           /* F2 = c ^ (d & (b ^ c)) */
    vadd.vv  v28, \A,  v24
    li       t0, \k
    vadd.vx  v28, v28, t0
    addi     t1, s7, (\wi) * 4
    vlse32.v v4,  (t1), t2
    vadd.vv  v28, v28, v4
    MD5_ROL  v28, \sl, \sr
    vadd.vv  \A,  v28, \B
.endm

.macro MD5_STEP_F3 A, B, C, D, k, wi, sl, sr
    vxor.vv  v24, \C,  \D            /* c ^ d */
    vxor.vv  v24, \B,  v24           /* F3 = b ^ (c ^ d) */
    vadd.vv  v28, \A,  v24
    li       t0, \k
    vadd.vx  v28, v28, t0
    addi     t1, s7, (\wi) * 4
    vlse32.v v4,  (t1), t2
    vadd.vv  v28, v28, v4
    MD5_ROL  v28, \sl, \sr
    vadd.vv  \A,  v28, \B
.endm

.macro MD5_STEP_F4 A, B, C, D, k, wi, sl, sr
    vnot.v   v24, \D                 /* ~d */
    vor.vv   v24, \B,  v24           /* b | ~d */
    vxor.vv  v24, \C,  v24           /* F4 = c ^ (b | ~d) */
    vadd.vv  v28, \A,  v24
    li       t0, \k
    vadd.vx  v28, v28, t0
    addi     t1, s7, (\wi) * 4
    vlse32.v v4,  (t1), t2
    vadd.vv  v28, v28, v4
    MD5_ROL  v28, \sl, \sr
    vadd.vv  \A,  v28, \B
.endm

/* Copy one 64-byte block per stream j < \lanes from
 * buf[j] + \blk * 64 into \wbase + j * 64 (W[j][0..15]).
 * VLEN >= 128 always covers 16 e32 elements of an m4 group, so a
 * single vector copy per stream suffices.  Clobbers t3-t6, a1, v4 and
 * vl/vtype; \wbase is preserved -- the destination address is built in
 * a1: accumulating into the base register made the store walk past W
 * and into the caller's frame on lanes >= 2. */
.macro MD5_GATHER wbase, blk, lanes
    slli     t3, \blk, 6             /* byte offset of block \blk */
    vsetivli zero, 16, e32, m4, ta, ma
    li       t4, 0                   /* j = 0 */
.Lmd5_gather_loop\@:
    bgeu     t4, \lanes, .Lmd5_gather_done\@
    slli     t5, t4, 3
    add      t5, t5, sp
    ld       t5, BUFS(t5)            /* t5 = buf[j] */
    add      t5, t5, t3              /* src = buf[j] + blk * 64 */
    slli     t6, t4, 6
    add      a1, \wbase, t6          /* dst = W + j * 64 */
    vle32.v  v4, (t5)
    vse32.v  v4, (a1)
    addi     t4, t4, 1
    j        .Lmd5_gather_loop\@
.Lmd5_gather_done\@:
.endm

/* Compress one 64-byte block for g = s5 lanes.  v8/v12/v16/v20 carry
 * the running digest in and out; s7 = W base of this block.  The
 * incoming digest is parked in keep[]: keeping it in registers as well
 * would exhaust the register file.  Each round preloads its four
 * rotate pairs into t3..t6 / a0..a3. */
.macro MD5_COMPRESS
    vsetvli  zero, s5, e32, m4, ta, ma
    li       t2, 64                  /* W row stride */
    addi     t0, sp, KEEP+0
    vse32.v  v8,  (t0)               /* keep[0] = a */
    addi     t0, sp, KEEP+128
    vse32.v  v12, (t0)               /* keep[1] = b */
    addi     t0, sp, KEEP+256
    vse32.v  v16, (t0)               /* keep[2] = c */
    addi     t0, sp, KEEP+384
    vse32.v  v20, (t0)               /* keep[3] = d */

    /* Round 1: rotate amounts 7/12/17/22 */
    li       t3, 7
    li       t4, 12
    li       t5, 17
    li       t6, 22
    li       a0, 25
    li       a1, 20
    li       a2, 15
    li       a3, 10
    MD5_STEP_F1 v8,  v12, v16, v20, 0xd76aa478, 0,  t3, a0
    MD5_STEP_F1 v20, v8,  v12, v16, 0xe8c7b756, 1,  t4, a1
    MD5_STEP_F1 v16, v20, v8,  v12, 0x242070db, 2,  t5, a2
    MD5_STEP_F1 v12, v16, v20, v8,  0xc1bdceee, 3,  t6, a3
    MD5_STEP_F1 v8,  v12, v16, v20, 0xf57c0faf, 4,  t3, a0
    MD5_STEP_F1 v20, v8,  v12, v16, 0x4787c62a, 5,  t4, a1
    MD5_STEP_F1 v16, v20, v8,  v12, 0xa8304613, 6,  t5, a2
    MD5_STEP_F1 v12, v16, v20, v8,  0xfd469501, 7,  t6, a3
    MD5_STEP_F1 v8,  v12, v16, v20, 0x698098d8, 8,  t3, a0
    MD5_STEP_F1 v20, v8,  v12, v16, 0x8b44f7af, 9,  t4, a1
    MD5_STEP_F1 v16, v20, v8,  v12, 0xffff5bb1, 10, t5, a2
    MD5_STEP_F1 v12, v16, v20, v8,  0x895cd7be, 11, t6, a3
    MD5_STEP_F1 v8,  v12, v16, v20, 0x6b901122, 12, t3, a0
    MD5_STEP_F1 v20, v8,  v12, v16, 0xfd987193, 13, t4, a1
    MD5_STEP_F1 v16, v20, v8,  v12, 0xa679438e, 14, t5, a2
    MD5_STEP_F1 v12, v16, v20, v8,  0x49b40821, 15, t6, a3

    /* Round 2: rotate amounts 5/9/14/20 */
    li       t3, 5
    li       t4, 9
    li       t5, 14
    li       t6, 20
    li       a0, 27
    li       a1, 23
    li       a2, 18
    li       a3, 12
    MD5_STEP_F2 v8,  v12, v16, v20, 0xf61e2562, 1,  t3, a0
    MD5_STEP_F2 v20, v8,  v12, v16, 0xc040b340, 6,  t4, a1
    MD5_STEP_F2 v16, v20, v8,  v12, 0x265e5a51, 11, t5, a2
    MD5_STEP_F2 v12, v16, v20, v8,  0xe9b6c7aa, 0,  t6, a3
    MD5_STEP_F2 v8,  v12, v16, v20, 0xd62f105d, 5,  t3, a0
    MD5_STEP_F2 v20, v8,  v12, v16, 0x02441453, 10, t4, a1
    MD5_STEP_F2 v16, v20, v8,  v12, 0xd8a1e681, 15, t5, a2
    MD5_STEP_F2 v12, v16, v20, v8,  0xe7d3fbc8, 4,  t6, a3
    MD5_STEP_F2 v8,  v12, v16, v20, 0x21e1cde6, 9,  t3, a0
    MD5_STEP_F2 v20, v8,  v12, v16, 0xc33707d6, 14, t4, a1
    MD5_STEP_F2 v16, v20, v8,  v12, 0xf4d50d87, 3,  t5, a2
    MD5_STEP_F2 v12, v16, v20, v8,  0x455a14ed, 8,  t6, a3
    MD5_STEP_F2 v8,  v12, v16, v20, 0xa9e3e905, 13, t3, a0
    MD5_STEP_F2 v20, v8,  v12, v16, 0xfcefa3f8, 2,  t4, a1
    MD5_STEP_F2 v16, v20, v8,  v12, 0x676f02d9, 7,  t5, a2
    MD5_STEP_F2 v12, v16, v20, v8,  0x8d2a4c8a, 12, t6, a3

    /* Round 3: rotate amounts 4/11/16/23 */
    li       t3, 4
    li       t4, 11
    li       t5, 16
    li       t6, 23
    li       a0, 28
    li       a1, 21
    li       a2, 16
    li       a3, 9
    MD5_STEP_F3 v8,  v12, v16, v20, 0xfffa3942, 5,  t3, a0
    MD5_STEP_F3 v20, v8,  v12, v16, 0x8771f681, 8,  t4, a1
    MD5_STEP_F3 v16, v20, v8,  v12, 0x6d9d6122, 11, t5, a2
    MD5_STEP_F3 v12, v16, v20, v8,  0xfde5380c, 14, t6, a3
    MD5_STEP_F3 v8,  v12, v16, v20, 0xa4beea44, 1,  t3, a0
    MD5_STEP_F3 v20, v8,  v12, v16, 0x4bdecfa9, 4,  t4, a1
    MD5_STEP_F3 v16, v20, v8,  v12, 0xf6bb4b60, 7,  t5, a2
    MD5_STEP_F3 v12, v16, v20, v8,  0xbebfbc70, 10, t6, a3
    MD5_STEP_F3 v8,  v12, v16, v20, 0x289b7ec6, 13, t3, a0
    MD5_STEP_F3 v20, v8,  v12, v16, 0xeaa127fa, 0,  t4, a1
    MD5_STEP_F3 v16, v20, v8,  v12, 0xd4ef3085, 3,  t5, a2
    MD5_STEP_F3 v12, v16, v20, v8,  0x04881d05, 6,  t6, a3
    MD5_STEP_F3 v8,  v12, v16, v20, 0xd9d4d039, 9,  t3, a0
    MD5_STEP_F3 v20, v8,  v12, v16, 0xe6db99e5, 12, t4, a1
    MD5_STEP_F3 v16, v20, v8,  v12, 0x1fa27cf8, 15, t5, a2
    MD5_STEP_F3 v12, v16, v20, v8,  0xc4ac5665, 2,  t6, a3

    /* Round 4: rotate amounts 6/10/15/21 */
    li       t3, 6
    li       t4, 10
    li       t5, 15
    li       t6, 21
    li       a0, 26
    li       a1, 22
    li       a2, 17
    li       a3, 11
    MD5_STEP_F4 v8,  v12, v16, v20, 0xf4292244, 0,  t3, a0
    MD5_STEP_F4 v20, v8,  v12, v16, 0x432aff97, 7,  t4, a1
    MD5_STEP_F4 v16, v20, v8,  v12, 0xab9423a7, 14, t5, a2
    MD5_STEP_F4 v12, v16, v20, v8,  0xfc93a039, 5,  t6, a3
    MD5_STEP_F4 v8,  v12, v16, v20, 0x655b59c3, 12, t3, a0
    MD5_STEP_F4 v20, v8,  v12, v16, 0x8f0ccc92, 3,  t4, a1
    MD5_STEP_F4 v16, v20, v8,  v12, 0xffeff47d, 10, t5, a2
    MD5_STEP_F4 v12, v16, v20, v8,  0x85845dd1, 1,  t6, a3
    MD5_STEP_F4 v8,  v12, v16, v20, 0x6fa87e4f, 8,  t3, a0
    MD5_STEP_F4 v20, v8,  v12, v16, 0xfe2ce6e0, 15, t4, a1
    MD5_STEP_F4 v16, v20, v8,  v12, 0xa3014314, 6,  t5, a2
    MD5_STEP_F4 v12, v16, v20, v8,  0x4e0811a1, 13, t6, a3
    MD5_STEP_F4 v8,  v12, v16, v20, 0xf7537e82, 4,  t3, a0
    MD5_STEP_F4 v20, v8,  v12, v16, 0xbd3af235, 11, t4, a1
    MD5_STEP_F4 v16, v20, v8,  v12, 0x2ad7d2bb, 2,  t5, a2
    MD5_STEP_F4 v12, v16, v20, v8,  0xeb86d391, 9,  t6, a3

    /* Davies-Meyer feedforward: x = keep_x + x */
    addi     t0, sp, KEEP+0
    vle32.v  v4,  (t0)
    vadd.vv  v8,  v8,  v4
    addi     t0, sp, KEEP+128
    vle32.v  v4,  (t0)
    vadd.vv  v12, v12, v4
    addi     t0, sp, KEEP+256
    vle32.v  v4,  (t0)
    vadd.vv  v16, v16, v4
    addi     t0, sp, KEEP+384
    vle32.v  v4,  (t0)
    vadd.vv  v20, v20, v4
.endm

/**
 * @brief Compress len 64-byte blocks from each of njobs independent
 *        MD5 streams (assembly implementation).
 *
 * @param a0 jobs  Array of njobs job pointers; on return each job has
 *                its buffer advanced by len blocks, len reduced by len
 *                and its result_digest updated.
 * @param a1 njobs Number of active streams (1..32; narrower VLENs
 *                handle fewer).
 * @param a2 len   Number of 64-byte blocks to compress on every stream.
 */
    .globl  MD5_RVV_ENTRY
    .type   MD5_RVV_ENTRY, @function
MD5_RVV_ENTRY:
    li      t0, FRAME                /* frame > 2047: cannot addi sp */
    sub     sp, sp, t0
    sd      ra,  SAVE_RA(sp)
    sd      s1,  SAVE_S1(sp)
    sd      s2,  SAVE_S2(sp)
    sd      s3,  SAVE_S3(sp)
    sd      s4,  SAVE_S4(sp)
    sd      s5,  SAVE_S5(sp)
    sd      s6,  SAVE_S6(sp)
    sd      s7,  SAVE_S7(sp)

    mv      s1, a0                   /* jobs */
    mv      s2, a1                   /* njobs */
    mv      s3, a2                   /* len (blocks) */
    li      s4, 0                    /* base = 0 */

.Lmd5_group_loop:
    bgeu    s4, s2, .Lmd5_done
    /* g = min(njobs - base, MD5_RVV_MAX_LANES, VLMAX); also arms
     * vtype (e32, m4) for the vector loads below.  The explicit clamp
     * to 32 keeps g within the state/W buffers on VLEN >= 512 cores
     * where VLMAX of an e32/m4 group exceeds 32. */
    sub     t0, s2, s4
    li      t1, MD5_RVV_MAX_LANES
    bltu    t0, t1, .Lmd5_g_ready
    mv      t0, t1
.Lmd5_g_ready:
    vsetvli s5, t0, e32, m4, ta, ma  /* s5 = g */

    /* state[k][j] = job->result_digest[k]; buf[j] = job->buffer */
    slli    t1, s4, 3
    add     t1, t1, s1               /* &jobs[base] */
    li      t3, 0                    /* j = 0 */
.Lmd5_load_loop:
    bgeu    t3, s5, .Lmd5_load_done
    slli    t2, t3, 3
    add     t2, t2, t1
    ld      t2, 0(t2)                /* job = jobs[base + j] */
    slli    t4, t3, 3
    add     t4, t4, sp
    ld      a0, JOB_BUFFER(t2)
    sd      a0, BUFS(t4)             /* buf[j] */
    slli    t4, t3, 2
    add     t4, t4, sp
    addi    t4, t4, STATE            /* &state[0][j] */
    lw      a0, JOB_DIGEST+0(t2)
    sw      a0, 0(t4)
    lw      a0, JOB_DIGEST+4(t2)
    sw      a0, 128(t4)
    lw      a0, JOB_DIGEST+8(t2)
    sw      a0, 256(t4)
    lw      a0, JOB_DIGEST+12(t2)
    sw      a0, 384(t4)
    addi    t3, t3, 1
    j       .Lmd5_load_loop
.Lmd5_load_done:

    addi    t0, sp, STATE+0
    vle32.v v8,  (t0)
    addi    t0, sp, STATE+128
    vle32.v v12, (t0)
    addi    t0, sp, STATE+256
    vle32.v v16, (t0)
    addi    t0, sp, STATE+384
    vle32.v v20, (t0)

    beq     s3, zero, .Lmd5_store_back    /* len == 0: nothing to do */

    addi    a0, sp, WBUF
    li      t0, 0
    MD5_GATHER a0, t0, s5           /* gather(W[0], buf, g, 0) */

    li      s6, 0                   /* blk = 0 */
.Lmd5_blk_loop:
    /* Software pipeline: gather block blk+1 into the other W buffer
     * (no aliasing with W[blk & 1]) so the copies overlap with the
     * compression of the current block. */
    addi    t0, s6, 1
    bgeu    t0, s3, .Lmd5_no_prefetch
    andi    t1, t0, 1
    slli    t1, t1, 11              /* ((blk + 1) & 1) * sizeof(W[0]) */
    add     a0, sp, t1
    addi    a0, a0, WBUF
    MD5_GATHER a0, t0, s5           /* gather(W[(blk+1) & 1], blk+1) */
.Lmd5_no_prefetch:
    andi    t1, s6, 1
    slli    t1, t1, 11              /* (blk & 1) * sizeof(W[0]) */
    add     s7, sp, t1
    addi    s7, s7, WBUF            /* s7 = &W[blk & 1][0][0] */
    MD5_COMPRESS
    addi    s6, s6, 1
    bltu    s6, s3, .Lmd5_blk_loop

.Lmd5_store_back:
    vsetvli zero, s5, e32, m4, ta, ma   /* re-arm vl after gathers */
    addi    t0, sp, STATE+0
    vse32.v v8,  (t0)
    addi    t0, sp, STATE+128
    vse32.v v12, (t0)
    addi    t0, sp, STATE+256
    vse32.v v16, (t0)
    addi    t0, sp, STATE+384
    vse32.v v20, (t0)

    /* Write results back: result_digest, buffer += len * 64,
     * len -= len. */
    slli    t1, s4, 3
    add     t1, t1, s1
    li      t3, 0
.Lmd5_wb_loop:
    bgeu    t3, s5, .Lmd5_wb_done
    slli    t2, t3, 3
    add     t2, t2, t1
    ld      t2, 0(t2)               /* job = jobs[base + j] */
    slli    t4, t3, 2
    add     t4, t4, sp
    addi    t4, t4, STATE
    lw      a0, 0(t4)
    sw      a0, JOB_DIGEST+0(t2)
    lw      a0, 128(t4)
    sw      a0, JOB_DIGEST+4(t2)
    lw      a0, 256(t4)
    sw      a0, JOB_DIGEST+8(t2)
    lw      a0, 384(t4)
    sw      a0, JOB_DIGEST+12(t2)
    ld      a0, JOB_BUFFER(t2)
    slli    t5, s3, 6               /* len * MD5_RVV_BLOCK_SIZE */
    add     a0, a0, t5
    sd      a0, JOB_BUFFER(t2)
    lw      a0, JOB_LEN(t2)
    subw    a0, a0, s3
    sw      a0, JOB_LEN(t2)
    addi    t3, t3, 1
    j       .Lmd5_wb_loop
.Lmd5_wb_done:

    add     s4, s4, s5              /* base += g */
    j       .Lmd5_group_loop

.Lmd5_done:
    ld      ra,  SAVE_RA(sp)
    ld      s1,  SAVE_S1(sp)
    ld      s2,  SAVE_S2(sp)
    ld      s3,  SAVE_S3(sp)
    ld      s4,  SAVE_S4(sp)
    ld      s5,  SAVE_S5(sp)
    ld      s6,  SAVE_S6(sp)
    ld      s7,  SAVE_S7(sp)
    li      t0, FRAME
    add     sp, sp, t0
    ret

    .size MD5_RVV_ENTRY, . - MD5_RVV_ENTRY
    .option pop

#endif /* HAVE_RVV */
