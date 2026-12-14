/**********************************************************************
   Copyright (c) 2026 ZTE Corporation.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions
 *  are met:
 *    * Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    * Redistributions in binary form must reproduce the above copyright
 *      notice in the documentation and/or other materials provided with
 *      the distribution.
    * Neither the name of ZTE Corporation nor the names of their
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 *  "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 *  LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 *  A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 *  OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 *  SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 *  LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 *  DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 *  THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 *  (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 *  OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
**********************************************************************/

/*
 * Four-stream SHA-256 block compression using the Zvknhb vsha2 instructions.
 *
 * void sha256_mb_x4_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1,
 *                         ISAL_SHA256_JOB *job2, ISAL_SHA256_JOB *job3,
 *                         uint32_t nblocks);
 *
 * Compresses nblocks blocks of each job, one quad-round per stream in
 * turn, so the four dependency chains overlap. The caller advances
 * buffer and len, as it does for the other kernels.
 *
 * All four jobs must have at least nblocks blocks.
 *
 * Register layout (K is loaded per quad-round: 4 streams x 7 registers
 * plus mask, index and K fill all 32 vector registers, so there is no
 * room for a resident K table, as the x1/x2 kernels have):
 *   v0      mask, element 0 only        v29  index pattern for the state load
 *   stream 0: state v1,v2   W v3..v6    tmp v7
 *   stream 1: state v8,v9   W v10..v13  tmp v14
 *   stream 2: state v15,v16 W v17..v20  tmp v21
 *   stream 3: state v22,v23 W v24..v27  tmp v28
 *   K: the 4 constants of the current quad-round in v31   (v30: spare)
 * The pre-compression state is not kept in registers (none are left): as
 * in the x2 kernel, job->result_digest holds the old state and is
 * reloaded for the feed-forward at the end of every block, which also
 * keeps memory current for the next block.
 *
 * Requires Zvknhb (vsha2*) and Zvkb (vrev8); see sha256_mb_x1_vsha2.S.
 * VLEN independent: vl is always 4, e32, m1; vlenb is never read.
 */

	.text
	.option arch, +zvkb
	.option arch, +zvknhb
	.p2align 2
	.globl sha256_mb_x4_vsha2
	.type sha256_mb_x4_vsha2, @function

# a0: job0 a1: job1 a2: job2 a3: job3
# a4: nblocks -> blocks left; a5: data0 a6: data1 a7: data2  t6: data3
# a3: pointer into K256 (after job3's data pointer has been read)
# t0: &digest0[0] t1: &digest0[4]  t2: &digest1[0] t3: &digest1[4]
# t4: &digest2[0] t5: &digest2[4]  (digest3 pointers rebuilt from a0-a3 per
# feed-forward is not possible either -- they live in the fp save slot; see
# below: s0 holds &digest3[0], s1 holds &digest3[4])
# ISAL_SHA256_JOB: buffer 0, len 8, result_digest 64

# Quad-round on one stream. s0/s1: state pair. w: oldest message register;
# wa, wb, wc: the other three in schedule order. t: scratch.
# k: register with the 4 constants. Same sequence as the x2 kernel's
# X2_ROUND, with K from a register instead of a resident table.
.macro X4_ONE s0, s1, w, wa, wb, wc, t, k
	vadd.vv \t, \k, \w
	vsha2cl.vv \s1, \s0, \t
	vsha2ch.vv \s0, \s1, \t
	vmerge.vvm \t, \wa, \wb, v0
	vsha2ms.vv \w, \t, \wc
.endm

# One quad-round on all four streams. k: constants register.
.macro X4_ROUND k, w0, wa0, wb0, wc0, w1, wa1, wb1, wc1, w2, wa2, wb2, wc2, w3, wa3, wb3, wc3
	X4_ONE v1, v2, \w0, \wa0, \wb0, \wc0, v7, \k
	X4_ONE v8, v9, \w1, \wa1, \wb1, \wc1, v14, \k
	X4_ONE v15, v16, \w2, \wa2, \wb2, \wc2, v21, \k
	X4_ONE v22, v23, \w3, \wa3, \wb3, \wc3, v28, \k
.endm

# Rounds 48-63: no message schedule, just the two vsha2 rounds.
.macro X4_LAST s0, s1, w, t, k
	vadd.vv \t, \k, \w
	vsha2cl.vv \s1, \s0, \t
	vsha2ch.vv \s0, \s1, \t
.endm

sha256_mb_x4_vsha2:
	addi sp, sp, -32
	sd ra, 24(sp)
	sd s0, 8(sp)
	sd s1, 16(sp)

	# v0: mask with only element 0 set, for the vmerge in the key schedule
	vsetivli zero, 1, e8, m1, ta, ma
	vmv.v.i v0, 0x01

	# The digest is stored as {a,b,c,d},{e,f,g,h} and the instructions want
	# {f,e,b,a},{h,g,d,c}. Load with byte offsets 20,16,4,0.
	li t5, 0x00041014
	vsetivli zero, 1, e32, m1, ta, ma
	vmv.v.x v29, t5
	addi t0, a0, 64
	addi t1, a0, 72
	addi t2, a1, 64
	addi t3, a1, 72
	addi t4, a2, 64
	addi t5, a2, 72
	addi s0, a3, 64			# &digest3[0]
	addi s1, a3, 72			# &digest3[4]
	vsetivli zero, 4, e32, m1, ta, ma
	vluxei8.v v1, (t0), v29
	vluxei8.v v2, (t1), v29
	vluxei8.v v8, (t2), v29
	vluxei8.v v9, (t3), v29
	vluxei8.v v15, (t4), v29
	vluxei8.v v16, (t5), v29
	vluxei8.v v22, (s0), v29
	vluxei8.v v23, (s1), v29

	ld a5, 0(a0)			# data pointers
	ld a6, 0(a1)
	ld a7, 0(a2)
	ld t6, 0(a3)			# data3 (job3 ptr consumed)
	mv a4, a4			# nblocks -> blocks left
	beqz a4, .L_x4_done

	la a3, K256_x4			# a3: pointer into K256 from here on

.L_x4_block_loop:
	# message blocks: W[0:3], W[4:7], W[8:11], W[12:15], each byte-swapped
	vle32.v v3, (a5)
	vrev8.v v3, v3
	vle32.v v10, (a6)
	vrev8.v v10, v10
	vle32.v v17, (a7)
	vrev8.v v17, v17
	vle32.v v24, (t6)
	vrev8.v v24, v24
	addi a5, a5, 16
	vle32.v v4, (a5)
	vrev8.v v4, v4
	addi a6, a6, 16
	vle32.v v11, (a6)
	vrev8.v v11, v11
	addi a7, a7, 16
	vle32.v v18, (a7)
	vrev8.v v18, v18
	addi t6, t6, 16
	vle32.v v25, (t6)
	vrev8.v v25, v25
	addi a5, a5, 16
	vle32.v v5, (a5)
	vrev8.v v5, v5
	addi a6, a6, 16
	vle32.v v12, (a6)
	vrev8.v v12, v12
	addi a7, a7, 16
	vle32.v v19, (a7)
	vrev8.v v19, v19
	addi t6, t6, 16
	vle32.v v26, (t6)
	vrev8.v v26, v26
	addi a5, a5, 16
	vle32.v v6, (a5)
	vrev8.v v6, v6
	addi a6, a6, 16
	vle32.v v13, (a6)
	vrev8.v v13, v13
	addi a7, a7, 16
	vle32.v v20, (a7)
	vrev8.v v20, v20
	addi t6, t6, 16
	vle32.v v27, (t6)
	vrev8.v v27, v27

	# K[0..63], four words per quad-round, loaded from the table on demand.
	# Message registers rotate oldest -> newest, as in the x1 kernel. The
	# pre-compression state is in the jobs' digests (reloaded per block).
	vle32.v v31, (a3)
	X4_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20,  v24, v26, v25, v27
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17,  v25, v27, v26, v24
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18,  v26, v24, v27, v25
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19,  v27, v25, v24, v26

	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20,  v24, v26, v25, v27
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17,  v25, v27, v26, v24
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18,  v26, v24, v27, v25
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19,  v27, v25, v24, v26

	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20,  v24, v26, v25, v27
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17,  v25, v27, v26, v24
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18,  v26, v24, v27, v25
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19,  v27, v25, v24, v26

	# rounds 48-63: all message words have been produced
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_LAST v1, v2, v3, v7, v31
	X4_LAST v8, v9, v10, v14, v31
	X4_LAST v15, v16, v17, v21, v31
	X4_LAST v22, v23, v24, v28, v31
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_LAST v1, v2, v4, v7, v31
	X4_LAST v8, v9, v11, v14, v31
	X4_LAST v15, v16, v18, v21, v31
	X4_LAST v22, v23, v25, v28, v31
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_LAST v1, v2, v5, v7, v31
	X4_LAST v8, v9, v12, v14, v31
	X4_LAST v15, v16, v19, v21, v31
	X4_LAST v22, v23, v26, v28, v31
	addi a3, a3, 16
	vle32.v v31, (a3)
	X4_LAST v1, v2, v6, v7, v31
	X4_LAST v8, v9, v13, v14, v31
	X4_LAST v15, v16, v20, v21, v31
	X4_LAST v22, v23, v27, v28, v31

	# H' = H + {a',...,h'}: the old state is still in the jobs' digests.
	# Free registers here: stream 0's message registers v3, v4.
	# s0/s1 hold &digest3[0]/&digest3[4] throughout, a3 still points at the
	# last K quad and is recomputed after the loop exits, so nothing here
	# may clobber it.
	# digest0
	vluxei8.v v3, (t0), v29
	vluxei8.v v4, (t1), v29
	vadd.vv v1, v1, v3
	vadd.vv v2, v2, v4
	vsuxei8.v v1, (t0), v29
	vsuxei8.v v2, (t1), v29
	# digest1
	vluxei8.v v3, (t2), v29
	vluxei8.v v4, (t3), v29
	vadd.vv v8, v8, v3
	vadd.vv v9, v9, v4
	vsuxei8.v v8, (t2), v29
	vsuxei8.v v9, (t3), v29
	# digest2
	vluxei8.v v3, (t4), v29
	vluxei8.v v4, (t5), v29
	vadd.vv v15, v15, v3
	vadd.vv v16, v16, v4
	vsuxei8.v v15, (t4), v29
	vsuxei8.v v16, (t5), v29
	# digest3
	vluxei8.v v3, (s0), v29
	vluxei8.v v4, (s1), v29
	vadd.vv v22, v22, v3
	vadd.vv v23, v23, v4
	vsuxei8.v v22, (s0), v29
	vsuxei8.v v23, (s1), v29

	la a3, K256_x4			# rewind the K table for the next block
	# The message loads advanced a5/a6/a7/t6 by 16 x 3 within the block,
	# so only 16 more bytes bring them to the next block boundary.
	addi a5, a5, 16
	addi a6, a6, 16
	addi a7, a7, 16
	addi t6, t6, 16
	addi a4, a4, -1
	bnez a4, .L_x4_block_loop

.L_x4_done:
	ld s1, 16(sp)
	ld s0, 8(sp)
	ld ra, 24(sp)
	addi sp, sp, 32
	ret

	.size sha256_mb_x4_vsha2, .-sha256_mb_x4_vsha2

	.section .rodata
	.p2align 2
	.type K256_x4, @object
K256_x4:
	.word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
	.word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
	.word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
	.word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
	.word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
	.word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
	.word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
	.word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
	.word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
	.word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
	.word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
	.word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
	.word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
	.word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
	.word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
	.word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	.size K256_x4, .-K256_x4
