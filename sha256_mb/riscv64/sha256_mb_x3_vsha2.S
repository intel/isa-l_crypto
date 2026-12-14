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
 * Three-stream SHA-256 block compression using the Zvknhb vsha2 instructions.
 *
 * void sha256_mb_x3_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1,
 *                         ISAL_SHA256_JOB *job2, uint32_t nblocks);
 *
 * Compresses nblocks blocks of each job, one quad-round per stream in
 * turn, so the three dependency chains overlap. The caller advances
 * buffer and len, as it does for the other kernels.
 *
 * All three jobs must have at least nblocks blocks.
 *
 * Register layout (K is loaded per quad-round: 3 streams x 7 registers
 * plus the mask/index pair leave no room for a resident K table, as the
 * x1/x2 kernels have):
 *   v0      mask, element 0 only        v26  index pattern for the state load
 *   stream 0: state v1,v2   W v3..v6    tmp v7
 *   stream 1: state v8,v9   W v10..v13  tmp v14
 *   stream 2: state v15,v16 W v17..v20  tmp v21
 *   feed-forward saves: v22,v23 (stream 0)  v24,v25 (stream 1)  v28,v29 (stream 2)
 *   K: the 4 constants of the current quad-round in v31
 * The state stays in registers across blocks; at the end of each block it
 * is added to the saved pre-compression state and stored back to
 * job->result_digest, as in the x2 kernel.
 *
 * Requires Zvknhb (vsha2*) and Zvkb (vrev8); see sha256_mb_x1_vsha2.S.
 * VLEN independent: vl is always 4, e32, m1; vlenb is never read.
 */

	.text
	.option arch, +zvkb
	.option arch, +zvknhb
	.p2align 2
	.globl sha256_mb_x3_vsha2
	.type sha256_mb_x3_vsha2, @function

# a0: job0  a1: job1  a2: job2  a3: nblocks
# a4: data0 a5: data1 a6: data2 a7: blocks left
# t0: &digest0[0] t1: &digest0[4]  t2: &digest1[0] t3: &digest1[4]
# t4: &digest2[0] t5: &digest2[4]  t6: pointer into K256
# ISAL_SHA256_JOB: buffer 0, len 8, result_digest 64

# Quad-round on one stream. s0/s1: state pair. w: oldest message register;
# wa, wb, wc: the other three in schedule order. t: scratch.
# k: register with the 4 constants. Same sequence as the x2 kernel's
# X2_ROUND, with K from a register instead of a resident table.
.macro X3_ONE s0, s1, w, wa, wb, wc, t, k
	vadd.vv \t, \k, \w
	vsha2cl.vv \s1, \s0, \t
	vsha2ch.vv \s0, \s1, \t
	vmerge.vvm \t, \wa, \wb, v0
	vsha2ms.vv \w, \t, \wc
.endm

# One quad-round on all three streams. k: constants register.
.macro X3_ROUND k, w0, wa0, wb0, wc0, w1, wa1, wb1, wc1, w2, wa2, wb2, wc2
	X3_ONE v1, v2, \w0, \wa0, \wb0, \wc0, v7, \k
	X3_ONE v8, v9, \w1, \wa1, \wb1, \wc1, v14, \k
	X3_ONE v15, v16, \w2, \wa2, \wb2, \wc2, v21, \k
.endm

# Rounds 48-63: no message schedule, just the two vsha2 rounds.
.macro X3_LAST s0, s1, w, t, k
	vadd.vv \t, \k, \w
	vsha2cl.vv \s1, \s0, \t
	vsha2ch.vv \s0, \s1, \t
.endm

sha256_mb_x3_vsha2:
	addi sp, sp, -16
	sd ra, 8(sp)

	# v0: mask with only element 0 set, for the vmerge in the key schedule
	vsetivli zero, 1, e8, m1, ta, ma
	vmv.v.i v0, 0x01

	# The digest is stored as {a,b,c,d},{e,f,g,h} and the instructions want
	# {f,e,b,a},{h,g,d,c}. Load with byte offsets 20,16,4,0.
	li t6, 0x00041014
	vsetivli zero, 1, e32, m1, ta, ma
	vmv.v.x v26, t6
	addi t0, a0, 64
	addi t1, a0, 72
	addi t2, a1, 64
	addi t3, a1, 72
	addi t4, a2, 64
	addi t5, a2, 72
	vsetivli zero, 4, e32, m1, ta, ma
	vluxei8.v v1, (t0), v26
	vluxei8.v v2, (t1), v26
	vluxei8.v v8, (t2), v26
	vluxei8.v v9, (t3), v26
	vluxei8.v v15, (t4), v26
	vluxei8.v v16, (t5), v26

	ld a4, 0(a0)			# data pointers
	ld a5, 0(a1)
	ld a6, 0(a2)
	mv a7, a3			# blocks to compress
	beqz a7, .L_x3_done

.L_x3_block_loop:
	# message blocks: W[0:3], W[4:7], W[8:11], W[12:15], each byte-swapped
	vle32.v v3, (a4)
	vrev8.v v3, v3
	vle32.v v10, (a5)
	vrev8.v v10, v10
	vle32.v v17, (a6)
	vrev8.v v17, v17
	addi t6, a4, 16
	vle32.v v4, (t6)
	vrev8.v v4, v4
	addi t6, a5, 16
	vle32.v v11, (t6)
	vrev8.v v11, v11
	addi t6, a6, 16
	vle32.v v18, (t6)
	vrev8.v v18, v18
	addi t6, a4, 32
	vle32.v v5, (t6)
	vrev8.v v5, v5
	addi t6, a5, 32
	vle32.v v12, (t6)
	vrev8.v v12, v12
	addi t6, a6, 32
	vle32.v v19, (t6)
	vrev8.v v19, v19
	addi t6, a4, 48
	vle32.v v6, (t6)
	vrev8.v v6, v6
	addi t6, a5, 48
	vle32.v v13, (t6)
	vrev8.v v13, v13
	addi t6, a6, 48
	vle32.v v20, (t6)
	vrev8.v v20, v20

	# state for the feed-forward: H' = H + {a',b',...,h'}
	vmv.v.v v22, v1
	vmv.v.v v23, v2
	vmv.v.v v24, v8
	vmv.v.v v25, v9
	vmv.v.v v28, v15
	vmv.v.v v29, v16

	# K[0..63], four words per quad-round, loaded from the table on demand.
	# Message registers rotate oldest -> newest, as in the x1 kernel.
	la t6, K256_x3
	vle32.v v31, (t6)
	X3_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19

	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19

	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v3, v5, v4, v6,  v10, v12, v11, v13,  v17, v19, v18, v20
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v4, v6, v5, v3,  v11, v13, v12, v10,  v18, v20, v19, v17
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v5, v3, v6, v4,  v12, v10, v13, v11,  v19, v17, v20, v18
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_ROUND v31, v6, v4, v3, v5,  v13, v11, v10, v12,  v20, v18, v17, v19

	# rounds 48-63: all message words have been produced
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_LAST v1, v2, v3, v7, v31
	X3_LAST v8, v9, v10, v14, v31
	X3_LAST v15, v16, v17, v21, v31
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_LAST v1, v2, v4, v7, v31
	X3_LAST v8, v9, v11, v14, v31
	X3_LAST v15, v16, v18, v21, v31
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_LAST v1, v2, v5, v7, v31
	X3_LAST v8, v9, v12, v14, v31
	X3_LAST v15, v16, v19, v21, v31
	addi t6, t6, 16
	vle32.v v31, (t6)
	X3_LAST v1, v2, v6, v7, v31
	X3_LAST v8, v9, v13, v14, v31
	X3_LAST v15, v16, v20, v21, v31

	# H' = H + {a',...,h'}: add the saved pre-compression state, then store
	# the new state back so the next block adds the right thing. The state
	# also stays in v1/v2, v8/v9, v15/v16 for the next iteration.
	vadd.vv v1, v1, v22
	vadd.vv v2, v2, v23
	vsuxei8.v v1, (t0), v26
	vsuxei8.v v2, (t1), v26
	vadd.vv v8, v8, v24
	vadd.vv v9, v9, v25
	vsuxei8.v v8, (t2), v26
	vsuxei8.v v9, (t3), v26
	vadd.vv v15, v15, v28
	vadd.vv v16, v16, v29
	vsuxei8.v v15, (t4), v26
	vsuxei8.v v16, (t5), v26

	addi a4, a4, 64
	addi a5, a5, 64
	addi a6, a6, 64
	addi a7, a7, -1
	bnez a7, .L_x3_block_loop

.L_x3_done:
	ld ra, 8(sp)
	addi sp, sp, 16
	ret

	.size sha256_mb_x3_vsha2, .-sha256_mb_x3_vsha2

	.section .rodata
	.p2align 2
	.type K256_x3, @object
K256_x3:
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
	.size K256_x3, .-K256_x3
