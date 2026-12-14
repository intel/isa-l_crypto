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
 * Two-stream SHA-256 block compression using the Zvknhb vsha2 instructions.
 *
 * void sha256_mb_x2_vsha2(ISAL_SHA256_JOB *job0, ISAL_SHA256_JOB *job1, uint32_t nblocks);
 *
 * Compresses nblocks blocks of each job, one quad-round of stream 0 followed
 * by the same quad-round of stream 1, so the two dependency chains overlap.
 * The caller advances buffer and len, as it does for the other kernels.
 *
 * Both jobs must have at least nblocks blocks.
 *
 * Register layout (K stays resident, as in the single-stream kernel):
 *   v0      mask, element 0 only        v26  index pattern for the state load
 *   stream 0: state v6,v7   W v1..v4    tmp v5
 *   stream 1: state v8,v9   W v10..v13  tmp v27
 *   K[0..63]: v14..v25 and v28..v31     (16 registers)
 * The pre-compression state is not kept in registers: job->result_digest is
 * left untouched until the end and is added back from memory.
 *
 * Requires Zvknhb (vsha2*) and Zvkb (vrev8); see sha256_mb_x1_vsha2.S.
 * VLEN independent: vl is always 4, e32, m1; vlenb is never read.
 */

	.text
	.option arch, +zvkb
	.option arch, +zvknhb
	.p2align 2
	.globl sha256_mb_x2_vsha2
	.type sha256_mb_x2_vsha2, @function

# a0: job0          a1: job1            a2: nblocks
# a3: data0         a4: data1           a5: blocks left
# t0: &digest0[4]   t1: index pattern   t2: pointer into K256   t3: &digest1[4]
# t4: &digest0[0]   t5: &digest1[0]
# ISAL_SHA256_JOB: buffer 0, len 8, result_digest 64
sha256_mb_x2_vsha2:
	addi sp, sp, -16
	sd ra, 8(sp)

	# v0: mask with only element 0 set, for the vmerge in the key schedule
	vsetivli zero, 1, e8, m1, ta, ma
	vmv.v.i v0, 0x01

	# The digest is stored as {a,b,c,d},{e,f,g,h} and the instructions want
	# {f,e,b,a},{h,g,d,c}. Load with byte offsets 20,16,4,0.
	li t1, 0x00041014
	vsetivli zero, 1, e32, m1, ta, ma
	vmv.v.x v26, t1
	addi t4, a0, 64
	addi t0, a0, 72
	addi t5, a1, 64
	addi t3, a1, 72
	vsetivli zero, 4, e32, m1, ta, ma
	vluxei8.v v6, (t4), v26
	vluxei8.v v7, (t0), v26
	vluxei8.v v8, (t5), v26
	vluxei8.v v9, (t3), v26

	# K[0..63], four words per register: v14..v25 hold K[0..47], v28..v31 hold K[48..63]
	la t2, K256_x2
	vsetivli zero, 4, e32, m1, ta, ma
	vle32.v v14, (t2)
	addi t2, t2, 16
	vle32.v v15, (t2)
	addi t2, t2, 16
	vle32.v v16, (t2)
	addi t2, t2, 16
	vle32.v v17, (t2)
	addi t2, t2, 16
	vle32.v v18, (t2)
	addi t2, t2, 16
	vle32.v v19, (t2)
	addi t2, t2, 16
	vle32.v v20, (t2)
	addi t2, t2, 16
	vle32.v v21, (t2)
	addi t2, t2, 16
	vle32.v v22, (t2)
	addi t2, t2, 16
	vle32.v v23, (t2)
	addi t2, t2, 16
	vle32.v v24, (t2)
	addi t2, t2, 16
	vle32.v v25, (t2)
	addi t2, t2, 16
	vle32.v v28, (t2)
	addi t2, t2, 16
	vle32.v v29, (t2)
	addi t2, t2, 16
	vle32.v v30, (t2)
	addi t2, t2, 16
	vle32.v v31, (t2)

	ld a3, 0(a0)			# data pointers
	ld a4, 0(a1)
	mv a5, a2			# blocks to compress
	beqz a5, .L_x2_done

.L_x2_block_loop:
	# message blocks: W[0:3], W[4:7], W[8:11], W[12:15], each byte-swapped
	vle32.v v1, (a3)
	vrev8.v v1, v1
	vle32.v v10, (a4)
	vrev8.v v10, v10
	addi t2, a3, 16
	vle32.v v2, (t2)
	vrev8.v v2, v2
	addi t2, a4, 16
	vle32.v v11, (t2)
	vrev8.v v11, v11
	addi t2, a3, 32
	vle32.v v3, (t2)
	vrev8.v v3, v3
	addi t2, a4, 32
	vle32.v v12, (t2)
	vrev8.v v12, v12
	addi t2, a3, 48
	vle32.v v4, (t2)
	vrev8.v v4, v4
	addi t2, a4, 48
	vle32.v v13, (t2)
	vrev8.v v13, v13

# Quad-round on one stream. s0/s1: state pair. w: oldest message register.
# wa, wb, wc: the other three message registers. t: scratch. k: constants.
.macro X2_ROUND s0, s1, w, wa, wb, wc, t, k
	vadd.vv \t, \k, \w
	vsha2cl.vv \s1, \s0, \t
	vsha2ch.vv \s0, \s1, \t
	vmerge.vvm \t, \wa, \wb, v0
	vsha2ms.vv \w, \t, \wc
.endm
.macro X2_BOTH k, w0, wa0, wb0, wc0, w1, wa1, wb1, wc1
	X2_ROUND v6, v7, \w0, \wa0, \wb0, \wc0, v5, \k
	X2_ROUND v8, v9, \w1, \wa1, \wb1, \wc1, v27, \k
.endm

	# rounds 0-47: message registers rotate oldest -> newest
	X2_BOTH v14, v1, v3, v2, v4,  v10, v12, v11, v13
	X2_BOTH v15, v2, v4, v3, v1,  v11, v13, v12, v10
	X2_BOTH v16, v3, v1, v4, v2,  v12, v10, v13, v11
	X2_BOTH v17, v4, v2, v1, v3,  v13, v11, v10, v12

	X2_BOTH v18, v1, v3, v2, v4,  v10, v12, v11, v13
	X2_BOTH v19, v2, v4, v3, v1,  v11, v13, v12, v10
	X2_BOTH v20, v3, v1, v4, v2,  v12, v10, v13, v11
	X2_BOTH v21, v4, v2, v1, v3,  v13, v11, v10, v12

	X2_BOTH v22, v1, v3, v2, v4,  v10, v12, v11, v13
	X2_BOTH v23, v2, v4, v3, v1,  v11, v13, v12, v10
	X2_BOTH v24, v3, v1, v4, v2,  v12, v10, v13, v11
	X2_BOTH v25, v4, v2, v1, v3,  v13, v11, v10, v12

	# rounds 48-63: all message words have been produced
	vadd.vv v5, v28, v1
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v27, v28, v10
	vsha2cl.vv v9, v8, v27
	vsha2ch.vv v8, v9, v27
	vadd.vv v5, v29, v2
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v27, v29, v11
	vsha2cl.vv v9, v8, v27
	vsha2ch.vv v8, v9, v27
	vadd.vv v5, v30, v3
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v27, v30, v12
	vsha2cl.vv v9, v8, v27
	vsha2ch.vv v8, v9, v27
	vadd.vv v5, v31, v4
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v27, v31, v13
	vsha2cl.vv v9, v8, v27
	vsha2ch.vv v8, v9, v27

	# H' = H + {a',...,h'}: the old state is still in the jobs' digests.
	# v1 and v2 are free here: they held stream 0's message words, which are
	# reloaded at the top of the loop.
	vsetivli zero, 4, e32, m1, ta, ma
	vluxei8.v v1, (t4), v26
	vluxei8.v v2, (t0), v26
	vadd.vv v6, v6, v1
	vadd.vv v7, v7, v2
	vluxei8.v v1, (t5), v26
	vluxei8.v v2, (t3), v26
	vadd.vv v8, v8, v1
	vadd.vv v9, v9, v2

	# Write the new state back so the next block adds the right thing. With
	# the K table resident there are no registers left to keep the old state
	# in, so memory holds it; that only works if memory is kept up to date.
	vsuxei8.v v6, (t4), v26
	vsuxei8.v v7, (t0), v26
	vsuxei8.v v8, (t5), v26
	vsuxei8.v v9, (t3), v26

	addi a3, a3, 64
	addi a4, a4, 64
	addi a5, a5, -1
	bnez a5, .L_x2_block_loop

.L_x2_done:
	# store {f,e,b,a},{h,g,d,c} back as {a,b,c,d},{e,f,g,h}
	vsetivli zero, 4, e32, m1, ta, ma
	vsuxei8.v v6, (t4), v26
	vsuxei8.v v7, (t0), v26
	vsuxei8.v v8, (t5), v26
	vsuxei8.v v9, (t3), v26

	ld ra, 8(sp)
	addi sp, sp, 16
	ret

	.size sha256_mb_x2_vsha2, .-sha256_mb_x2_vsha2

	.section .rodata
	.p2align 2
	.type K256_x2, @object
K256_x2:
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
	.size K256_x2, .-K256_x2
