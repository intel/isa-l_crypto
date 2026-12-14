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
 * Single-stream SHA-256 block compression using the Zvknhb vsha2 instructions.
 *
 * void sha256_mb_x1_vsha2(ISAL_SHA256_JOB *job, uint32_t nblocks);
 *
 * Compresses nblocks blocks starting at job->buffer into job->result_digest.
 * The caller advances job->buffer and job->len, as it does for the other
 * kernels.
 *
 * The instruction sequence follows OpenSSL's
 * crypto/sha/asm/sha256-riscv64-zvkb-zvknha_or_zvknhb.pl.
 *
 * Requires Zvknhb (vsha2*) and Zvkb (vrev8). The caller must have checked
 * both at run time: this file enables them with .option arch so that it
 * builds regardless of -march, which also means the build succeeds on a
 * machine that lacks them.
 *
 * VLEN independent: every vsetivli uses vl=4, e32, m1. At VLEN=128 that
 * fills a register, at VLEN=256 the low half; elements 0..3 are the same in
 * both. vlenb is never read.
 */

	.text
	.option arch, +zvkb
	.option arch, +zvknhb
	.p2align 2
	.globl sha256_mb_x1_vsha2
	.type sha256_mb_x1_vsha2, @function

# a0: job              a1: nblocks
# a2: data pointer     a3: blocks left
# a4: &job->result_digest[0]   t0: &job->result_digest[4]
# t1: scratch for the index pattern   t2: pointer into K256
# offsets in ISAL_SHA256_JOB: buffer 0, len 8, result_digest 64
sha256_mb_x1_vsha2:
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
	addi a4, a0, 64
	addi t0, a0, 72
	vsetivli zero, 4, e32, m1, ta, ma
	vluxei8.v v6, (a4), v26
	vluxei8.v v7, (t0), v26

	# K[0..63], four words per register in v10..v25
	la t2, K256
	vsetivli zero, 4, e32, m1, ta, ma
	vle32.v v10, (t2)
	addi t2, t2, 16
	vle32.v v11, (t2)
	addi t2, t2, 16
	vle32.v v12, (t2)
	addi t2, t2, 16
	vle32.v v13, (t2)
	addi t2, t2, 16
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

	ld a2, 0(a0)			# data pointer
	mv a3, a1			# blocks to compress
	beqz a3, .L_done

.L_block_loop:
	# state for the feed-forward: H' = H + {a',b',...,h'}
	vmv.v.v v30, v6
	vmv.v.v v31, v7

	# message block: W[0:3], W[4:7], W[8:11], W[12:15], each byte-swapped
	vle32.v v1, (a2)
	vrev8.v v1, v1
	addi t2, a2, 16
	vle32.v v2, (t2)
	vrev8.v v2, v2
	addi t2, a2, 32
	vle32.v v3, (t2)
	vrev8.v v3, v3
	addi t2, a2, 48
	vle32.v v4, (t2)
	vrev8.v v4, v4

# One quad-round on message register \w with constants \k, then produce the
# next four message words into \w.
#   \w  : W[i..i+3]       (oldest)      \wa : W[i+8..i+11]
#   \wb : W[i+4..i+7]                   \wc : W[i+12..i+15]  (newest)
# vsha2ms.vv \w, v5, \wc takes \w = W[i..i+3], \wc = W[i+12..i+15] and a
# vector holding W[i+16] in element 0 and W[i+4..i+6] in elements 1..3.
# vmerge.vvm v5, \wa, \wb, v0: element 0 comes from \wa (v0 bit set), the
# rest from \wb.
.macro QUAD_ROUND k, w, wa, wb, wc
	vadd.vv v5, \k, \w
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vmerge.vvm v5, \wa, \wb, v0
	vsha2ms.vv \w, v5, \wc
.endm

	# rounds 0-47, W from oldest to newest in v1,v2,v3,v4
	QUAD_ROUND v10, v1, v3, v2, v4
	QUAD_ROUND v11, v2, v4, v3, v1
	QUAD_ROUND v12, v3, v1, v4, v2
	QUAD_ROUND v13, v4, v2, v1, v3

	QUAD_ROUND v14, v1, v3, v2, v4
	QUAD_ROUND v15, v2, v4, v3, v1
	QUAD_ROUND v16, v3, v1, v4, v2
	QUAD_ROUND v17, v4, v2, v1, v3

	QUAD_ROUND v18, v1, v3, v2, v4
	QUAD_ROUND v19, v2, v4, v3, v1
	QUAD_ROUND v20, v3, v1, v4, v2
	QUAD_ROUND v21, v4, v2, v1, v3

	# rounds 48-63: all message words have been produced
	vadd.vv v5, v22, v1
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v5, v23, v2
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v5, v24, v3
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5
	vadd.vv v5, v25, v4
	vsha2cl.vv v7, v6, v5
	vsha2ch.vv v6, v7, v5

	vadd.vv v6, v6, v30
	vadd.vv v7, v7, v31

	addi a2, a2, 64
	addi a3, a3, -1
	bnez a3, .L_block_loop

.L_done:
	# store {f,e,b,a},{h,g,d,c} back as {a,b,c,d},{e,f,g,h}
	vsetivli zero, 4, e32, m1, ta, ma
	vsuxei8.v v6, (a4), v26
	vsuxei8.v v7, (t0), v26

	ld ra, 8(sp)
	addi sp, sp, 16
	ret

	.size sha256_mb_x1_vsha2, .-sha256_mb_x1_vsha2

	.section .rodata
	.p2align 2
	.type K256, @object
K256:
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
	.size K256, .-K256
