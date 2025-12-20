/**********************************************************************
  Copyright (c) 2025-2026 Institute of Software Chinese Academy of Sciences (ISCAS).

  Redistribution and use in source and binary forms, with or without
  modification, are permitted provided that the following conditions
  are met:
	* Redistributions of source code must retain the above copyright
	  notice, this list of conditions and the following disclaimer.
	* Redistributions in binary form must reproduce the above copyright
	  notice, this list of conditions and the following disclaimer in
	  the documentation and/or other materials provided with the
	  distribution.
	* Neither the name of ISCAS nor the names of its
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

#if HAVE_RVV

#define A v10
#define B v12
#define C v14
#define D v16
#define E v18
#define F v20
#define T v22
#define TT0 v24
#define TT1 v26
#define TT2 v28
#define TT3 v30

#define AA v0
#define BB v2
#define CC v4
#define DD v6
#define EE v8

#define batch_lanes t0
#define segments_left t1
#define block_in t2
#define P0 t3
#define P1 t4
#define P2 t5
#define P3 t6

#define mh_in_p a0
#define mh_digests_p a1
#define mh_data_p a2
#define loops a3
#define K1 a4
#define K2 a5
#define K3 a6
#define K4 a7

#define blocks_left s0

#define SEGMENTS 16
#define WORD_STRIDE (4 * SEGMENTS)
#define BLOCK_SIZE (16 * WORD_STRIDE)

.macro MAGIC_F0 B, C, D
	vxor.vv	F, \C, \D
	vand.vv	F, F, \B
	vxor.vv	F, F, \D
.endm

.macro MAGIC_F1 B, C, D
	vxor.vv	F, \D, \C
	vxor.vv	F, F, \B
.endm

.macro MAGIC_F2 B, C, D
	vor.vv	F, \B, \C
	vand.vv	T, \B, \C
	vand.vv	F, F, \D
	vor.vv	F, F, T
.endm

.macro MAGIC_F3 B, C, D
	MAGIC_F1 \B, \C, \D
.endm

.macro PROLD reg, imm, tmp
	vsrl.vi	\tmp, \reg, (32-(\imm))
	vsll.vi	\reg, \reg, \imm
	vor.vv	\reg, \reg, \tmp
.endm

.macro PROLD_nd reg, imm, tmp, src
	vsrl.vi	\tmp, \src, (32-(\imm))
	vsll.vi	\reg, \src, \imm
	vor.vv	\reg, \reg, \tmp
.endm

.macro SHA1_STEP_00_15 A, B, C, D, E, memW, key, MAGIC, data
	vadd.vx	\E, \E, \key

	addi	P0, \data, WORD_STRIDE*(\memW * 1)
	vle32.v	TT0, (P0)
	vadd.vv	\E, \E, TT0
	PROLD_nd	T, 5, F, \A
	vadd.vv	\E, \E, T
	\MAGIC	\B, \C, \D
	PROLD	\B, 30, T
	vadd.vv	\E, \E, F
.endm

.macro SHA1_STEP_16_79 A, B, C, D, E, memW, key, MAGIC, data, TMP1, TMP3
	vadd.vx	\E, \E, \key

	addi	P0, \data, WORD_STRIDE*((\memW - 14) & 15)
	addi	P1, \data, WORD_STRIDE*((\memW - 8) & 15)
	addi	P2, \data, WORD_STRIDE*((\memW - 3) & 15)
	addi	P3, \data, WORD_STRIDE*((\memW - 0) & 15)

	vle32.v	\TMP1, (P0)
	vle32.v	TT0, (P1)
	vle32.v	T, (P2)

	vxor.vv	\TMP3, \TMP3, \TMP1
	vxor.vv	\TMP3, \TMP3, TT0
	vxor.vv	\TMP3, \TMP3, T

	vsrl.vi	F, \TMP3, 31
	vsll.vi	\TMP3, \TMP3, 1
	vor.vv	F, F, \TMP3

	vse32.v	F, (P3)
	vadd.vv	\E, \E, F

	PROLD_nd	T, 5, F, \A
	vadd.vv	\E, \E, T
	\MAGIC	\B, \C, \D
	PROLD	\B, 30, T
	vadd.vv	\E, \E, F
.endm

	.option arch, +v
	.global mh_sha1_block_rvv
	.type   mh_sha1_block_rvv, %function

mh_sha1_block_rvv:

	beqz loops, .done

	addi	sp, sp, -16
	sd	blocks_left, 0(sp)

	li	K1, 0x5A827999
	li	K2, 0x6ED9EBA1
	li	K3, 0x8F1BBCDC
	li	K4, 0xCA62C1D6
	li	segments_left, SEGMENTS

.segs_loop:
	# Each e32 lane holds one segment. LMUL=2 fits all 16 segments on VLEN=256.
	vsetvli	batch_lanes, segments_left, e32, m2, ta, ma
	slli	P3, batch_lanes, 2

	# The digest buffer may be unaligned.
	vsetvli	zero, P3, e8, m2, ta, ma
	vle8.v	A, (mh_digests_p)
	addi	P0, mh_digests_p, 1*WORD_STRIDE
	addi	P1, mh_digests_p, 2*WORD_STRIDE
	addi	P2, mh_digests_p, 3*WORD_STRIDE
	addi	P3, mh_digests_p, 4*WORD_STRIDE
	vle8.v	B, (P0)
	vle8.v	C, (P1)
	vle8.v	D, (P2)
	vle8.v	E, (P3)

	mv	block_in, mh_in_p
	mv	blocks_left, loops

.block_loop:
	# Swap bytes within each 32-bit word using byte loads for unaligned inputs.
	slli	P3, batch_lanes, 2
	vsetvli	zero, P3, e8, m2, ta, ma
	vid.v	TT3
	vxor.vi	TT3, TT3, 3

.set I, 0
.rept 16
	addi	P0, block_in, I*WORD_STRIDE
	addi	P1, mh_data_p, I*WORD_STRIDE
	vle8.v	TT0, (P0)
	vrgather.vv	TT1, TT0, TT3
	vse8.v	TT1, (P1)
.set I, I+1
.endr

	vsetvli	zero, batch_lanes, e32, m2, ta, ma
	vmv.v.v	AA, A
	vmv.v.v	BB, B
	vmv.v.v	CC, C
	vmv.v.v	DD, D
	vmv.v.v	EE, E

	SHA1_STEP_00_15	A, B, C, D, E, 0, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	E, A, B, C, D, 1, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	D, E, A, B, C, 2, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	C, D, E, A, B, 3, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	B, C, D, E, A, 4, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	A, B, C, D, E, 5, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	E, A, B, C, D, 6, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	D, E, A, B, C, 7, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	C, D, E, A, B, 8, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	B, C, D, E, A, 9, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	A, B, C, D, E, 10, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	E, A, B, C, D, 11, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	D, E, A, B, C, 12, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	C, D, E, A, B, 13, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	B, C, D, E, A, 14, K1, MAGIC_F0, mh_data_p
	SHA1_STEP_00_15	A, B, C, D, E, 15, K1, MAGIC_F0, mh_data_p

	addi	P0, mh_data_p, ((16 - 16) & 15) * WORD_STRIDE
	addi	P1, mh_data_p, ((16 - 15) & 15) * WORD_STRIDE
	vle32.v	TT3, (P0)
	vle32.v	TT2, (P1)

	SHA1_STEP_16_79	E, A, B, C, D, 16, K1, MAGIC_F0, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	D, E, A, B, C, 17, K1, MAGIC_F0, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	C, D, E, A, B, 18, K1, MAGIC_F0, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	B, C, D, E, A, 19, K1, MAGIC_F0, mh_data_p, TT1, TT3

	SHA1_STEP_16_79	A, B, C, D, E, 20, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	E, A, B, C, D, 21, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	D, E, A, B, C, 22, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	C, D, E, A, B, 23, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	B, C, D, E, A, 24, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	A, B, C, D, E, 25, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	E, A, B, C, D, 26, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	D, E, A, B, C, 27, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	C, D, E, A, B, 28, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	B, C, D, E, A, 29, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	A, B, C, D, E, 30, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	E, A, B, C, D, 31, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	D, E, A, B, C, 32, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	C, D, E, A, B, 33, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	B, C, D, E, A, 34, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	A, B, C, D, E, 35, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	E, A, B, C, D, 36, K2, MAGIC_F1, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	D, E, A, B, C, 37, K2, MAGIC_F1, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	C, D, E, A, B, 38, K2, MAGIC_F1, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	B, C, D, E, A, 39, K2, MAGIC_F1, mh_data_p, TT2, TT1

	SHA1_STEP_16_79	A, B, C, D, E, 40, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	E, A, B, C, D, 41, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	D, E, A, B, C, 42, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	C, D, E, A, B, 43, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	B, C, D, E, A, 44, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	A, B, C, D, E, 45, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	E, A, B, C, D, 46, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	D, E, A, B, C, 47, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	C, D, E, A, B, 48, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	B, C, D, E, A, 49, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	A, B, C, D, E, 50, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	E, A, B, C, D, 51, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	D, E, A, B, C, 52, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	C, D, E, A, B, 53, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	B, C, D, E, A, 54, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	A, B, C, D, E, 55, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	E, A, B, C, D, 56, K3, MAGIC_F2, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	D, E, A, B, C, 57, K3, MAGIC_F2, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	C, D, E, A, B, 58, K3, MAGIC_F2, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	B, C, D, E, A, 59, K3, MAGIC_F2, mh_data_p, TT3, TT2

	SHA1_STEP_16_79	A, B, C, D, E, 60, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	E, A, B, C, D, 61, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	D, E, A, B, C, 62, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	C, D, E, A, B, 63, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	B, C, D, E, A, 64, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	A, B, C, D, E, 65, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	E, A, B, C, D, 66, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	D, E, A, B, C, 67, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	C, D, E, A, B, 68, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	B, C, D, E, A, 69, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	A, B, C, D, E, 70, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	E, A, B, C, D, 71, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	D, E, A, B, C, 72, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	C, D, E, A, B, 73, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	B, C, D, E, A, 74, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	A, B, C, D, E, 75, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	E, A, B, C, D, 76, K4, MAGIC_F3, mh_data_p, TT1, TT3
	SHA1_STEP_16_79	D, E, A, B, C, 77, K4, MAGIC_F3, mh_data_p, TT3, TT2
	SHA1_STEP_16_79	C, D, E, A, B, 78, K4, MAGIC_F3, mh_data_p, TT2, TT1
	SHA1_STEP_16_79	B, C, D, E, A, 79, K4, MAGIC_F3, mh_data_p, TT1, TT3

	# add old digest
	vadd.vv	A, A, AA
	vadd.vv	B, B, BB
	vadd.vv	C, C, CC
	vadd.vv	D, D, DD
	vadd.vv	E, E, EE

	addi	block_in, block_in, BLOCK_SIZE
	addi	blocks_left, blocks_left, -1
	bnez	blocks_left, .block_loop

	slli	block_in, batch_lanes, 2
	vsetvli	zero, block_in, e8, m2, ta, ma
	vse8.v	A, (mh_digests_p)
	addi	P0, mh_digests_p, 1*WORD_STRIDE
	addi	P1, mh_digests_p, 2*WORD_STRIDE
	addi	P2, mh_digests_p, 3*WORD_STRIDE
	addi	P3, mh_digests_p, 4*WORD_STRIDE
	vse8.v	B, (P0)
	vse8.v	C, (P1)
	vse8.v	D, (P2)
	vse8.v	E, (P3)

	add	mh_in_p, mh_in_p, block_in
	add	mh_digests_p, mh_digests_p, block_in
	sub	segments_left, segments_left, batch_lanes
	bnez	segments_left, .segs_loop

	ld	blocks_left, 0(sp)
	addi	sp, sp, 16
.done:
	ret

	.size mh_sha1_block_rvv, .-mh_sha1_block_rvv

#endif
