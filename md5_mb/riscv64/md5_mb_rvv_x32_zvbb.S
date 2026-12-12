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
 * Zvbb/Zvkb variant of the RVV MD5 multi-buffer kernel.
 *
 * This translation unit includes the generic kernel source with the
 * entry point renamed to md5_mb_rvv_x32_zvbb and MD5_RVV_ZVBB_VARIANT
 * defined, so every rotate step becomes the single Zvbb vrol
 * instruction.  ".option arch, +zvbb" makes it build without a
 * special -march; the manager selects this variant at run time when
 * the core reports Zvbb or Zvkb support (both provide vrol), see
 * md5_mb_mgr_riscv64_rvv.c.
 */

#ifndef HAVE_RVV
#define HAVE_RVV 0
#endif
#ifndef HAVE_ZVBB
#define HAVE_ZVBB 0
#endif

#if HAVE_RVV && HAVE_ZVBB

#define MD5_RVV_ZVBB_VARIANT 1
#include "md5_mb_rvv_x32.S"

#endif /* HAVE_RVV && HAVE_ZVBB */
