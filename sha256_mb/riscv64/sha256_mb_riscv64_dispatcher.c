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

#include "sha256_mb_internal.h"
#include <riscv64_multibinary.h>

#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Zvknhb and Zvkb are multi-letter extensions and have no bit in AT_HWCAP.
 * Ask the kernel through riscv_hwprobe, which reports them in the bitmap for
 * key RISCV_HWPROBE_KEY_IMA_EXT_0. Values are from the Linux uapi header
 * asm/hwprobe.h; they are spelled out because older toolchains do not ship
 * that header.
 *
 *   key 4, bit  2: V (RVV 1.0)   key 4, bit 19: Zvkb (vrev8)
 *   key 4, bit 23: Zvknhb (vsha2*)
 *
 * The syscall number is given numerically for the same reason.
 *
 * Kernel semantics (arch/riscv/kernel/sys_hwprobe.c): a kernel without the
 * syscall returns a negative errno; a kernel that knows the syscall but not
 * the key sets pair.key to -1 and pair.value to 0. Both are treated as
 * "not available" below. Querying the V bit here as well means the runtime
 * check cannot pass on a kernel that reports bits for an older, non-RVV-1.0
 * vector implementation (e.g. RVV 0.7): such kernels either lack the syscall,
 * lack the key, or do not set the standard IMA_V bit, and in all three cases
 * the dispatcher falls back to the base C implementation instead of running
 * RVV 1.0 code. */
#define RISCV_HWPROBE_KEY_IMA_EXT_0 4
#define RISCV_HWPROBE_IMA_V         (1ull << 2)
#define RISCV_HWPROBE_ZVKB          (1ull << 19)
#define RISCV_HWPROBE_ZVKNHB        (1ull << 23)
#define __NR_riscv_hwprobe_         258

struct riscv_hwprobe_ {
        int64_t key;
        uint64_t value;
};

/* Returns a bit mask of IMA_V / ZVKB / ZVKNHB for the standard RVV 1.0
 * hwprobe interface, or 0 when the running kernel cannot vouch for any of
 * them (no syscall, unknown key, or bits not reported). */
static uint64_t
riscv_hwprobe_ima_ext_0(void)
{
        struct riscv_hwprobe_ pair;
        long ret;

        pair.key = RISCV_HWPROBE_KEY_IMA_EXT_0;
        pair.value = 0;
        ret = syscall(__NR_riscv_hwprobe_, &pair, 1, 0, NULL, 0);
        /* A kernel that does not know the key clears it to -1; make sure the
         * answer really came from key 4 before trusting any of the bits. */
        if (ret != 0 || pair.key != RISCV_HWPROBE_KEY_IMA_EXT_0)
                return 0;
        return pair.value;
}

static int
riscv_has_vsha2(void)
{
        static int cached = -1;
        uint64_t ext;

        if (cached < 0) {
                ext = riscv_hwprobe_ima_ext_0();
                cached = (ext & RISCV_HWPROBE_IMA_V) &&
                         (ext & RISCV_HWPROBE_ZVKNHB) &&
                         (ext & RISCV_HWPROBE_ZVKB);
        }
        return cached;
}

/* The AT_HWCAP 'V' bit is set by some old vendor kernels even for non
 * RVV-1.0 vector hardware (RVV 0.7, xtheadvector). Cross-check it against
 * the kernel's hwprobe answer before running any RVV code. */
static int
riscv_has_rvv(void)
{
        return (getauxval(AT_HWCAP) & HWCAP_RV('V')) &&
               (riscv_hwprobe_ima_ext_0() & RISCV_HWPROBE_IMA_V);
}

void sha256_mb_rvv_set_vsha2(int enable, int interleave);

DEFINE_INTERFACE_DISPATCHER(_sha256_ctx_mgr_submit)
{
#if HAVE_RVV
        if (riscv_has_rvv()) {
                sha256_mb_rvv_set_vsha2(riscv_has_vsha2(), 1);
                return PROVIDER_INFO(sha256_ctx_mgr_submit_rvv);
        }
#endif
        return PROVIDER_BASIC(_sha256_ctx_mgr_submit);
}

DEFINE_INTERFACE_DISPATCHER(_sha256_ctx_mgr_init)
{
#if HAVE_RVV
        if (riscv_has_rvv()) {
                sha256_mb_rvv_set_vsha2(riscv_has_vsha2(), 1);
                return PROVIDER_INFO(sha256_ctx_mgr_init_rvv);
        }
#endif
        return PROVIDER_BASIC(_sha256_ctx_mgr_init);
}

DEFINE_INTERFACE_DISPATCHER(_sha256_ctx_mgr_flush)
{
#if HAVE_RVV
        if (riscv_has_rvv()) {
                sha256_mb_rvv_set_vsha2(riscv_has_vsha2(), 1);
                return PROVIDER_INFO(sha256_ctx_mgr_flush_rvv);
        }
#endif
        return PROVIDER_BASIC(_sha256_ctx_mgr_flush);
}
