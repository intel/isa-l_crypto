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
 * Multibinary dispatcher for the RISC-V MD5 multi-buffer
 * implementation: selects the RVV context manager when the running
 * CPU supports the ratified RVV 1.0 instruction set, the base
 * (scalar) implementation otherwise.
 *
 * The AT_HWCAP V bit alone is not sufficient: draft RVV 0.7.1 cores
 * (e.g. T-Head C920 / SG2042) are reported with 'v' by their vendor
 * kernels, but their vector encodings are incompatible with RVV 1.0
 * and executing 1.0 code raises SIGILL -- see the probe below.
 */

#include <signal.h>
#include <setjmp.h>
#include <sys/auxv.h>

#include "md5_mb_internal.h"
#include <riscv64_multibinary.h>

#if HAVE_RVV

/*
 * Probe state: 0 = not run yet, 1 = running on another thread,
 * 2 = done (result in md5_rvv10_result).  Threads that find the
 * probe already running wait for its completion instead of running a
 * second one, which also serializes the (process-wide) sigaction and
 * the jump buffer below.  A SIGILL raised by the probe instruction is
 * synchronous, so the handler always runs on the thread that is
 * executing the probe and holds the state lock.
 */
static volatile sig_atomic_t md5_rvv10_state;
static int md5_rvv10_result;
static sigjmp_buf md5_rvv10_jmp;

static void
md5_rvv10_sigill(int sig)
{
        (void) sig;
        siglongjmp(md5_rvv10_jmp, 1);
}

static int
md5_rvv10_probe(void)
{
        struct sigaction act, oldact;
        sigset_t mask, oldmask;
        int result;

        if (md5_rvv10_state == 2)
                return md5_rvv10_result;

        if (__sync_lock_test_and_set(&md5_rvv10_state, 1)) {
                while (md5_rvv10_state != 2)
                        ;
                __sync_synchronize();
                return md5_rvv10_result;
        }

        /* Make sure SIGILL is deliverable in this thread (a blocked
         * synchronous signal kills the process outright). */
        sigemptyset(&mask);
        sigaddset(&mask, SIGILL);
        pthread_sigmask(SIG_UNBLOCK, &mask, &oldmask);

        act.sa_handler = md5_rvv10_sigill;
        sigemptyset(&act.sa_mask);
        act.sa_flags = 0;
        if (sigaction(SIGILL, &act, &oldact) != 0) {
                /* Handler not installable: cannot probe safely, stay
                 * on the base implementation. */
                pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
                md5_rvv10_result = 0;
                __sync_synchronize();
                md5_rvv10_state = 2;
                return 0;
        }

        /* The ".option arch" prefix keeps the assembler happy even
         * when the compiler targets a -march without v.  The probe
         * mirrors the exact vector-state forms the kernel executes:
         * draft 0.7.1 cores decode the overlapping vsetvli encoding
         * with a different vtypei bit layout, and whether the decoded
         * form traps depends on the operand bits -- an e32/m1 probe
         * was observed to execute benignly on a C920 while the
         * kernel's e32/m4 form traps.  vsetivli does not exist in
         * 0.7.1 at all and is a second discriminator. */
        if (sigsetjmp(md5_rvv10_jmp, 1) == 0) {
                __asm__ volatile(".option push\n"
                                 ".option arch, +v\n"
                                 "vsetvli zero, zero, e32, m4, ta, ma\n"
                                 "vsetivli zero, 16, e32, m4, ta, ma\n"
                                 ".option pop");
                result = 1;
        } else {
                result = 0; /* draft / pre-1.0 vector hardware */
        }

        sigaction(SIGILL, &oldact, NULL);
        pthread_sigmask(SIG_SETMASK, &oldmask, NULL);

        md5_rvv10_result = result;
        __sync_synchronize();
        md5_rvv10_state = 2;
        return result;
}

#endif /* HAVE_RVV */

DEFINE_INTERFACE_DISPATCHER(_md5_ctx_mgr_submit)
{
#if HAVE_RVV
        if ((getauxval(AT_HWCAP) & HWCAP_RV('V')) && md5_rvv10_probe())
                return PROVIDER_INFO(md5_ctx_mgr_submit_rvv);
#endif
        return PROVIDER_BASIC(_md5_ctx_mgr_submit);
}

DEFINE_INTERFACE_DISPATCHER(_md5_ctx_mgr_init)
{
#if HAVE_RVV
        if ((getauxval(AT_HWCAP) & HWCAP_RV('V')) && md5_rvv10_probe())
                return PROVIDER_INFO(md5_ctx_mgr_init_rvv);
#endif
        return PROVIDER_BASIC(_md5_ctx_mgr_init);
}

DEFINE_INTERFACE_DISPATCHER(_md5_ctx_mgr_flush)
{
#if HAVE_RVV
        if ((getauxval(AT_HWCAP) & HWCAP_RV('V')) && md5_rvv10_probe())
                return PROVIDER_INFO(md5_ctx_mgr_flush_rvv);
#endif
        return PROVIDER_BASIC(_md5_ctx_mgr_flush);
}
