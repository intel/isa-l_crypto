#                                               -*- Autoconf -*-
# Process this file with autoconf to produce a configure script.

AC_PREREQ(2.69)
AC_INIT([libisal_crypto],
        [2.26.1],
        [https://github.com/intel/isa-l_crypto/issues],
        [isa-l_crypto])
AC_CONFIG_SRCDIR([])
AC_CONFIG_AUX_DIR([build-aux])
AM_INIT_AUTOMAKE([
	foreign
	1.11
	-Wall
	-Wno-portability
	silent-rules
	tar-pax
	no-dist-gzip
	dist-xz
	subdir-objects
])
AM_PROG_AS

AC_CANONICAL_HOST
CPU=""
AS_CASE([$host_cpu],
  [x86_64], [CPU="x86_64"],
  [amd64], [CPU="x86_64"],
  [aarch64], [CPU="aarch64"],
  [arm64], [CPU="aarch64"],
  [riscv64], [CPU="riscv64"],
)
AM_CONDITIONAL([CPU_X86_64], [test "$CPU" = "x86_64"])
AM_CONDITIONAL([CPU_AARCH64], [test "$CPU" = "aarch64"])
AM_CONDITIONAL([CPU_RISCV64], [test "$CPU" = "riscv64"])
AM_CONDITIONAL([HAVE_RVV], [false])
AM_CONDITIONAL([HAVE_RISCV_ZVK], [false])
AM_CONDITIONAL([CPU_UNDEFINED], [test "x$CPU" = "x"])
AM_CONDITIONAL([SAFE_PARAM], [test x"$SAFE_PARAM" = x"yes"])

# Check for programs
# AC_PROG_CC_STDC is a functional macro that probes for C99/C89 support on
# autoconf < 2.70, but is a deprecated (warning-emitting) alias for AC_PROG_CC
# on autoconf >= 2.70, where AC_PROG_CC itself performs the standard probing.
m4_version_prereq([2.70], [AC_PROG_CC], [AC_PROG_CC_STDC])
AC_USE_SYSTEM_EXTENSIONS
AM_SILENT_RULES([yes])
LT_INIT
AC_PREFIX_DEFAULT([/usr])
AC_PROG_SED
AC_PROG_MKDIR_P

case "${CPU}" in

	x86_64)

		is_x86=yes
		;;

	riscv64)

		AC_MSG_CHECKING([whether compiler supports RISC-V Vector Extension (RVV)])
		AC_COMPILE_IFELSE(
			[AC_LANG_PROGRAM([], [
				__asm__ volatile(
					".option arch, +v\n"
					"vsetivli zero, 0, e8, m1, ta, ma\n"
				);
			])],
			[AC_DEFINE([HAVE_RVV], [1], [Enable RVV instructions])
			AM_CONDITIONAL([HAVE_RVV], [true]) rvv=yes],
			[AC_DEFINE([HAVE_RVV], [0], [Disable RVV instructions])
			AM_CONDITIONAL([HAVE_RVV], [false]) rvv=no]
		)
		AC_MSG_RESULT([$rvv])
		if test x"$rvv" = x"yes"; then
			AC_MSG_CHECKING([whether compiler and linker support RISC-V ZVk instructions])
			AC_LINK_IFELSE(
				[AC_LANG_PROGRAM([], [
					__asm__ volatile(
						".option arch, +v\n"
						".option arch, +zvbb\n"
						".option arch, +zvkb\n"
						".option arch, +zvkned\n"
						".option arch, +zvkg\n"
						"vsetivli zero, 4, e32, m1, ta, ma\n"
						"vbrev8.v v0, v1\n"
						"vrev8.v v0, v1\n"
						"vaesz.vs v0, v1\n"
						"vghsh.vv v0, v1, v2\n"
					);
				])],
				[AC_DEFINE([HAVE_RISCV_ZVK], [1], [Enable RISC-V ZVk instructions])
				AM_CONDITIONAL([HAVE_RISCV_ZVK], [true]) riscv_zvk=yes],
				[AC_DEFINE([HAVE_RISCV_ZVK], [0], [Disable RISC-V ZVk instructions])
				AM_CONDITIONAL([HAVE_RISCV_ZVK], [false]) riscv_zvk=no]
			)
			AC_MSG_RESULT([$riscv_zvk])
		else
			AC_DEFINE([HAVE_RISCV_ZVK], [0], [Disable RISC-V ZVk instructions])
		fi
		is_x86=no
		;;

	*)
		is_x86=no

esac

# Options
AC_ARG_ENABLE([debug],
        AS_HELP_STRING([--enable-debug], [enable debug messages @<:@default=disabled@:>@]),
        [], [enable_debug=no])
AS_IF([test "x$enable_debug" = "xyes"], [
        AC_DEFINE(ENABLE_DEBUG, [1], [Debug messages.])
])

AC_ARG_ENABLE([fips-mode],
        AS_HELP_STRING([--enable-fips-mode], [enable FIPS mode @<:@default=disabled@:>@]),
        [enable_fips_mode=yes], [enable_fips_mode=no])
AS_IF([test "x$enable_fips_mode" = "xyes"], [
        AC_DEFINE(FIPS_MODE, [1], [FIPS mode.])
])

AC_ARG_ENABLE([safe-data],
        AS_HELP_STRING([--disable-safe-data], [clear sensitive data @<:@default=enabled@:>@]),
        [safe_data=no], [safe_data=yes])
AS_IF([test "x$safe_data" = "xyes"], [
        AC_DEFINE(SAFE_DATA, [1], [Clear sensitive data.])
])

AC_ARG_ENABLE([safe-param],
        AS_HELP_STRING([--disable-safe-param], [enable parameter checking @<:@default=enabled@:>@]),
        [safe_param=no], [safe_param=yes])
AS_IF([test "x$safe_param" = "xyes"], [
        AC_DEFINE(SAFE_PARAM, [1], [Enable parameter checking.])
])

if test x"$CPU" = x"aarch64"; then
   AC_ARG_ENABLE([sve2],
        AS_HELP_STRING([--disable-sve2], [disable usage of SVE2]),
        , enable_sve2=yes)
   if test "$enable_sve2" = "yes"; then
      AC_MSG_CHECKING([whether compiler supports sve2])
      AC_COMPILE_IFELSE([AC_LANG_PROGRAM([],
                                         [asm(".arch armv8.2-a+sve2");])],
                        [cc_support_sve2=yes],
                        [cc_support_sve2=no])
      if test x"$cc_support_sve2" = xyes ; then
         AC_MSG_RESULT([yes])
      else
         AC_MSG_RESULT([no])
         AC_MSG_ERROR([upgrade your compiler to support SVE2, or run "./configure --disable-sve2"])
      fi
   else
	 AC_DEFINE(NO_SVE2, 1, [Define to 1 if the compiler does not supports SVE2.])
   fi
fi

# If this build is for x86, look for nasm
if test x"$is_x86" = x"yes"; then
  AC_MSG_CHECKING([whether Intel CET is enabled])
  AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[]], [[
#ifndef __CET__
# error CET is not enabled
#endif]])],[AC_MSG_RESULT([yes])
                  intel_cet_enabled=yes],[AC_MSG_RESULT([no])
                  intel_cet_enabled=no])
AS_IF([test "x$intel_cet_enabled" = "xyes"], [
        AC_DEFINE(INTEL_CET_ENABLED, [1], [Intel CET enabled.])
])

# check if LD -z options are supported
LDFLAGS="\
-Wl,-z,noexecstack \
-Wl,-z,relro \
-Wl,-z,now \
"
AC_MSG_CHECKING([if $LD supports $LDFLAGS])
AC_LINK_IFELSE([AC_LANG_PROGRAM([[]], [[
int main(int argc, char **argv)
{
       return 0;
}]])],
       [AC_MSG_RESULT([yes])],
       [AC_MSG_RESULT([no])
               LDFLAGS=""]
)

  # Pick NASM assembler
  if test x"$AS" = x""; then
    # Check for nasm and nasm features
    nasm_feature_level=0
    AC_CHECK_PROG(HAVE_NASM, nasm, yes, no)
    if test "$HAVE_NASM" = "yes"; then
       nasm_feature_level=1
    else
       AC_MSG_RESULT([no nasm])
    fi

    if test x"$nasm_feature_level" = x"1"; then
      AC_MSG_CHECKING([for modern nasm])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[pblendvb xmm2, xmm1;]])])
      sed -i -e '/pblendvb/!d' conftest.c
      if nasm -f elf64 conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        nasm_feature_level=4
      else
        AC_MSG_RESULT([no])
      fi
    fi
    if test x"$nasm_feature_level" = x"4"; then
      AC_MSG_CHECKING([for optional nasm AVX512 support])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[vinserti32x8 zmm0, ymm1, 1;]])])
      sed -i -e '/vinsert/!d' conftest.c
      if nasm -f elf64  conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        nasm_feature_level=6
      else
        AC_MSG_RESULT([no])
      fi
    fi
    if test x"$nasm_feature_level" = x"6"; then
      AC_MSG_CHECKING([for additional nasm AVX512 support])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[vpcompressb zmm0 {k1}, zmm1;]])])
      sed -i -e '/vpcompressb/!d' conftest.c
      if nasm -f elf64  conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        nasm_feature_level=10
      else
        AC_MSG_RESULT([no])
      fi
    fi

    AC_MSG_CHECKING([for optional nasm SHA512-NI support (NASM >= 2.16.02)])
    nasm_ver=$(nasm -v 2>/dev/null | cut -d " " -f 3)
    nasm_major=$(echo "$nasm_ver" | cut -d "." -f 1)
    nasm_minor=$(echo "$nasm_ver" | cut -d "." -f 2 | cut -c 1-2)
    nasm_rev=$(echo "$nasm_ver" | cut -d "." -f 3 | cut -c 1-2)
    nasm_numeric=$(expr ${nasm_major:-0} \* 10000 + ${nasm_minor:-0} \* 100 + ${nasm_rev:-0})
    nasm_min_sha512ni=$(expr 2 \* 10000 + 16 \* 100 + 2)
    if test $nasm_numeric -ge $nasm_min_sha512ni; then
      AC_MSG_RESULT([yes])
      as_knows_sha512ni=yes
    else
      AC_MSG_RESULT([no])
    fi

    AS=nasm
    as_feature_level=$nasm_feature_level

  else
    # Check for $AS supported features
    as_feature_level=0
    AC_CHECK_PROG(HAVE_AS, $AS, yes, no)
    if test "$HAVE_AS" = "yes"; then
       as_feature_level=1
    else
       AC_MSG_ERROR([no $AS])
    fi

    if test x"$as_feature_level" = x"1"; then
      AC_MSG_CHECKING([for modern $AS])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[pblendvb xmm2, xmm1;]])])
      sed -i -e '/pblendvb/!d' conftest.c
      if $AS -f elf64 conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        as_feature_level=4
      else
        AC_MSG_RESULT([no])
      fi
    fi
    if test x"$as_feature_level" = x"4"; then
      AC_MSG_CHECKING([for optional as AVX512 support])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[vinserti32x8 zmm0, ymm1, 1;]])])
      sed -i -e '/vinsert/!d' conftest.c
      if $AS -f elf64  conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        as_feature_level=6
      else
        AC_MSG_RESULT([no])
      fi
    fi
    if test x"$as_feature_level" = x"6"; then
      AC_MSG_CHECKING([for additional as AVX512 support])
      AC_LANG_CONFTEST([AC_LANG_SOURCE([[vpcompressb zmm0 {k1}, zmm1;]])])
      sed -i -e '/vpcompressb/!d' conftest.c
      if $AS -f elf64  conftest.c 2> /dev/null; then
        AC_MSG_RESULT([yes])
        as_feature_level=10
      else
        AC_MSG_RESULT([no])
      fi
    fi

    AC_MSG_CHECKING([for optional nasm SHA512-NI support (NASM >= 2.16.02)])
    nasm_ver=$(nasm -v 2>/dev/null | cut -d " " -f 3)
    nasm_major=$(echo "$nasm_ver" | cut -d "." -f 1)
    nasm_minor=$(echo "$nasm_ver" | cut -d "." -f 2 | cut -c 1-2)
    nasm_rev=$(echo "$nasm_ver" | cut -d "." -f 3 | cut -c 1-2)
    nasm_numeric=$(expr ${nasm_major:-0} \* 10000 + ${nasm_minor:-0} \* 100 + ${nasm_rev:-0})
    nasm_min_sha512ni=$(expr 2 \* 10000 + 16 \* 100 + 2)
    if test $nasm_numeric -ge $nasm_min_sha512ni; then
      AC_MSG_RESULT([yes])
      as_knows_sha512ni=yes
    else
      AC_MSG_RESULT([no])
    fi

  fi

  nasm_min_req=$(expr 2 \* 10000 + 14 \* 100 + 1)
  if test $nasm_numeric -lt $nasm_min_req ; then
    AC_MSG_ERROR([No modern nasm found as required. Nasm should be v2.14.01 or later.])
  fi

  if test x"$as_knows_sha512ni" = x"yes"; then
    AC_DEFINE(HAVE_AS_KNOWS_SHA512NI, [1], [Assembler can do SHA521NI.])
    have_as_knows_sha512ni=yes
  else
    AC_MSG_RESULT([Assembler does not understand SHA512NI opcodes.  Consider upgrading for best performance.])
  fi

  case $host_os in
       *linux*)  arch=linux   asm_args="-f elf64";;
       *darwin*) arch=darwin  asm_args="-f macho64 --prefix=_ ";;
       *netbsd*) arch=netbsd  asm_args="-f elf64";;
       *mingw*)  arch=mingw   asm_args="-f win64";;
       *)        arch=unknown asm_args="-f elf64";;
  esac

  AM_CONDITIONAL(SAFE_DATA, test x"$SAFE_DATA" = x"yes")
  AM_CONDITIONAL(FIPS_MODE, test x"$FIPS_MODE" = x"yes")
  AM_CONDITIONAL(USE_NASM, test x"$AS" = x"nasm")
  AM_CONDITIONAL(WITH_SHA512NI, test x"$have_as_knows_sha512ni" = x"yes")
  AC_SUBST([asm_args])
  AM_CONDITIONAL(DARWIN, test x"$arch" = x"darwin")
  AC_MSG_RESULT([Using $AS args target "$arch" "$asm_args"])
else
  # Disable below conditionals if not x86
  AM_CONDITIONAL(SAFE_DATA, test "x" = "y")
  AM_CONDITIONAL(FIPS_MODE, test "x" = "y")
  AM_CONDITIONAL(USE_NASM, test "x" = "y")
  AM_CONDITIONAL(WITH_SHA512NI, test "x" = "y")
  AM_CONDITIONAL(DARWIN, test "x" = "y")
fi

# Check for header files
AC_CHECK_HEADERS([limits.h stdint.h stdlib.h string.h])

# Check if OpenSSL provides SM3 (some distributions build OpenSSL with no-sm3)
AC_CHECK_DECL([EVP_sm3], [have_openssl_sm3=yes], [have_openssl_sm3=no],
	      [[#include <openssl/evp.h>]])
AM_CONDITIONAL([HAVE_OPENSSL_SM3], [test x"$have_openssl_sm3" = x"yes"])

# Checks for typedefs, structures, and compiler characteristics.
AC_C_INLINE
AC_TYPE_SIZE_T
AC_TYPE_UINT16_T
AC_TYPE_UINT32_T
AC_TYPE_UINT64_T
AC_TYPE_UINT8_T

# Checks for library functions.
AC_FUNC_MALLOC  # Used only in tests
AC_CHECK_FUNCS([memmove memset explicit_bzero])

my_CFLAGS="\
-Wall \
-fPIC \
-Wchar-subscripts \
-Wformat-security \
-Wnested-externs \
-Wpointer-arith \
-Wshadow \
-Wstrict-prototypes \
-Wtype-limits \
-fstack-protector \
-DNO_COMPAT_ISAL_CRYPTO_API_2_24
"

# Use _FORTIFY_SOURCE=3 where it is actually effective (it adds runtime checks
# even when the compiler can statically prove safety); fall back to =2.
#
# Level 3 needs support from both the compiler and the target libc, so the
# compiler version alone is not a usable signal: glibc only selects level 3
# from 2.35 with GCC >= 12 (or clang >= 9) and silently clamps to level 2
# otherwise, and musl provides no fortification at all. A GCC 12+ build against
# musl or an older glibc would therefore be told "yes" while the intended
# hardening is absent. Ask the target libc headers what they actually selected
# instead. This is a compile-only test, so it stays correct when cross
# compiling; -O2 is forced because fortification is inactive without
# optimization.
AC_MSG_CHECKING([whether _FORTIFY_SOURCE=3 is supported])
fortify_saved_CFLAGS="$CFLAGS"
CFLAGS="$CFLAGS -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3"
AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
#include <stdio.h>
#ifndef __USE_FORTIFY_LEVEL
# error libc does not support _FORTIFY_SOURCE
#endif
#if __USE_FORTIFY_LEVEL != 3
# error libc clamped _FORTIFY_SOURCE below level 3
#endif
]])],
    [fortify_level=3], [fortify_level=2])
CFLAGS="$fortify_saved_CFLAGS"
AS_IF([test "$fortify_level" = "3"],
      [AC_MSG_RESULT([yes])],
      [AC_MSG_RESULT([no, using _FORTIFY_SOURCE=2])])
my_CFLAGS="$my_CFLAGS -D_FORTIFY_SOURCE=$fortify_level"

AC_SUBST([my_CFLAGS])

AC_CONFIG_FILES([\
  Makefile\
  libisal_crypto.pc
])

AC_OUTPUT
AC_MSG_RESULT([
        $PACKAGE $VERSION
        =====

        prefix:                 ${prefix}
        sysconfdir:             ${sysconfdir}
        libdir:                 ${libdir}
        includedir:             ${includedir}

        compiler:               ${CC}
        cflags:                 ${CFLAGS}
        ldflags:                ${LDFLAGS}

        debug:                  ${enable_debug}
        safe_data:              ${safe_data}
        safe_param:             ${safe_param}
        FIPS mode:              ${enable_fips_mode}
])
