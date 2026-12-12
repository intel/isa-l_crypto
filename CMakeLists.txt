# cmake-format: off
# Copyright (c) 2025, Intel Corporation
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
#     * Redistributions of source code must retain the above copyright notice,
#       this list of conditions and the following disclaimer.
#     * Redistributions in binary form must reproduce the above copyright
#       notice, this list of conditions and the following disclaimer in the
#       documentation and/or other materials provided with the distribution.
#     * Neither the name of Intel Corporation nor the names of its contributors
#       may be used to endorse or promote products derived from this software
#       without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
# cmake-format: on
cmake_minimum_required(VERSION 3.12)
cmake_policy(VERSION 3.12)

project(ISA-L-Crypto
    VERSION 2.26.1
    DESCRIPTION "Intel's ISA-L Crypto (Intelligent Storage Acceleration Library - Cryptographic Functions)"
    LANGUAGES C
)

# CMAKE_REQUIRED_QUIET may be passed by a parent project (e.g. via FetchContent);
# reference it here so CMake does not warn about an unused manually-specified variable.
set(CMAKE_REQUIRED_QUIET ${CMAKE_REQUIRED_QUIET})

# Enable appropriate assembler based on architecture
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
    # Set the NASM object format BEFORE enabling the language: CMake expands
    # "-f ${CMAKE_ASM_NASM_OBJECT_FORMAT}" into the compile rule at
    # enable_language() time. Its auto-detected default can wrongly be win32 on
    # Windows (CMAKE_SYSTEM_PROCESSOR is "AMD64", not "x86_64", and the C pointer
    # size may not be visible yet), which would override the intended -f win64.
    if(WIN32)
        set(CMAKE_ASM_NASM_OBJECT_FORMAT win64)
    else()
        set(CMAKE_ASM_NASM_OBJECT_FORMAT elf64)
    endif()
    enable_language(ASM_NASM)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
    # ARM uses GAS assembler (.S files)
    enable_language(ASM)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "riscv64")
    # RISC-V uses GAS assembler (.S files)
    enable_language(ASM)
endif()

# Windows: raise the object file path limit (default 250). Object files of
# tests built from the top directory are named after their full source path
# (e.g. <target>.dir/mh_sha1_murmur3_x64_128/mh_sha1_murmur3_x64_128_update_test.c.obj),
# so deep build directories, such as CI workspaces, exceed the default limit.
if(WIN32)
    set(CMAKE_OBJECT_PATH_MAX 512)
endif()

# Set default build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Detect processor architecture
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
    set(CPU_X86_64 ON)
    set(ARCH_DEF "x86_64")
    message(STATUS "Building for x86_64 architecture")
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64" OR CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64")
    set(CPU_AARCH64 ON)
    set(ARCH_DEF "aarch64")
    message(STATUS "Building for aarch64 architecture")
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "riscv64")
    set(CPU_RISCV64 ON)
    set(ARCH_DEF "riscv64")
    message(STATUS "Building for riscv64 architecture")
else()
    set(CPU_UNDEFINED ON)
    message(STATUS "Building for undefined/generic architecture")
endif()

# Options
option(BUILD_SHARED_LIBS "Build shared libraries" ON)
option(BUILD_TESTS "Build test applications" ON)
option(BUILD_PERF "Build performance applications" ON)
option(SAFE_DATA "Clear memory of sensitive data" ON)
option(SAFE_PARAM "Enable parameter checking" ON)
option(FIPS_MODE "Enable FIPS mode" OFF)

# Compiler and assembler setup
if(CPU_X86_64)
    # Configure NASM flags (object format is set via CMAKE_ASM_NASM_OBJECT_FORMAT)
    if(WIN32)
        set(CMAKE_ASM_NASM_FLAGS "-D WINDOWS")
    else()
        set(CMAKE_ASM_NASM_FLAGS "-D LINUX")
    endif()
    set(USE_NASM ON)

    set(NASM_VERSION_REQUIRED "2.14.01")
    set(NASM_VERSION_SHA512NI "2.16.02")
    set(NASM_KNOWS_SHA512NI OFF)

    execute_process(
        COMMAND "${CMAKE_ASM_NASM_COMPILER}" -v
        OUTPUT_VARIABLE NASM_VERSION_OUTPUT
        OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    string(REGEX MATCH "NASM version ([0-9]+\\.[0-9]+(\\.[0-9]+)?)" NASM_VERSION
                 "${NASM_VERSION_OUTPUT}")
    if(NASM_VERSION)
        if(${CMAKE_MATCH_1} VERSION_LESS ${NASM_VERSION_REQUIRED})
            message(FATAL_ERROR "NASM version must be at least ${NASM_VERSION_REQUIRED}!")
        endif()
        message(STATUS "NASM version: ${CMAKE_MATCH_1}")
        if(${CMAKE_MATCH_1} VERSION_LESS ${NASM_VERSION_SHA512NI})
            message(NOTICE "Minimum required NASM version for SHA512-NI: ${NASM_VERSION_SHA512NI}. SHA512-NI code not compiled - update NASM.")
        else()
            set(NASM_KNOWS_SHA512NI ON)
        endif()
    else()
        message(WARNING "Could not parse NASM version string: ${NASM_VERSION_OUTPUT}.\nPlease, be sure that ${CMAKE_ASM_NASM_COMPILER} version is >= ${NASM_VERSION_REQUIRED}")
    endif()

# The RISC-V implementation can use RVV when the compiler supports emitting
# it. Runtime dispatch still checks the target CPU's HWCAP bits before use.
elseif(CPU_RISCV64)
    include(CheckCSourceCompiles)
    check_c_source_compiles(
        [[
        int main(void) {
            __asm__ volatile(".option arch, +v; vsetivli zero, 0, e8, m1, ta, ma");
            return 0;
        }
        ]]
        ISAL_COMPILER_SUPPORTS_RVV
    )
    if(ISAL_COMPILER_SUPPORTS_RVV)
        set(HAVE_RVV 1)
        message(STATUS "RISC-V Vector Extension (RVV): supported")
    else()
        set(HAVE_RVV 0)
        message(STATUS "RISC-V Vector Extension (RVV): not supported")
    endif()
    add_compile_definitions(HAVE_RVV=${HAVE_RVV})

    # vrol is provided by Zvbb and by its subset Zvkb. The md5_mb Zvbb kernel
    # variant is only built when the assembler understands the instruction
    # (matching the autotools build); at run time the manager probes the CPU
    # and falls back to the generic RVV kernel when the core lacks it.
    set(HAVE_ZVBB 0)
    if(ISAL_COMPILER_SUPPORTS_RVV)
        # Compile-only probe, matching AC_COMPILE_IFELSE in configure.ac:
        # ".option arch, +zvbb" records the extension in the object's
        # .riscv.attributes, and linking a full executable against crt
        # objects built without Zvbb can fail even when the assembler
        # itself supports vrol. Building a static library skips the link
        # step, so only assembly support is tested.
        if(DEFINED CMAKE_TRY_COMPILE_TARGET_TYPE)
            set(ZVBB_TARGET_TYPE_SAVED "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
        endif()
        set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
        check_c_source_compiles(
            [[
            int main(void) {
                __asm__ volatile(".option push; .option arch, +v; .option arch, +zvbb; vsetvli zero, zero, e32, m1, ta, ma; vrol.vx v0, v0, t0; .option pop");
                return 0;
            }
            ]]
            ISAL_ASSEMBLER_SUPPORTS_ZVBB
        )
        if(DEFINED ZVBB_TARGET_TYPE_SAVED)
            set(CMAKE_TRY_COMPILE_TARGET_TYPE "${ZVBB_TARGET_TYPE_SAVED}")
            unset(ZVBB_TARGET_TYPE_SAVED)
        else()
            unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
        endif()
        if(ISAL_ASSEMBLER_SUPPORTS_ZVBB)
            set(HAVE_ZVBB 1)
            message(STATUS "RISC-V Zvbb/Zvkb vector rotate (vrol): supported")
        else()
            message(STATUS "RISC-V Zvbb/Zvkb vector rotate (vrol): not supported")
        endif()
    endif()
    add_compile_definitions(HAVE_ZVBB=${HAVE_ZVBB})

    set(CMAKE_ASM_FLAGS "${CMAKE_C_FLAGS} -D__ASSEMBLY__")

elseif(CPU_AARCH64)
    # Configure ASM for ARM (uses GAS with .S files)
    set(CMAKE_ASM_FLAGS "${CMAKE_C_FLAGS} -D__ASSEMBLY__")
endif()

# Set include directories
set(ISAL_CRYPTO_INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Initialize EXTERN_HEADERS list
set(EXTERN_HEADERS)

# Compiler flags
if(ARCH_DEF)
    add_compile_definitions(${ARCH_DEF})
endif()

# Add common compiler flags
if(NOT MSVC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wchar-subscripts -Wformat-security -Wnested-externs -Wpointer-arith -Wshadow -Wstrict-prototypes -Wtype-limits")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-protector -D_FORTIFY_SOURCE=2")

    # Position independent code for shared libraries
    if(BUILD_SHARED_LIBS)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fPIC")
    endif()
endif()

# Intel CET (Control-flow Enforcement Technology) hardening, matching the
# autotools build (configure.ac / make.inc). All three parts are required:
#   -fcf-protection=full  makes the compiler emit ENDBR in C objects
#   INTEL_CET_ENABLED     makes the assembly emit the .note.gnu.property marker
#   -z ibt,shstk          keeps the property in the output and, for IBT, makes
#                         the linker emit an ENDBR-bearing .plt.sec
# Omitting any of them silently produces a binary without CET protection.
if(CPU_X86_64 AND NOT MSVC AND NOT WIN32)
    include(CheckCSourceCompiles)
    set(CET_C_FLAGS "-fcf-protection=full")
    set(CET_LINKER_FLAGS "-Wl,-z,ibt -Wl,-z,shstk -Wl,-z,cet-report=error")

    set(CMAKE_REQUIRED_FLAGS_SAVED "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} ${CET_C_FLAGS} ${CET_LINKER_FLAGS}")

    # try_compile() honours CMAKE_TRY_COMPILE_TARGET_TYPE. A cross toolchain
    # setting it to STATIC_LIBRARY would skip the link step, so the probe would
    # succeed on __CET__ alone and the -z options would stay untested until the
    # first real shared library or executable link failed. Force an executable
    # so the linker is exercised too.
    if(DEFINED CMAKE_TRY_COMPILE_TARGET_TYPE)
        set(CET_TARGET_TYPE_SAVED "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
    endif()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)

    check_c_source_compiles("
#ifndef __CET__
#error CET is not enabled
#endif
int main(void) { return 0; }"
        INTEL_CET_ENABLED)

    if(DEFINED CET_TARGET_TYPE_SAVED)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE "${CET_TARGET_TYPE_SAVED}")
        unset(CET_TARGET_TYPE_SAVED)
    else()
        unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
    endif()
    set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS_SAVED}")

    if(INTEL_CET_ENABLED)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${CET_C_FLAGS}")
        foreach(target_type EXE SHARED MODULE)
            set(CMAKE_${target_type}_LINKER_FLAGS "${CMAKE_${target_type}_LINKER_FLAGS} ${CET_LINKER_FLAGS}")
        endforeach()
        if(USE_NASM)
            set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -DINTEL_CET_ENABLED")
        endif()
        message(STATUS "Intel CET enabled")
    else()
        message(STATUS "Intel CET not supported by the toolchain - disabled")
    endif()
endif()

# Add NO_COMPAT_ISAL_CRYPTO_API_2_24 define
add_compile_definitions(NO_COMPAT_ISAL_CRYPTO_API_2_24)

# Optional features
if(SAFE_DATA)
    add_compile_definitions(SAFE_DATA)
    if(USE_NASM)
        set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -DSAFE_DATA")
    endif()
endif()

if(SAFE_PARAM)
    add_compile_definitions(SAFE_PARAM)
    if(USE_NASM)
        set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -DSAFE_PARAM")
    endif()
endif()

if(FIPS_MODE)
    add_compile_definitions(FIPS_MODE)
    if(USE_NASM)
        set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -DFIPS_MODE")
    endif()
endif()

if(NASM_KNOWS_SHA512NI)
    add_compile_definitions(HAVE_AS_KNOWS_SHA512NI)
    set(CMAKE_ASM_NASM_FLAGS "${CMAKE_ASM_NASM_FLAGS} -DHAVE_AS_KNOWS_SHA512NI")
endif()

# Library version (semantic versioning)
set(LIBISAL_CRYPTO_CURRENT 2)
set(LIBISAL_CRYPTO_REVISION 26)
set(LIBISAL_CRYPTO_AGE 0)

# Include CMake modules for each library component
include(cmake/md5_mb.cmake)
include(cmake/sha1_mb.cmake)
include(cmake/sha256_mb.cmake)
include(cmake/sha512_mb.cmake)
include(cmake/sm3_mb.cmake)
include(cmake/mh_sha1.cmake)
include(cmake/mh_sha256.cmake)
include(cmake/mh_sha1_murmur3_x64_128.cmake)
include(cmake/rolling_hash.cmake)
include(cmake/misc.cmake)

# Include AES only for x86 and aarch64
if(CPU_X86_64 OR CPU_AARCH64)
    include(cmake/aes.cmake)
endif()

include(cmake/fips.cmake)

# Add common headers (only public API headers)
list(APPEND EXTERN_HEADERS include/isa-l_crypto/types.h)

# Windows .def file for symbol exports (only needed on Windows)
if(WIN32)
    set(ISAL_CRYPTO_DEF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/isa-l_crypto.def)
endif()

# Create the main ISA-L Crypto library
if(WIN32)
    add_library(isal_crypto
        ${MD5_MB_SOURCES}
        ${SHA1_MB_SOURCES}
        ${SHA256_MB_SOURCES}
        ${SHA512_MB_SOURCES}
        ${SM3_MB_SOURCES}
        ${MH_SHA1_SOURCES}
        ${MH_SHA256_SOURCES}
        ${MH_SHA1_MURMUR3_SOURCES}
        ${ROLLING_HASH_SOURCES}
        ${MISC_SOURCES}
        ${AES_SOURCES}
        ${FIPS_SOURCES}
        ${ISAL_CRYPTO_DEF_FILE}
    )
else()
    add_library(isal_crypto
        ${MD5_MB_SOURCES}
        ${SHA1_MB_SOURCES}
        ${SHA256_MB_SOURCES}
        ${SHA512_MB_SOURCES}
        ${SM3_MB_SOURCES}
        ${MH_SHA1_SOURCES}
        ${MH_SHA256_SOURCES}
        ${MH_SHA1_MURMUR3_SOURCES}
        ${ROLLING_HASH_SOURCES}
        ${MISC_SOURCES}
        ${AES_SOURCES}
        ${FIPS_SOURCES}
    )
endif()

# Remove duplicate headers from EXTERN_HEADERS list
list(REMOVE_DUPLICATES EXTERN_HEADERS)

# Set library properties
if(WIN32)
    set(ISAL_CRYPTO_OUTPUT_NAME "isa-l_crypto")
else()
    set(ISAL_CRYPTO_OUTPUT_NAME "isal_crypto")
endif()

set_target_properties(isal_crypto PROPERTIES
    VERSION ${LIBISAL_CRYPTO_CURRENT}.${LIBISAL_CRYPTO_REVISION}.${LIBISAL_CRYPTO_AGE}
    SOVERSION ${LIBISAL_CRYPTO_CURRENT}
    PUBLIC_HEADER "${EXTERN_HEADERS}"
    OUTPUT_NAME "${ISAL_CRYPTO_OUTPUT_NAME}"
)

if(WIN32)
    set_target_properties(isal_crypto PROPERTIES PREFIX "" IMPORT_PREFIX "")
endif()

# Configure include directories for NASM assembly files
if(USE_NASM)
    # Get all source files
    get_target_property(ALL_SOURCES isal_crypto SOURCES)

    # Filter and configure assembly files
    foreach(source IN LISTS ALL_SOURCES)
        if(source MATCHES "\\.asm$")
            get_filename_component(source_dir ${source} DIRECTORY)
            set_source_files_properties(${source} PROPERTIES
                INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR};${CMAKE_CURRENT_SOURCE_DIR}/${source_dir}")
        endif()
    endforeach()
endif()

# Include directories
target_include_directories(isal_crypto
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/isa-l_crypto
        ${CMAKE_CURRENT_SOURCE_DIR}/include/internal
        ${CMAKE_CURRENT_SOURCE_DIR}/aes
        ${CMAKE_CURRENT_SOURCE_DIR}/intel-ipsec-mb/lib
        ${CMAKE_CURRENT_SOURCE_DIR}/md5_mb
        ${CMAKE_CURRENT_SOURCE_DIR}/sha1_mb
        ${CMAKE_CURRENT_SOURCE_DIR}/sha256_mb
        ${CMAKE_CURRENT_SOURCE_DIR}/sha512_mb
        ${CMAKE_CURRENT_SOURCE_DIR}/sm3_mb
        ${CMAKE_CURRENT_SOURCE_DIR}/mh_sha1
        ${CMAKE_CURRENT_SOURCE_DIR}/mh_sha256
        ${CMAKE_CURRENT_SOURCE_DIR}/mh_sha1_murmur3_x64_128
        ${CMAKE_CURRENT_SOURCE_DIR}/rolling_hash
)

# Generate isa-l_crypto.h header
set(ISAL_CRYPTO_HEADER "${CMAKE_BINARY_DIR}/isa-l_crypto.h")
list(SORT EXTERN_HEADERS)
set(ISAL_CRYPTO_INCLUDES "")
foreach(HEADER ${EXTERN_HEADERS})
    string(REPLACE "include/" "" HEADER_PATH ${HEADER})
    string(APPEND ISAL_CRYPTO_INCLUDES "#include <${HEADER_PATH}>\n")
endforeach()

configure_file(${CMAKE_CURRENT_SOURCE_DIR}/cmake/isa-l_crypto.h.in ${ISAL_CRYPTO_HEADER} @ONLY)

# Install targets
include(GNUInstallDirs)

# Install library
install(TARGETS isal_crypto
    EXPORT ISALCryptoTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/isa-l_crypto
)

# Install generated header
install(FILES ${ISAL_CRYPTO_HEADER}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# Export targets
install(EXPORT ISALCryptoTargets
    FILE ISALCryptoTargets.cmake
    NAMESPACE ISALCrypto::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ISALCrypto
)

# Generate and install package config files
include(CMakePackageConfigHelpers)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ISALCryptoConfig.cmake.in"
    "${CMAKE_BINARY_DIR}/ISALCryptoConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ISALCrypto
)

write_basic_package_version_file(
    "${CMAKE_BINARY_DIR}/ISALCryptoConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_BINARY_DIR}/ISALCryptoConfig.cmake"
    "${CMAKE_BINARY_DIR}/ISALCryptoConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ISALCrypto
)

# Optional: Create pkg-config file
set(prefix ${CMAKE_INSTALL_PREFIX})
set(exec_prefix \${prefix})
set(libdir \${prefix}/${CMAKE_INSTALL_LIBDIR})
set(includedir \${prefix}/${CMAKE_INSTALL_INCLUDEDIR})
set(VERSION ${PROJECT_VERSION})

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/libisal_crypto.pc.in"
    "${CMAKE_BINARY_DIR}/libisal_crypto.pc"
    @ONLY
)

install(FILES "${CMAKE_BINARY_DIR}/libisal_crypto.pc"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

# add uninstall target
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/uninstall.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/uninstall.cmake"
    IMMEDIATE @ONLY)

add_custom_target(
    uninstall COMMAND ${CMAKE_COMMAND} -P
                      ${CMAKE_CURRENT_BINARY_DIR}/uninstall.cmake)

# add style and style-fix targets
include(cmake/style.cmake)

# Enable testing if BUILD_TESTS is ON
if(BUILD_TESTS)
    enable_testing()
    include(CTest)
endif()

# Print configuration summary
message(STATUS "")
message(STATUS "ISA-L Crypto Configuration Summary:")
message(STATUS "  Version:              ${PROJECT_VERSION}")
message(STATUS "  Build type:           ${CMAKE_BUILD_TYPE}")
message(STATUS "  Architecture:         ${ARCH_DEF}")
message(STATUS "  Shared libraries:     ${BUILD_SHARED_LIBS}")
message(STATUS "  Build tests:          ${BUILD_TESTS}")
message(STATUS "  Build perf apps:      ${BUILD_PERF}")
message(STATUS "  Safe data:            ${SAFE_DATA}")
message(STATUS "  Safe param:           ${SAFE_PARAM}")
message(STATUS "  FIPS mode:            ${FIPS_MODE}")
message(STATUS "  SHA512-NI support:    ${NASM_KNOWS_SHA512NI}")
message(STATUS "  Install prefix:       ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
