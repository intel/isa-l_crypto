# cmake-format: off
# Copyright (c) 2026, Intel Corporation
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

# Code style targets:
#   style      - check code style (runs tools/check_format.sh, same as CI)
#   style-fix  - fix code style issues in place (runs tools/format.sh)
#
# CI checks style with clang-format 18 and other versions format code
# differently, so the targets are only created when clang-format 18 is found.
# clang-format-18 is preferred, then clang-format if it is version 18.
# Override with -DCLANG_FORMAT=<name or path of clang-format 18>.

set(CLANG_FORMAT "" CACHE STRING
    "clang-format 18 for the style targets, name or path (default: clang-format-18, then clang-format)")

# Keep the user setting in CLANG_FORMAT and the program found in a separate
# variable, searched for on every configure, so that:
# - a name, e.g. -DCLANG_FORMAT=clang-format-18, is looked up in PATH
#   (find_program() on CLANG_FORMAT itself would treat it as a path
#   relative to the current directory)
# - a changed CLANG_FORMAT takes effect in an existing build directory
unset(CLANG_FORMAT_EXECUTABLE CACHE)
if(CLANG_FORMAT)
    find_program(CLANG_FORMAT_EXECUTABLE NAMES "${CLANG_FORMAT}")
    set(_clang_format_not_found "CLANG_FORMAT '${CLANG_FORMAT}' not found")
else()
    find_program(CLANG_FORMAT_EXECUTABLE NAMES clang-format-18 clang-format)
    set(_clang_format_not_found "clang-format 18 not found (set CLANG_FORMAT to its name or path)")
endif()
mark_as_advanced(CLANG_FORMAT_EXECUTABLE)

find_program(BASH_PROGRAM bash)

if(NOT BASH_PROGRAM)
    message(STATUS "bash not found - 'style' and 'style-fix' targets not available")
    return()
endif()

if(NOT CLANG_FORMAT_EXECUTABLE)
    message(STATUS "${_clang_format_not_found} - 'style' and 'style-fix' targets not available")
    return()
endif()

execute_process(
    COMMAND "${CLANG_FORMAT_EXECUTABLE}" --version
    RESULT_VARIABLE CLANG_FORMAT_RESULT
    OUTPUT_VARIABLE CLANG_FORMAT_VERSION_OUTPUT
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
string(REGEX MATCH "clang-format version ([0-9]+)" _clang_format_match "${CLANG_FORMAT_VERSION_OUTPUT}")
set(CLANG_FORMAT_VERSION_MAJOR "${CMAKE_MATCH_1}")

if(NOT CLANG_FORMAT_RESULT EQUAL 0 OR NOT CLANG_FORMAT_VERSION_MAJOR)
    message(STATUS "cannot get the version of '${CLANG_FORMAT_EXECUTABLE}' - "
                   "'style' and 'style-fix' targets not available")
    return()
endif()

if(NOT CLANG_FORMAT_VERSION_MAJOR STREQUAL "18")
    message(STATUS "clang-format 18 required, '${CLANG_FORMAT_EXECUTABLE}' is version "
                   "${CLANG_FORMAT_VERSION_MAJOR} (set CLANG_FORMAT to clang-format 18) - "
                   "'style' and 'style-fix' targets not available")
    return()
endif()

message(STATUS "clang-format 18 found: ${CLANG_FORMAT_EXECUTABLE} - 'style' and 'style-fix' targets available")

add_custom_target(style
    COMMAND ${CMAKE_COMMAND} -E env "CLANGFORMAT=${CLANG_FORMAT_EXECUTABLE}"
            "${BASH_PROGRAM}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/check_format.sh"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Checking code style"
    USES_TERMINAL
    VERBATIM
)

add_custom_target(style-fix
    COMMAND ${CMAKE_COMMAND} -E env "CLANGFORMAT=${CLANG_FORMAT_EXECUTABLE}"
            "${BASH_PROGRAM}" "${CMAKE_CURRENT_SOURCE_DIR}/tools/format.sh"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Fixing code style"
    USES_TERMINAL
    VERBATIM
)
