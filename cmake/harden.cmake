# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Hardening flags (STRUCTURE.md section 12), for GCC and Clang on Linux x86-64 and arm64. Every flag
# is tried first and left out where the compiler does not know it. test/ has a check that the
# result is in the binary (cmake/check_hardening.cmake).

if(HAPPYAES_SANITIZE)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

if(NOT HAPPYAES_HARDEN)
  return()
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  include(CheckCXXCompilerFlag)
  function(happyaes_add_flag flag)
    string(MAKE_C_IDENTIFIER "HAPPYAES_HAS${flag}" var)
    check_cxx_compiler_flag("${flag}" ${var})
    if(${var})
      add_compile_options("${flag}")
    endif()
  endfunction()

  happyaes_add_flag(-fstack-protector-strong)
  happyaes_add_flag(-fstack-clash-protection)
  if(HAPPYAES_TARGET_X86_64)
    happyaes_add_flag(-fcf-protection=full)  # IBT and shadow stack markers
  else()
    happyaes_add_flag(-mbranch-protection=standard)  # PAC and BTI
    add_link_options(-Wl,-z,force-bti)
  endif()

  # Checks of the C library on buffer sizes. Needs optimisation, clashes with the sanitizers, and
  # the distribution may define it already, hence -U first.
  if(NOT HAPPYAES_SANITIZE)
    add_compile_options("$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>" "$<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>")
  endif()

  # Position-independent executables, every symbol bound at load, read-only relocations, and a
  # stack that cannot be executed (on every compiler: Ubuntu's gcc does the first three by default).
  include(CheckPIESupported)
  check_pie_supported(LANGUAGES CXX)
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
  string(APPEND CMAKE_EXE_LINKER_FLAGS " -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack")
endif()
