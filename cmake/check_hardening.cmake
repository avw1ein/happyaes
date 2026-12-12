# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Checks that the program carries the hardening of STRUCTURE.md section 12: that the build did what
# cmake/harden.cmake says, not just that the flags were passed.
#   ELF (Linux): position independent, non-executable stack, read-only relocations, bound at load,
#                stack protector, and IBT and shadow stack (x86-64) or BTI and PAC code (arm64).
#
#   With -DSTATIC=ON the ELF must be a static PIE: no interpreter and no library it needs.
#   On arm64 -DBTI=ON|OFF says whether the toolchain gives the BTI marker (HAPPYAES_BTI of
#   cmake/harden.cmake); the program must carry it exactly then.
#
#   cmake -DBINARY=<file> [-DSTATIC=ON|OFF] [-DBTI=ON|OFF] [-DREADELF=<readelf>] [-DOBJDUMP=<objdump of the target>] -P check_hardening.cmake

function(fail what)
  message(FATAL_ERROR "${BINARY}: ${what}")
endfunction()

file(READ "${BINARY}" head HEX LIMIT 4096)
string(SUBSTRING "${head}" 0 8 magic)

if(magic STREQUAL "7f454c46")
  find_program(READELF readelf)
  if(NOT READELF)
    fail("readelf not found")
  endif()
  function(readelf_out out)
    execute_process(COMMAND "${READELF}" ${ARGN} "${BINARY}" OUTPUT_VARIABLE text RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
      fail("readelf ${ARGN} failed")
    endif()
    set(${out} "${text}" PARENT_SCOPE)
  endfunction()

  readelf_out(header -h)
  if(NOT header MATCHES "Type: +DYN")
    fail("not a position-independent executable")
  endif()
  readelf_out(segments -lW)
  if(NOT segments MATCHES "GNU_STACK[^\n]* RW  ")
    fail("the stack is executable or GNU_STACK is missing")
  endif()
  if(NOT segments MATCHES "GNU_RELRO")
    fail("no read-only relocations (GNU_RELRO)")
  endif()
  if(STATIC)
    if(segments MATCHES "INTERP")
      fail("not a static executable: it asks for a dynamic loader")
    endif()
  endif()
  readelf_out(dynamic -dW)
  if(STATIC AND dynamic MATCHES "NEEDED")
    fail("not a static executable: it needs shared libraries")
  endif()
  if(NOT dynamic MATCHES "BIND_NOW|FLAGS[^\n]*NOW")
    fail("symbols are not bound at load (-z now)")
  endif()
  readelf_out(symbols -sW)
  if(NOT symbols MATCHES "__stack_chk_fail")
    fail("no stack protector")
  endif()
  readelf_out(notes -n)
  if(header MATCHES "X86-64")
    if(NOT notes MATCHES "IBT" OR NOT notes MATCHES "SHSTK")
      fail("no IBT and SHSTK markers (-fcf-protection)")
    endif()
  elseif(header MATCHES "AArch64")
    if(BTI AND NOT notes MATCHES "BTI")
      fail("no BTI GNU property note, although this toolchain gives one (-mbranch-protection)")
    endif()
    if(NOT BTI AND notes MATCHES "BTI")
      fail("a BTI GNU property note, although the C library of this toolchain has no BTI: a CPU with BTI stops the program (-z force-bti?)")
    endif()
    find_program(OBJDUMP objdump)
    if(NOT OBJDUMP)
      fail("objdump not found")
    endif()
    execute_process(COMMAND "${OBJDUMP}" -d "${BINARY}" OUTPUT_VARIABLE code RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0 OR NOT code MATCHES "[ \t]bti[ \t]+[cjf]")
      fail("no BTI landing pads in the code (-mbranch-protection)")
    endif()
    if(NOT code MATCHES "[ \t]paciasp")
      fail("no pointer authentication in the code (-mbranch-protection)")
    endif()
  else()
    fail("neither x86-64 nor arm64")
  endif()
  message(STATUS "hardening: ELF ok")

else()
  fail("not an ELF file")
endif()
