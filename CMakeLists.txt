# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Build:  cmake --preset default && cmake --build --preset default && ctest --preset default

cmake_minimum_required(VERSION 3.16)
project(HappyAES LANGUAGES CXX)

# Linux on x86-64 or arm64. The architecture is asked of the compiler, not of CMAKE_SYSTEM_PROCESSOR,
# which names the machine of the build; an arm64 build on x86-64 is a cross build (the preset arm64).
include(CheckCXXSourceCompiles)
check_cxx_source_compiles("#ifndef __x86_64__\n#error not x86-64\n#endif\nint main() { return 0; }" HAPPYAES_TARGET_X86_64)
check_cxx_source_compiles("#ifndef __aarch64__\n#error not arm64\n#endif\nint main() { return 0; }" HAPPYAES_TARGET_ARM64)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT (HAPPYAES_TARGET_X86_64 OR HAPPYAES_TARGET_ARM64))
  message(FATAL_ERROR "HappyAES builds for Linux on x86-64 and arm64 only")
endif()

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(HAPPYAES_WERROR "Treat compiler warnings as errors" OFF)
option(HAPPYAES_BUILD_TESTS "Build the tests" ON)
option(HAPPYAES_HARDEN "Compile and link with the hardening flags of STRUCTURE.md section 12" ON)
set(HAPPYAES_OPT_LEVEL "2" CACHE STRING "Optimisation level (-O<level>) of the Release build; the constant-time checks run it at 0, 2 and 3")
option(HAPPYAES_TIMING_TESTS "Add the statistical timing test ct_timing (takes seconds and is sensitive to a busy machine)" OFF)
set(HAPPYAES_TIMING_SCALE "1" CACHE STRING "Sample multiplier of ct_timing; 10 for a long run")
option(HAPPYAES_STATIC "Link the program statically (a static PIE: no library of the system is needed at run time). The tests that need the dynamic loader (the preloaded residue scan) are left out" OFF)
option(HAPPYAES_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC and Clang)" OFF)
option(HAPPYAES_HW_AES "Build the AES code for the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses where the CPU has them; OFF builds the portable bitsliced AES only" ON)
set(HAPPYAES_REGENERATE_UNICODE "" CACHE PATH
    "Directory with the Unicode data files of the pinned version (tools/fetch_ucd.sh fills it); adds the targets regenerate_unicode and check_unicode and the test unicode_check")

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  message(FATAL_ERROR "HappyAES builds with GCC or Clang")
endif()
# -O2 (not -O3), and no -DNDEBUG.
set(CMAKE_CXX_FLAGS_RELEASE "-O${HAPPYAES_OPT_LEVEL}")
add_compile_options(-Wall -Wextra)
if(HAPPYAES_WERROR)
  add_compile_options(-Werror)
endif()

include(cmake/harden.cmake)

set(HAPPYAES_CORE_SOURCES
  src/aes.cpp
  src/armor.cpp
  src/blake2b.cpp
  src/common.cpp
  src/container.cpp
  src/crc32.cpp
  src/happyaes_cipher.cpp
  src/kdf.cpp
  src/keys.cpp
  src/platform_posix.cpp
  src/sha256.cpp
  src/text.cpp)

# AES with the instructions of the CPU: one file per architecture, and the compiler flag for those
# instructions on that file only, so that no other code can come to hold one. Whether it is used is
# decided when the program runs (cpu_has_aes in the platform layer).
if(HAPPYAES_HW_AES)
  if(HAPPYAES_TARGET_X86_64)
    list(APPEND HAPPYAES_CORE_SOURCES src/aes_x86.cpp)
    set_source_files_properties(src/aes_x86.cpp PROPERTIES COMPILE_OPTIONS "-maes")
  else()
    list(APPEND HAPPYAES_CORE_SOURCES src/aes_arm.cpp)
    # The test compiles the intrinsics, not only the flag: GCC before 12 takes +aes as a flag and has
    # the AES intrinsics of arm_neon.h under +crypto, which makes a call to them an error with +aes.
    set(CMAKE_REQUIRED_FLAGS "-march=armv8-a+aes")
    check_cxx_source_compiles("#include <arm_neon.h>\nint main() { uint8x16_t x = vdupq_n_u8(1); x = vaesmcq_u8(vaeseq_u8(x, x)); x = vaesimcq_u8(vaesdq_u8(x, x)); return vgetq_lane_u8(x, 0); }" HAPPYAES_MARCH_AES_COMPILES)
    unset(CMAKE_REQUIRED_FLAGS)
    if(HAPPYAES_MARCH_AES_COMPILES)
      set_source_files_properties(src/aes_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+aes")
    else()
      set_source_files_properties(src/aes_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
    endif()
  endif()
  set_source_files_properties(src/aes.cpp PROPERTIES COMPILE_DEFINITIONS HAPPYAES_HW_AES)
endif()

add_library(happyaes_core STATIC ${HAPPYAES_CORE_SOURCES})
target_include_directories(happyaes_core PUBLIC src)

add_executable(happyaes src/main.cpp)
target_link_libraries(happyaes PRIVATE happyaes_core)
if(HAPPYAES_STATIC)
  # Only the programs that are shipped or scanned; the test programs stay dynamic (Valgrind and the
  # preloaded scanner need the dynamic loader). CMake puts -pie after the link options, and -pie after
  # -static-pie makes a dynamic executable, so the flag goes in with the libraries, at the end.
  function(happyaes_make_static target)
    target_link_libraries(${target} PRIVATE -static-pie)
  endfunction()
  happyaes_make_static(happyaes)
endif()
install(TARGETS happyaes RUNTIME DESTINATION bin)
install(FILES README.md LICENSE LICENSE.Unicode DESTINATION share/doc/happyaes)

# Runs TOOL with ARGS and writes what it prints to a file (no shell redirection needed).
set(HAPPYAES_GENERATE ${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate.cmake)

if(HAPPYAES_REGENERATE_UNICODE)
  set(UCD "${HAPPYAES_REGENERATE_UNICODE}")
  add_executable(gen_unicode EXCLUDE_FROM_ALL tools/gen_unicode.cpp)
  add_executable(unicode_conformance EXCLUDE_FROM_ALL test/unicode_conformance.cpp test/text_reference.cpp)
  target_include_directories(unicode_conformance PRIVATE test)
  target_link_libraries(unicode_conformance PRIVATE happyaes_core)
  set(GENERATED_TABLES ${CMAKE_BINARY_DIR}/unicode_tables.h)
  # The tables are part of the file format: regenerating them is for a new format only.
  add_custom_target(regenerate_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${HAPPYAES_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Regenerating src/unicode_tables.h"
    VERBATIM)
  # The committed tables must be what the generator makes of the data, and must pass the conformance file.
  add_custom_target(check_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${HAPPYAES_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E compare_files ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Checking src/unicode_tables.h against the Unicode data"
    VERBATIM)
endif()

# CycloneDX SBOM of the binary just built; it holds the binary's hash, so it is generated, not committed.
find_program(HAPPYAES_BASH bash)
if(HAPPYAES_BASH)
  add_custom_target(sbom
    COMMAND ${CMAKE_COMMAND} -DTOOL=${HAPPYAES_BASH} -DCXX=${CMAKE_CXX_COMPILER}
            "-DARGS=${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_sbom.sh$<SEMICOLON>$<TARGET_FILE:happyaes>"
            -DOUT=${CMAKE_BINARY_DIR}/happyaes.cdx.json -P ${HAPPYAES_GENERATE}
    DEPENDS happyaes
    COMMENT "Writing happyaes.cdx.json"
    VERBATIM)
endif()

if(HAPPYAES_BUILD_TESTS)
  enable_testing()

  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp test/test_os_posix.cpp)
  target_link_libraries(test_primitives PRIVATE happyaes_core)
  add_test(NAME primitives COMMAND test_primitives)
  if(HAPPYAES_HARDEN)
    add_test(NAME hardening
      COMMAND ${CMAKE_COMMAND} -DBINARY=$<TARGET_FILE:happyaes> -DSTATIC=${HAPPYAES_STATIC} -DBTI=${HAPPYAES_BTI} -DREADELF=${CMAKE_READELF} -DOBJDUMP=${CMAKE_OBJDUMP}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_hardening.cmake)
  endif()
  # End-to-end tests: the real binary.
  add_executable(test_e2e test/test_e2e.cpp test/test_os_posix.cpp)
  target_link_libraries(test_e2e PRIVATE happyaes_core)
  set(HAPPYAES_E2E_ARGS $<TARGET_FILE:happyaes> ${CMAKE_CURRENT_SOURCE_DIR})
  if(HAPPYAES_SANITIZE OR CMAKE_CROSSCOMPILING)
    # The sanitizers reserve address space (a limit would stop them), and QEMU user mode, which runs
    # the programs of a cross build, does not hold its guest to the limit.
    list(APPEND HAPPYAES_E2E_ARGS --no-address-limit)
  endif()
  if(NOT HAPPYAES_SANITIZE)
    # The residue scan (does a secret survive in the memory of the exited process?). The scan binary is
    # the program built so that exit_process searches the memory first (HAPPYAES_RESIDUE_SCAN). The
    # preload library does the same to the real binary. Both share test/residue_core.cpp. A sanitizer
    # brings its own allocator and shadow memory: no scan there.
    add_library(happyaes_core_scan STATIC ${HAPPYAES_CORE_SOURCES})
    target_include_directories(happyaes_core_scan PUBLIC src)
    target_compile_definitions(happyaes_core_scan PUBLIC HAPPYAES_RESIDUE_SCAN)
    add_executable(happyaes_scan src/main.cpp test/residue_core.cpp)
    target_link_libraries(happyaes_scan PRIVATE happyaes_core_scan)
    if(HAPPYAES_STATIC)
      happyaes_make_static(happyaes_scan)
    endif()
    list(APPEND HAPPYAES_E2E_ARGS --scan-exe $<TARGET_FILE:happyaes_scan>)
    # The preload library is shown a shell of the build machine as its control, so not in a cross build.
    if(NOT HAPPYAES_STATIC AND NOT CMAKE_CROSSCOMPILING)
      add_library(residue_scan SHARED test/residue_scan.cpp test/residue_core.cpp)
      set_target_properties(residue_scan PROPERTIES PREFIX "" SUFFIX ".so" POSITION_INDEPENDENT_CODE ON)
      list(APPEND HAPPYAES_E2E_ARGS --scan-lib $<TARGET_FILE:residue_scan>)
    endif()
  endif()
  add_test(NAME e2e COMMAND test_e2e ${HAPPYAES_E2E_ARGS})

  # Constant-time check with Valgrind's Memcheck (ctgrind style, TESTING.md section 5); needs valgrind
  # on the machine the program is built for, so not in a cross build, and a binary without the
  # sanitizers, whose runtime Valgrind cannot run.
  find_program(HAPPYAES_VALGRIND valgrind)
  include(CheckIncludeFileCXX)
  check_include_file_cxx(valgrind/memcheck.h HAPPYAES_HAVE_MEMCHECK_H)
  if(HAPPYAES_VALGRIND AND HAPPYAES_HAVE_MEMCHECK_H AND NOT CMAKE_CROSSCOMPILING AND NOT HAPPYAES_SANITIZE)
    add_executable(ct_valgrind test/ct_valgrind.cpp)
    target_link_libraries(ct_valgrind PRIVATE happyaes_core)
    add_test(NAME ct_valgrind COMMAND ${HAPPYAES_VALGRIND} --error-exitcode=99 --exit-on-first-error=no -q $<TARGET_FILE:ct_valgrind>)
    add_test(NAME ct_valgrind_detects_a_leak COMMAND ${HAPPYAES_VALGRIND} --error-exitcode=99 -q $<TARGET_FILE:ct_valgrind> --leak)
    set_tests_properties(ct_valgrind_detects_a_leak PROPERTIES WILL_FAIL TRUE)
    set_tests_properties(ct_valgrind ct_valgrind_detects_a_leak PROPERTIES LABELS constant-time)
  endif()

  if(HAPPYAES_TIMING_TESTS)
    add_executable(ct_timing test/ct_timing.cpp test/test_os_posix.cpp)
    target_link_libraries(ct_timing PRIVATE happyaes_core)
    add_test(NAME ct_timing COMMAND ct_timing ${HAPPYAES_TIMING_SCALE})
    set_tests_properties(ct_timing PROPERTIES LABELS constant-time)
  endif()

  # The disassembly gate: conditional branches per function, enforced for the branch-free ones.
  if(HAPPYAES_BASH)
    add_test(NAME ct_branches COMMAND ${HAPPYAES_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/tools/ct_branches.sh $<TARGET_FILE:happyaes>)
    set_tests_properties(ct_branches PROPERTIES LABELS constant-time ENVIRONMENT "OBJDUMP=${CMAKE_OBJDUMP}")
  endif()

  if(HAPPYAES_REGENERATE_UNICODE)
    add_test(NAME unicode_check
      COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target check_unicode --config $<CONFIG>)
  endif()
endif()
