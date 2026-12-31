# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Build:  cmake --preset default && cmake --build --preset default && ctest --preset default

cmake_minimum_required(VERSION 3.16)
project(HappyAES LANGUAGES CXX)

option(HAPPYAES_BIG_ENDIAN_TEST "Test build for Linux on s390x, a big-endian CPU, under QEMU user mode (the preset s390x): the program, the unit tests and the interop test against a little-endian build only. Not a target of a release" OFF)
set(HAPPYAES_INTEROP_PEER "" CACHE PATH "With HAPPYAES_BIG_ENDIAN_TEST: the build directory of a little-endian build (build/ci) whose program the interop test exchanges files with")

# Linux, macOS or Windows, on x86-64 or arm64. The architecture is asked of the compiler, not of
# CMAKE_SYSTEM_PROCESSOR, which names the machine of the build; an arm64 build on x86-64 is a cross
# build (the preset arm64). A universal macOS build (the preset universal) compiles every file for
# both architectures, so it targets both.
include(CheckCXXSourceCompiles)
list(LENGTH CMAKE_OSX_ARCHITECTURES happyaes_osx_archs)
if(APPLE AND happyaes_osx_archs GREATER 1)
  set(HAPPYAES_TARGET_X86_64 ON)
  set(HAPPYAES_TARGET_ARM64 ON)
else()
  check_cxx_source_compiles("#if !defined(__x86_64__) && !defined(_M_X64)\n#error not x86-64\n#endif\nint main() { return 0; }" HAPPYAES_TARGET_X86_64)
  check_cxx_source_compiles("#if !defined(__aarch64__) && !defined(_M_ARM64)\n#error not arm64\n#endif\nint main() { return 0; }" HAPPYAES_TARGET_ARM64)
endif()
if(HAPPYAES_BIG_ENDIAN_TEST)
  check_cxx_source_compiles("#ifndef __s390x__\n#error not s390x\n#endif\nint main() { return 0; }" HAPPYAES_TARGET_S390X)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT HAPPYAES_TARGET_S390X)
    message(FATAL_ERROR "HAPPYAES_BIG_ENDIAN_TEST is for Linux on s390x (the preset s390x)")
  endif()
  if(NOT HAPPYAES_INTEROP_PEER)
    message(FATAL_ERROR "HAPPYAES_BIG_ENDIAN_TEST needs HAPPYAES_INTEROP_PEER, the build directory of a little-endian build")
  endif()
elseif(NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE OR WIN32) OR NOT (HAPPYAES_TARGET_X86_64 OR HAPPYAES_TARGET_ARM64))
  message(FATAL_ERROR "HappyAES builds for Linux, macOS and Windows on x86-64 and arm64 only")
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
option(HAPPYAES_STATIC "Linux: link the program statically (a static PIE: no library of the system is needed at run time). The tests that need the dynamic loader (the preloaded residue scan) are left out" OFF)
option(HAPPYAES_CODESIGN "macOS: sign the program with the hardened runtime and without entitlements (STRUCTURE.md section 12)" ON)
set(HAPPYAES_CODESIGN_IDENTITY "-" CACHE STRING "macOS: the codesign identity; - is an ad hoc signature, a Developer ID name signs for distribution")
option(HAPPYAES_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC and Clang)" OFF)
option(HAPPYAES_FUZZ "Clang on Linux: add fuzz_parsers, which feeds random bytes to the code that reads the e-mail text, the container and the phrase for a minute (libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer)" OFF)
option(HAPPYAES_HW_AES "Build the AES code for the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses where the CPU has them; OFF builds the portable bitsliced AES only" ON)
option(HAPPYAES_HW_SHA "Build the SHA-256 code for the SHA instructions of the CPU (the SHA extensions on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses where the CPU has them; OFF builds the portable SHA-256 only" ON)
option(HAPPYAES_TSAN "Build with ThreadSanitizer (GCC and Clang on Linux; not together with HAPPYAES_SANITIZE), for the threads that compute the tweaks ahead: the tests run the cipher and the program with them" OFF)
set(HAPPYAES_REGENERATE_UNICODE "" CACHE PATH
    "Directory with the Unicode data files of the pinned version (tools/fetch_ucd.sh fills it); adds the targets regenerate_unicode and check_unicode and the test unicode_check")
option(HAPPYAES_BOOK "Add the targets book, which builds the book HappyAES.pdf from the manuscript in doc/book into book/ of the build directory (needs pandoc and LuaLaTeX), and book_check, which lists the sections of the documents that changed since the book was written (doc/README.md)" OFF)

# GCC or Clang on Linux, Apple clang on macOS; MSVC on Windows (the release), and MinGW-w64 GCC for the
# compile check of the Windows code on Linux (the preset mingw-x86_64). -O2 (not -O3), and no -DNDEBUG.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC")
  set(CMAKE_CXX_FLAGS_RELEASE "-O${HAPPYAES_OPT_LEVEL}")
  add_compile_options(-Wall -Wextra)
  if(HAPPYAES_WERROR)
    add_compile_options(-Werror)
  endif()
  # No DLLs to ship next to the program: the C and C++ runtimes are linked in.
  if(MINGW)
    add_link_options(-static)
  endif()
elseif(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  set(CMAKE_CXX_FLAGS_RELEASE "/O2 /Ob2")  # no /DNDEBUG, as on Linux
  add_compile_options(/W4 /utf-8)
  if(HAPPYAES_WERROR)
    add_compile_options(/WX)
  endif()
else()
  message(FATAL_ERROR "HappyAES builds with GCC or Clang, or with MSVC on Windows")
endif()
if(HAPPYAES_STATIC AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "HAPPYAES_STATIC is for Linux (Windows builds link their runtime statically already; macOS has no static executables)")
endif()
if(HAPPYAES_BIG_ENDIAN_TEST)
  set(HAPPYAES_HW_AES OFF CACHE BOOL "" FORCE)
  set(HAPPYAES_HW_SHA OFF CACHE BOOL "" FORCE)
  add_compile_definitions(HAPPYAES_BIG_ENDIAN_TEST)
endif()

# One platform file per OS (src/platform.h): the only code that includes OS headers.
if(WIN32)
  set(HAPPYAES_PLATFORM_SOURCE src/platform_win32.cpp)
  set(HAPPYAES_TEST_OS_SOURCE test/test_os_win32.cpp)
else()
  set(HAPPYAES_PLATFORM_SOURCE src/platform_posix.cpp)
  set(HAPPYAES_TEST_OS_SOURCE test/test_os_posix.cpp)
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
  ${HAPPYAES_PLATFORM_SOURCE}
  src/sha256.cpp
  src/text.cpp)

# AES with the instructions of the CPU: one file per architecture, and the compiler flag for those
# instructions on that file only, so that no other code can come to hold one. Whether it is used is
# decided when the program runs (cpu_has_aes in the platform layer). A universal macOS build gets both
# files (each is empty for the architecture that is not its own) and the AES-NI flag for the x86-64
# half only. Microsoft's compiler and Apple clang have the arm64 AES instructions in their baseline.
if(HAPPYAES_HW_AES)
  if(HAPPYAES_TARGET_X86_64)
    list(APPEND HAPPYAES_CORE_SOURCES src/aes_x86.cpp)
    if(APPLE)
      set_source_files_properties(src/aes_x86.cpp PROPERTIES COMPILE_OPTIONS "-Xarch_x86_64;-maes")
    elseif(NOT MSVC)
      set_source_files_properties(src/aes_x86.cpp PROPERTIES COMPILE_OPTIONS "-maes")
    endif()
  endif()
  if(HAPPYAES_TARGET_ARM64)
    list(APPEND HAPPYAES_CORE_SOURCES src/aes_arm.cpp)
    if(APPLE)
      # The intrinsics must compile without a flag; the x86-64 half of a universal build skips the test.
      check_cxx_source_compiles("#if defined(__aarch64__)\n#include <arm_neon.h>\nint main() { uint8x16_t x = vdupq_n_u8(1); x = vaesmcq_u8(vaeseq_u8(x, x)); x = vaesimcq_u8(vaesdq_u8(x, x)); return vgetq_lane_u8(x, 0); }\n#else\nint main() { return 0; }\n#endif" HAPPYAES_APPLE_AES_COMPILES)
      if(NOT HAPPYAES_APPLE_AES_COMPILES)
        message(FATAL_ERROR "Apple clang does not compile the arm64 AES intrinsics without a flag (HAPPYAES_HW_AES=OFF builds the portable AES only)")
      endif()
    elseif(NOT MSVC)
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
  endif()
  set_source_files_properties(src/aes.cpp PROPERTIES COMPILE_DEFINITIONS HAPPYAES_HW_AES)
endif()

# SHA-256 with the instructions of the CPU, the same way: one file per architecture with the flags for
# those instructions on that file only, and the choice when the program runs (cpu_has_sha256). The
# x86-64 code also uses SSSE3 and SSE4.1, which every CPU with the SHA extensions has.
if(HAPPYAES_HW_SHA)
  if(HAPPYAES_TARGET_X86_64)
    list(APPEND HAPPYAES_CORE_SOURCES src/sha256_x86.cpp)
    if(APPLE)
      set_source_files_properties(src/sha256_x86.cpp PROPERTIES COMPILE_OPTIONS "-Xarch_x86_64;-msha;-Xarch_x86_64;-mssse3;-Xarch_x86_64;-msse4.1")
    elseif(NOT MSVC)
      set_source_files_properties(src/sha256_x86.cpp PROPERTIES COMPILE_OPTIONS "-msha;-mssse3;-msse4.1")
    endif()
  endif()
  if(HAPPYAES_TARGET_ARM64)
    list(APPEND HAPPYAES_CORE_SOURCES src/sha256_arm.cpp)
    set(happyaes_sha_test "#include <arm_neon.h>\nint main() { uint32x4_t a = vdupq_n_u32(1), b = vdupq_n_u32(2); a = vsha256hq_u32(a, b, a); b = vsha256h2q_u32(b, a, a); a = vsha256su1q_u32(vsha256su0q_u32(a, b), a, b); return (int)vgetq_lane_u32(a, 0); }")
    if(APPLE)
      check_cxx_source_compiles("#if defined(__aarch64__)\n${happyaes_sha_test}\n#else\nint main() { return 0; }\n#endif" HAPPYAES_APPLE_SHA_COMPILES)
      if(NOT HAPPYAES_APPLE_SHA_COMPILES)
        message(FATAL_ERROR "Apple clang does not compile the arm64 SHA-256 intrinsics without a flag (HAPPYAES_HW_SHA=OFF builds the portable SHA-256 only)")
      endif()
    elseif(NOT MSVC)
      # As for AES: GCC before 12 has the SHA-256 intrinsics of arm_neon.h under +crypto only.
      set(CMAKE_REQUIRED_FLAGS "-march=armv8-a+sha2")
      check_cxx_source_compiles("${happyaes_sha_test}" HAPPYAES_MARCH_SHA2_COMPILES)
      unset(CMAKE_REQUIRED_FLAGS)
      if(HAPPYAES_MARCH_SHA2_COMPILES)
        set_source_files_properties(src/sha256_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+sha2")
      else()
        set_source_files_properties(src/sha256_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
      endif()
    endif()
  endif()
  set_source_files_properties(src/sha256.cpp PROPERTIES COMPILE_DEFINITIONS HAPPYAES_HW_SHA)
endif()

add_library(happyaes_core STATIC ${HAPPYAES_CORE_SOURCES})
target_include_directories(happyaes_core PUBLIC src)
# The threads that compute tweaks ahead (src/platform.h); Windows has its own.
if(NOT WIN32)
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads REQUIRED)
  set(HAPPYAES_THREADS Threads::Threads)
  target_link_libraries(happyaes_core PUBLIC ${HAPPYAES_THREADS})
endif()

add_executable(happyaes src/main.cpp)
target_link_libraries(happyaes PRIVATE happyaes_core)
if(WIN32)
  target_link_libraries(happyaes_core PUBLIC bcrypt advapi32)  # advapi32: the access control list of the process
  if(MINGW)
    target_link_options(happyaes PRIVATE -municode)  # wmain, the wide arguments
  endif()
endif()
if(HAPPYAES_STATIC)
  # Only the programs that are shipped or scanned; the test programs stay dynamic (Valgrind and the
  # preloaded scanner need the dynamic loader). CMake puts -pie after the link options, and -pie after
  # -static-pie makes a dynamic executable, so the flag goes in with the libraries, at the end.
  function(happyaes_make_static target)
    target_link_libraries(${target} PRIVATE -static-pie)
  endfunction()
  happyaes_make_static(happyaes)
endif()
if(APPLE AND HAPPYAES_CODESIGN)
  find_program(HAPPYAES_CODESIGN_TOOL codesign)
  if(NOT HAPPYAES_CODESIGN_TOOL)
    message(FATAL_ERROR "codesign not found (HAPPYAES_CODESIGN=OFF builds without signing)")
  endif()
  # The hardened runtime is what refuses a debugger and injected code to a process that is not
  # signed to allow it; no --entitlements, so no get-task-allow either. An ad hoc signature carries
  # the flag as well; a real identity adds the secure timestamp that notarization asks for.
  set(happyaes_sign_args --force --options runtime --sign "${HAPPYAES_CODESIGN_IDENTITY}")
  if(NOT HAPPYAES_CODESIGN_IDENTITY STREQUAL "-")
    list(APPEND happyaes_sign_args --timestamp)
  endif()
  add_custom_command(TARGET happyaes POST_BUILD
    COMMAND ${HAPPYAES_CODESIGN_TOOL} ${happyaes_sign_args} $<TARGET_FILE:happyaes>
    COMMENT "Signing happyaes (hardened runtime)"
    VERBATIM)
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

# The book: HappyAES.pdf, set from the manuscript in doc/book (doc/README.md). The release workflow
# builds it for a release, so this is never part of a normal build.
if(HAPPYAES_BOOK)
  find_program(HAPPYAES_BOOK_BASH bash REQUIRED)
  set(HAPPYAES_BOOK_BUILD ${CMAKE_COMMAND} -E env BOOK_BUILD=${CMAKE_BINARY_DIR}/book
      ${HAPPYAES_BOOK_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/doc/book/build.sh)
  add_custom_target(book
    COMMAND ${HAPPYAES_BOOK_BUILD} pdf
    COMMENT "Building the book"
    USES_TERMINAL
    VERBATIM)
  add_custom_target(book_check
    COMMAND ${HAPPYAES_BOOK_BUILD} check
    COMMENT "Checking the book against the documents"
    USES_TERMINAL
    VERBATIM)
endif()

# CycloneDX SBOM of the binary just built; it holds the binary's hash, so it is generated, not committed.
# Linux and macOS; on Windows the release workflow calls tools/gen_sbom.sh itself.
find_program(HAPPYAES_BASH bash)
if(HAPPYAES_BASH AND (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE) AND NOT HAPPYAES_BIG_ENDIAN_TEST)
  add_custom_target(sbom
    COMMAND ${CMAKE_COMMAND} -DTOOL=${HAPPYAES_BASH} -DCXX=${CMAKE_CXX_COMPILER}
            "-DARGS=${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_sbom.sh$<SEMICOLON>$<TARGET_FILE:happyaes>"
            -DOUT=${CMAKE_BINARY_DIR}/happyaes.cdx.json -P ${HAPPYAES_GENERATE}
    DEPENDS happyaes
    COMMENT "Writing happyaes.cdx.json"
    VERBATIM)
endif()

# The fuzzer (TESTING.md section 1), independent of the other tests. It compiles the sources of the
# library itself: libFuzzer and the sanitizers need their instrumentation in every one of them.
if(HAPPYAES_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "HAPPYAES_FUZZ is for Clang on Linux (libFuzzer), not for a cross build")
  endif()
  enable_testing()
  set(FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
  add_executable(fuzz_parsers test/fuzz_parsers.cpp ${HAPPYAES_CORE_SOURCES})
  # The control: the same with a fault in it that the fuzzer must find.
  add_executable(fuzz_control test/fuzz_parsers.cpp ${HAPPYAES_CORE_SOURCES})
  target_compile_definitions(fuzz_control PRIVATE HAPPYAES_FUZZ_CONTROL)
  foreach(target fuzz_parsers fuzz_control)
    target_include_directories(${target} PRIVATE src)
    target_link_libraries(${target} PRIVATE ${HAPPYAES_THREADS})
    target_compile_options(${target} PRIVATE ${FUZZ_FLAGS} -fno-omit-frame-pointer -U_FORTIFY_SOURCE)
    target_link_options(${target} PRIVATE ${FUZZ_FLAGS})
  endforeach()

  # The seeds: the fixtures behind the byte that chooses the case (2 is 50, case 0, and so on), and a
  # short text for each of the other cases. What the fuzzer finds goes to corpus/, for the next run.
  set(FUZZ_DIR ${CMAKE_BINARY_DIR}/fuzz)
  file(MAKE_DIRECTORY ${FUZZ_DIR}/seeds ${FUZZ_DIR}/corpus ${FUZZ_DIR}/control)
  file(GLOB FUZZ_FIXTURES ${CMAKE_CURRENT_SOURCE_DIR}/hello.haes ${CMAKE_CURRENT_SOURCE_DIR}/test/format-1.0.0/*)
  foreach(case 2 3)
    file(WRITE ${FUZZ_DIR}/case-${case} ${case})
    foreach(fixture ${FUZZ_FIXTURES})
      get_filename_component(name ${fixture} NAME)
      execute_process(COMMAND cat ${FUZZ_DIR}/case-${case} ${fixture} OUTPUT_FILE ${FUZZ_DIR}/seeds/${case}-${name} RESULT_VARIABLE failed)
      if(failed)
        message(FATAL_ERROR "cannot write the seeds of the fuzzer")
      endif()
    endforeach()
  endforeach()
  file(WRITE ${FUZZ_DIR}/seeds/4-phrase "4a phrase of more than twenty characters")
  file(WRITE ${FUZZ_DIR}/seeds/5-text "5some data for the e-mail text")
  file(WRITE ${FUZZ_DIR}/seeds/6-data "6some data for the container")

  # -close_fd_mask=2 silences the error messages of the program, not those of the fuzzer.
  add_test(NAME fuzz_parsers COMMAND fuzz_parsers -max_len=4096 -close_fd_mask=2 -max_total_time=60
    -artifact_prefix=${FUZZ_DIR}/ ${FUZZ_DIR}/corpus ${FUZZ_DIR}/seeds)
  add_test(NAME fuzz_parsers_detects_a_fault COMMAND fuzz_control -max_len=64 -close_fd_mask=2 -max_total_time=60
    -artifact_prefix=${FUZZ_DIR}/control/)
  set_tests_properties(fuzz_parsers_detects_a_fault PROPERTIES PASS_REGULAR_EXPRESSION "heap-buffer-overflow")
endif()

if(HAPPYAES_BUILD_TESTS AND HAPPYAES_BIG_ENDIAN_TEST)
  # s390x (TESTING.md section 1): the unit tests, and files exchanged with a little-endian build. The
  # end-to-end test is not run: QEMU does not hold a child to an address-space limit, and the residue
  # scan reads little-endian marks.
  enable_testing()
  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${HAPPYAES_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE happyaes_core)
  add_test(NAME primitives COMMAND test_primitives)
  add_executable(test_e2e test/test_e2e.cpp ${HAPPYAES_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE happyaes_core)
  add_test(NAME interop
    COMMAND ${CMAKE_COMMAND} -DSOURCE=${CMAKE_CURRENT_SOURCE_DIR} -DDIR=${CMAKE_BINARY_DIR}/interop
            -DSELF_E2E=$<TARGET_FILE:test_e2e> -DSELF_EXE=$<TARGET_FILE:happyaes> -DSELF_LABEL=s390x
            -DPEER_E2E=${HAPPYAES_INTEROP_PEER}/test_e2e -DPEER_EXE=${HAPPYAES_INTEROP_PEER}/happyaes -DPEER_LABEL=linux-x64
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/interop_test.cmake)
elseif(HAPPYAES_BUILD_TESTS)
  enable_testing()

  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${HAPPYAES_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE happyaes_core)
  if(WIN32)
    target_link_libraries(test_primitives PRIVATE psapi advapi32)  # QueryWorkingSetEx: which pages are locked; advapi32: the access control list
  endif()
  if(MSVC)
    # The test blocks reuse the names msg, a, b on purpose; each block stands alone.
    target_compile_options(test_primitives PRIVATE /wd4456)
  endif()
  add_test(NAME primitives COMMAND test_primitives)
  if(HAPPYAES_HARDEN)
    add_test(NAME hardening
      COMMAND ${CMAKE_COMMAND} -DBINARY=$<TARGET_FILE:happyaes> -DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID} -DSTATIC=${HAPPYAES_STATIC}
              "-DARCHS=${CMAKE_OSX_ARCHITECTURES}" -DSIGNED=${HAPPYAES_CODESIGN}
              -DBTI=${HAPPYAES_BTI} -DREADELF=${CMAKE_READELF} -DOBJDUMP=${CMAKE_OBJDUMP}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_hardening.cmake)
  endif()
  # End-to-end tests: the real binary, on every OS the same way.
  add_executable(test_e2e test/test_e2e.cpp ${HAPPYAES_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE happyaes_core)
  if(MSVC)
    target_compile_options(test_e2e PRIVATE /wd4456)
  endif()
  set(HAPPYAES_E2E_ARGS $<TARGET_FILE:happyaes> ${CMAKE_CURRENT_SOURCE_DIR})
  if(HAPPYAES_SANITIZE OR HAPPYAES_TSAN OR CMAKE_CROSSCOMPILING)
    # The sanitizers reserve address space (a limit would stop them), and QEMU user mode, which runs
    # the programs of a cross build, does not hold its guest to the limit.
    list(APPEND HAPPYAES_E2E_ARGS --no-address-limit)
  endif()
  if(NOT HAPPYAES_SANITIZE AND NOT HAPPYAES_TSAN)
    # The residue scan (does a secret survive in the memory of the exited process?). The scan binary is
    # the program built so that exit_process searches the memory first (HAPPYAES_RESIDUE_SCAN); it works
    # on every OS. The preload library does the same to the real binary and is Linux only. Both share
    # test/residue_core.cpp. A sanitizer brings its own allocator and shadow memory: no scan there.
    add_library(happyaes_core_scan STATIC ${HAPPYAES_CORE_SOURCES})
    target_include_directories(happyaes_core_scan PUBLIC src)
    target_link_libraries(happyaes_core_scan PUBLIC ${HAPPYAES_THREADS})
    target_compile_definitions(happyaes_core_scan PUBLIC HAPPYAES_RESIDUE_SCAN)
    add_executable(happyaes_scan src/main.cpp test/residue_core.cpp)
    target_link_libraries(happyaes_scan PRIVATE happyaes_core_scan)
    if(HAPPYAES_STATIC)
      happyaes_make_static(happyaes_scan)
    endif()
    if(WIN32)
      target_link_libraries(happyaes_core_scan PUBLIC bcrypt advapi32)
      if(MINGW)
        target_link_options(happyaes_scan PRIVATE -municode)
      endif()
    endif()
    list(APPEND HAPPYAES_E2E_ARGS --scan-exe $<TARGET_FILE:happyaes_scan>)
    # The preload library is shown a shell of the build machine as its control, so not in a cross build.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT HAPPYAES_STATIC AND NOT CMAKE_CROSSCOMPILING)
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
  if(HAPPYAES_VALGRIND AND HAPPYAES_HAVE_MEMCHECK_H AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND NOT HAPPYAES_SANITIZE AND NOT HAPPYAES_TSAN)
    add_executable(ct_valgrind test/ct_valgrind.cpp)
    target_link_libraries(ct_valgrind PRIVATE happyaes_core)
    add_test(NAME ct_valgrind COMMAND ${HAPPYAES_VALGRIND} --error-exitcode=99 --exit-on-first-error=no -q $<TARGET_FILE:ct_valgrind>)
    add_test(NAME ct_valgrind_detects_a_leak COMMAND ${HAPPYAES_VALGRIND} --error-exitcode=99 -q $<TARGET_FILE:ct_valgrind> --leak)
    set_tests_properties(ct_valgrind_detects_a_leak PROPERTIES WILL_FAIL TRUE)
    set_tests_properties(ct_valgrind ct_valgrind_detects_a_leak PROPERTIES LABELS constant-time)
  endif()

  if(HAPPYAES_TIMING_TESTS)
    add_executable(ct_timing test/ct_timing.cpp ${HAPPYAES_TEST_OS_SOURCE})
    target_link_libraries(ct_timing PRIVATE happyaes_core)
    add_test(NAME ct_timing COMMAND ct_timing ${HAPPYAES_TIMING_SCALE})
    # Measures time: nothing else of this build runs beside it (ctest -j).
    set_tests_properties(ct_timing PROPERTIES LABELS constant-time RUN_SERIAL TRUE)
  endif()

  # The disassembly gate: conditional branches per function, enforced for the branch-free ones.
  if(HAPPYAES_BASH AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME ct_branches COMMAND ${HAPPYAES_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/tools/ct_branches.sh $<TARGET_FILE:happyaes>)
    set_tests_properties(ct_branches PROPERTIES LABELS constant-time ENVIRONMENT "OBJDUMP=${CMAKE_OBJDUMP}")
  endif()

  if(HAPPYAES_REGENERATE_UNICODE)
    add_test(NAME unicode_check
      COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target check_unicode --config $<CONFIG>)
  endif()
endif()
