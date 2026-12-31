// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// SHA-256 with the instructions of the CPU, for Sha256 (sha256.h) only. sha256_x86.cpp has the code for
// x86-64 (the SHA extensions, with SSSE3 and SSE4.1) and sha256_arm.cpp the code for arm64 (the SHA-256
// instructions of the ARMv8 Cryptography Extensions); each is compiled with the compiler flags for those
// instructions, and no other file of the program is, so that nothing else can come to hold an
// instruction that a CPU may lack. Call it only on a CPU of which cpu_has_sha256() (platform.h) says
// that it has them.

#pragma once

#include <cstddef>
#include <cstdint>

// The compression function of FIPS 180-4 on the state h, over n blocks of 64 bytes at p.
void sha256_hw_blocks(uint32_t h[8], const uint8_t *p, size_t n);
