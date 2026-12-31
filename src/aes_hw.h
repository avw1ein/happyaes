// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// AES-256 with the AES instructions of the CPU, for Aes256 (aes.h) only. aes_x86.cpp has the code for
// x86-64 (AES-NI) and aes_arm.cpp the code for arm64 (ARMv8 Cryptography Extensions); each is compiled
// with the compiler flags for those instructions, and no other file of the program is, so that nothing
// else can come to hold an instruction that a CPU may lack. Call these only on a CPU of which
// cpu_has_aes() (platform.h) says that it has them.

#pragma once

#include <cstdint>

// The round keys of the equivalent inverse cipher (FIPS 197, section 5.3.5) from those of the cipher.
void aes_hw_inverse_keys(const uint8_t rk[15][16], uint8_t dk[15][16]);
// Four words in place: with the round keys of the cipher, and back with those of the inverse cipher.
void aes_hw_encrypt(const uint8_t rk[15][16], uint8_t *b64);
void aes_hw_decrypt(const uint8_t dk[15][16], uint8_t *b64);
// One word of 16 bytes in place, the same way. A chain of blocks (CBC encryption) waits for every block, and
// four words take the time of one only when they are independent.
void aes_hw_encrypt1(const uint8_t rk[15][16], uint8_t *b16);
void aes_hw_decrypt1(const uint8_t dk[15][16], uint8_t *b16);
