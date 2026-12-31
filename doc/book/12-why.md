# Why use HappyAES? {#sec:rd-2}

## In short {#sec:rd-2-1}

What you get, with a key file of random keys:

- **A 256-bit key.** The best approach known is to try every key: about 2^256 guesses, or about 2^128 steps on a quantum computer (Grover's algorithm), each checked on one file, with negligible memory. These are the figures of AES-256.
- **Authentication.** A file that is changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing of a phrase.** One guess at a phrase takes 2 GiB of memory and about 7.6 seconds, or about 1.8 seconds when the file is made with Argon2id (@sec:rd-2-5).

What you pay:

- **Review.** HappyAES is a hobby project, and no person other than the author has reviewed the construction. The figures above are those of the best attacks known: no attack on the scheme is known that does better than trying every key. How far they are proven, and from which assumptions, is in @sec:an-3. They hold for a key file of random keys; with a phrase, the phrase sets the strength (@sec:rd-7). The last updates of the security analysis of the program and its code were done by Claude Mythos 5.2.

If you need a standard, reviewed construction, use AES-256-GCM or ChaCha20-Poly1305 from a reviewed library. HappyAES has AES-256 at its core, and that does not make it a standard mode: the tweaked chaining around AES-256 and the key derivation are HappyAES's own. @Sec:an-12-1 puts the attacks on AES-256-GCM beside those on HappyAES, each with its work, data and memory.

## Where the strength comes from {#sec:rd-2-2}

Two things carry it:

- **HMAC-SHA-256 under all 256 key bits.** From the 32 key bytes and the random salt of a file, HMAC-SHA-256 makes the AES key, the key of the tweaks, the key of the authentication tag and the mask of the length byte. Each of them depends on every key bit, so no part of the key can be tested on its own: a guess needs all 256 bits and is checked on the tag. The figure 2^256 is the key length of HMAC-SHA-256.
- **One cipher instance per block.** The secret tweak, the random salt and the random IV give every block of every file its own instance of the cipher, so an attacker never gets two blocks of one instance to compare, and never sees an input or an output of AES. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. A block of an instance is made by your machine only, and it makes one. The stated strength depends on this rule, which is why no option switches the randomness off (@sec:rd-4).

## Why AES-256 {#sec:rd-2-3}

AES (FIPS 197) is the standard block cipher, and modern CPUs have instructions for it. Format 1.0.0 uses AES-256: a 256-bit key and a 128-bit block. The AES key of a file is never used on its own: the tweak is XORed in on both sides of AES and is secret, so no pair of an input and an output of AES is ever visible, and the AES key cannot be searched by itself. Known plaintext gives only x XOR AES(x) for an x that the attacker does not know; testing one guessed AES key against that costs a search over x, about 2^128 work, for every guess, with a few hundred blocks of known plaintext and negligible memory: about 2^384 work for the whole AES key, far more than the search for K. The strength of a file is therefore that of the 256-bit key K (@sec:rd-2-1).

AES-256 runs on the AES instructions of the CPU, or as bitsliced code where the CPU has none: no memory access and no branch depends on the key or the data.

The AES key has the length of K: AES-256 takes the full 32 bytes that HMAC-SHA-256 gives for it, so the one layer behind the tweak stands at the level of K, about 2^256 work and about 2^128 on a quantum computer (@sec:rd-2-4). A shorter K would cap AES-256 at the length of K; 256 bits is the smallest K that does not fall below AES-256, also against a quantum computer, where Grover's search over 256 bits takes about 2^128 evaluations. HMAC-SHA-256 is the hash function that fits a 256-bit key: RFC 2104 asks for an HMAC key at least as long as the output of the hash, one output of 32 bytes is exactly one AES-256 key or the tweaks of two blocks, and the tag is 256 bits. @part:security gives the reasoning in full.

This does not make HappyAES an approved cipher. AES-256 is approved; the construction around it has had no outside review.

## What the AES layer does {#sec:rd-2-4}

The 2^256 of a key search comes from HMAC-SHA-256: a guess is checked on the tag, and the cipher is not run. The AES layer does two things:

- **It is necessary.** The tweak is XORed in before and after AES; with nothing between, the two would cancel and leave the plaintext.
- **It keeps the HMAC values out of sight.** Someone who knows the plaintext still never sees a tweak, only what AES makes of it, so an attack on HMAC-SHA-256 that needs its outputs has nothing to start from. The one HMAC value that can be seen is the tag at the end of a file. Guessing a tag succeeds with a chance of 2^-256 per try; the generic forgery by an internal collision needs about 2^128 tagged messages under one MAC key, and every file has its own MAC key and one tag.

If the rule of one instance per block is ever broken, AES-256 remains as it is normally used. That needs a tweak used twice under one AES key: two files of one key file with the same random 128-bit salt, a chance of about 2^-65 for 2^32 files. The blocks concerned would then be protected by AES-256 under one key: about 2^256 work for a key search, about 2^128 on a quantum computer, the same figures as the search for K, with the data of those blocks and negligible memory.

Two equal inputs to AES within one file need about 2^64 blocks (256 EiB) for an even chance. Someone who knows the plaintext sees them as two blocks with the same XOR of plaintext block, ciphertext block and the ciphertext block before it, and such equal values come twice as often as in random data. A file of a few times 2^64 known blocks can therefore be told from random data, which gives no key (@sec:an-7-5). The quantum attacks on tweaked constructions of this kind (Simon's algorithm) need the encryption under the secret key to be run on a superposition of inputs; files are made by the owner's machine only, so there is no such access.

## What "slow" means {#sec:rd-2-5}

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 140 MB/s on one core and 266 MB/s on five cores or more, with the AES and SHA instructions of the CPU | you. An attacker never runs the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: 9 SHA-256 compressions (4 for the MAC key, 5 for the tag) | the attacker, a little |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.6 seconds with Argon2i, which is the default, and about 1.8 seconds with Argon2id | the attacker, a lot. It is what protects a phrase, which holds far fewer bits than a key file (@sec:rd-7) |

Measured on an Intel Core Ultra 7 265 under Linux (20 cores) as the `ci` preset builds it, the median of three runs, with a key file. On one core the program is bound to one core and starts no threads; on all cores it computes the tweaks ahead on four threads:

| With a key file | One core | All cores |
|---|---|---|
| 1 MiB, to encrypt and to decrypt | 0.009 s and 0.008 s | 0.005 s and 0.004 s |
| 16 MiB, to encrypt and to decrypt | 0.12 s and 0.095 s, about 140 and 177 MB/s | 0.063 s and 0.041 s, about 266 and 409 MB/s |
| 16 MiB with the bitsliced AES code and the portable SHA-256 (`-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF`) | 0.73 s and 0.39 s | 0.56 s and 0.22 s |

A phrase, measured with program 1.0.0 on the same machine (its Argon2 is the same and runs on one thread), and the size of the smallest file:

| | Format 1.0.0 |
|---|---|
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.6 s |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s |
| Peak memory with a phrase | 2.0 GiB |
| File for a message of 1 byte | 88 bytes = 40 header + 16 block + 32 tag |

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 10 ms to a run.
