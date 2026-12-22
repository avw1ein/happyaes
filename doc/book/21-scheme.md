# The encryption scheme {#sec:rd-4}

[]{#sec:rd-3}Encryption works on blocks of 128 bits, the block of AES. Every block goes through one AES-256 encryption under the AES key of the file, with a *tweak* XORed into it before AES and into the result after it. The blocks are chained (CBC): before the tweak, every block is XORed with the previous ciphertext block, the first one with a random IV.

| | Format 1.0.0 |
|---|---|
| Block | 128 bits |
| Cipher steps | 1, AES-256 under the AES key of the file |
| Tweak of a block | 128 bits, secret |
| Key | 256 bits: the four lines of a key file, or what the phrase derivation gives |
| AES key | 256 bits, made for every file from the 256 key bits and the salt |

The key K is 256 bits: the four lines of a key file, or 32 bytes that Argon2 makes from the phrase. HMAC-SHA-256 makes the AES key, the key of the tweaks and the key of the authentication tag from all 256 bits and the random salt of the file, so every bit of the key influences every step, and two files encrypted with the same key file share no key.

Every block gets its own tweak, an HMAC-SHA-256 under the key of the tweaks of the block number. So no two blocks, within one file or across files, are ever encrypted by the same permutation, which is what rules out the usual block-matching attacks on a large file and is what the strength of the cipher depends on (@sec:rd-2). The whole output is protected by an HMAC-SHA-256 tag, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

@Sec:rd-4-1 gives the keys of a file, @sec:rd-4-2 the steps that one block goes through, and @sec:rd-4-3 what is written to the file.

## The keys of a file {#sec:rd-4-1}

Every key of a file is made with HMAC-SHA-256 under K from a label and the salt. K is 32 bytes: the four keys of the key file in their order, or 32 bytes that Argon2 makes from the phrase and the salt. Each label starts with the name of the format:

| Key | How it is made |
|---|---|
| AES key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 aes` and the salt |
| Tweak key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 tweak` and the salt |
| MAC key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-256 under K of `HappyAES 1.0.0 pad` and the salt |
| Tweaks of blocks 2j and 2j + 1, 16 bytes each | HMAC-SHA-256 under the tweak key of `HappyAES 1.0.0 block` and the number j as 8 bytes, most significant first: the first 16 bytes are the tweak of block 2j, the last 16 that of block 2j + 1; the first block is number 0 |

So every bit of K and every bit of the salt matters to every key and tweak, and two files made with the same key file share none of them.

## One block {#sec:rd-4-2}

Encryption is performed in four steps.

```
Step  0: Rounding the file size up to a multiple of 16 bytes.
         The missing bytes (1 to 16) are filled up with random
         information from the system random generator; the last
         byte holds the masked length.
Step  1: XOR with the previous ciphertext block (a random
         16-byte IV for the first one). This is Cipher Block
         Chaining (CBC).
Step  2: XOR with the 128-bit tweak of the block.
Step  3: AES-256 encryption with the AES key of the file.
Step  4: XOR with the same tweak. The result is the ciphertext
         block.
```

In one line, for block i with plaintext P_i, tweak T_i and the AES key k: C_i = AES_k(P_i XOR C_(i-1) XOR T_i) XOR T_i, with C_(-1) the IV. Decryption runs the steps backwards. The last byte of the padding holds the number of data bytes in the last block (0 to 15) in its low four bits and four random bits above them, XORed with the mask of the length byte. @ch:pictures draws these steps and the way from the key file or the phrase to the keys.

## The file {#sec:rd-4-3}

The output consists of: a 4-byte header (H, A, 1, 0: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the salt (16 bytes), the IV (16 bytes), the encrypted blocks, and a 32-byte HMAC-SHA-256 tag over all of it. The MAC key is 256 bits, made from the same key as the keys of the cipher. Decryption reads the format from the first four bytes. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

| | Format 1.0.0 |
|---|---|
| Before the encrypted blocks | 40 bytes = 4 + 4 + 16 + 16 |
| Block | 16 bytes |
| Padding | 1 to 16 bytes |
| Tag | 32 bytes |
| File for a message of 1 byte | 88 bytes |

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0; nothing reads them, but the tag covers them. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the IV come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails or gives a salt or an IV of zeros only. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it is what guarantees that no two blocks, in one file or across files, are ever encrypted by the same cipher instance.
