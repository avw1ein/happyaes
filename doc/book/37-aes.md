# AES-256 {#sec:an-11}

[@Sec:an-3; to @sec:an-10] treat AES-256 as a random permutation for every key. This section says what is known about the real cipher, how each known property meets the scheme, and what the scheme needs from it. The results quoted are the standard ones of the open literature and are cited from memory, not checked against the papers; what is said of the key expansion in @sec:an-11-5 follows the text of the standard.

## The cipher and this implementation {#sec:an-11-1}

AES ([FIPS 197](#ref-fips-197), 2001) is the cipher Rijndael of Joan Daemen and Vincent Rijmen with a block of 128 bits, chosen in 2000 in an open competition. AES-256 has a 256-bit key and 14 rounds on a state of 4 by 4 bytes. A round replaces every byte by the S-box (the inverse in the field of 256 elements followed by an affine map), rotates the rows of the state by 0 to 3 places (ShiftRows), multiplies every column by a fixed matrix over that field (MixColumns; left out in the last round) and XORs a round key. The key expansion makes the 15 round keys of 128 bits from the key (@sec:an-11-5; [Daemen and Rijmen](#ref-daemen-rijmen-2002)).

`src/aes.cpp` is this cipher and nothing else: no round, table or schedule is changed, so the published analysis applies as it stands. Its portable code is bitsliced, works on four blocks of 16 bytes at once and holds one bit of every byte in a machine word ([Käsper and Schwabe](#ref-kasper-schwabe-2009) describe a bitsliced AES that resists timing attacks), with the S-box and its inverse as boolean circuits of [Boyar and Peralta](#ref-boyar-peralta-2010), 113 and 121 gates (`src/aes_sbox_ct.h`): no table, and no branch or address that depends on a secret. Where the CPU has AES instructions and the build has the code for them (`src/aes_x86.cpp` with AES-NI on x86-64, `src/aes_arm.cpp` with the ARMv8 Cryptography Extensions on arm64; the CMake option `HAPPYAES_HW_AES`), they are used instead, chosen at run time. Both circuits are checked on all 256 bytes against the S-box computed from its definition, both implementations against the vectors of [FIPS 197](#ref-fips-197) (appendix C.3) and [SP 800-38A](#ref-sp-800-38a) (F.1.5), and the portable code against the instructions of the CPU on random keys and blocks **(tested)**.

## What is known about AES-256 {#sec:an-11-2}

| Property or attack | Work | Data | Memory |
|---|---|---|---|
| Exhaustive key search | $2^{256}$ | a few known blocks | the round keys |
| Bicliques on the full AES-256 ([Bogdanov, Khovratovich and Rechberger, 2011](#ref-bogdanov-2011)): exhaustive search with a saving of less than a factor of four | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |
| Reduced rounds, one key: 9 of the 14 rounds ([Derbez, Fouque and Jean, 2013](#ref-derbez-2013)) | about $2^{203}$ | about $2^{120}$ | about $2^{203}$ |
| Differential and linear cryptanalysis: the cipher is designed against both (the wide trail strategy); any four rounds have at least 25 active S-boxes, which puts a differential trail over four rounds below $2^{-150}$ and the correlation of a linear trail below $2^{-75}$ ([Daemen and Rijmen](#ref-daemen-rijmen-2002)) | no attack on the full cipher | pairs of texts under one key, with known inputs and outputs | — |
| Integral (Square) attack: 6 rounds in the first analysis ([Daemen, Knudsen and Rijmen, 1997](#ref-daemen-knudsen-rijmen-1997)), 8 rounds of AES-256 ([Ferguson et al., 2000](#ref-ferguson-2000)) | reduced rounds only | structures of chosen texts under one key | reduced rounds only |
| Related keys: the full AES-256 ([Biryukov and Khovratovich, 2009](#ref-biryukov-khovratovich-2009); @sec:an-11-5) | $2^{99.5}$ | $2^{99.5}$ texts under four keys in a known relation | — |
| Grover's algorithm ([Grassl, Langenberg, Roetteler and Steinwandt, 2016](#ref-grassl-2016), count the gates and qubits of the circuit) | about $2^{128}$ iterations | a few known blocks | a circuit of some thousands of qubits |

- **Group structure.** The round functions of Rijndael generate the alternating group ([Wernsdorf, 2002](#ref-wernsdorf-2002)): AES is not a group.
- **Complementation and special classes of keys.** No complementation property, and no class of keys with special properties is known.
- **Block length.** 128 bits: in the usual modes collisions between blocks appear after about $2^{64}$ blocks.
- **Software side channels.** An implementation with S-box tables leaks the key through the cache ([Osvik, Shamir and Tromer, 2006](#ref-osvik-2006)). That is a property of such code, not of the cipher, and this program has no such table.
- **Status.** [FIPS 197](#ref-fips-197) is in force and AES-256 is an approved algorithm. Key search on AES-256 defines the highest of the [NIST post-quantum categories](#ref-nist-pqc), category 5.

In a quarter of a century of public analysis no attack on the 14 rounds under one key is known that gains more than a factor of four on a key search; the attacks below $2^{254}$ need keys in a known relation. **Every attack in the table needs texts under one AES key, or under related keys, with their inputs or their outputs known.**

## How each property meets this scheme {#sec:an-11-3}

| AES-256 property | In the deployed scheme |
|---|---|
| 256-bit key | cannot be searched on its own: no input or output of AES is visible, so a guess of the key comes with a search over the input of AES, 384 bits in all (@sec:an-7-1) |
| 128-bit block | equal inputs of AES after about $2^{64}$ blocks of one file; with known plaintext they show as equal values of $m_i\oplus c_{i-1}\oplus c_i$, and a count of these tells a file of a few times $2^{64}$ blocks from random data (@sec:an-7-5) |
| Bicliques, reduced-round and integral attacks | need inputs and outputs of AES under one key, chosen in structures; a file gives neither (@sec:an-7-2) |
| Differential and linear properties | differences do not pass the tweak; equal-mask linear approximations do: one of them needs about $2^{128}$ blocks of one file, all of them together a few times $2^{64}$ ([@sec:an-7-3; @sec:an-7-5]) |
| Related keys | the AES key is an output of a PRF; no two files have keys in a known relation (@sec:an-11-5) |
| Not a group, no complementation | nothing to guard against |
| Grover on AES-256, $2^{128}$ | needs a known pair of AES; within the format only after a tweak is used twice (@sec:an-7-4) |
| Table lookups in software | none: bitsliced or the instructions of the CPU (@sec:an-9) |

## What the scheme needs from AES-256 {#sec:an-11-4}

- **In the deployed scheme**, that the values $E_k(y)\oplus y$ at secret random points $y$ look like those of a random permutation (@sec:an-3), and that the inversion of $y\mapsto E_k(y)\oplus y$ is as hard as for a random permutation, which keeps the tweaks hidden (@sec:an-7-1). The reduction of @sec:an-3-1 gets the first from AES-256 as a pseudorandom permutation that is seen in the forward direction at random inputs, which is less than the pseudorandom permutation at chosen inputs of its standard use; the second is not part of the reduction. Every known attack on AES needs inputs and outputs of AES, or many texts under one key with known differences, or texts under related keys, and the scheme provides none of them.
- **Behind a tweak used twice**, the full strength of AES-256 against a key search with known differences: $2^{256}$ work, $2^{128}$ Grover iterations (@sec:an-7-4), the level of the search for $K$. There is no further layer.
- **What AES-256 gives.** A key as long as $K$ and as one output of HMAC-SHA-256 (@sec:an-5), so that the one line of defence behind the tweak stands at the level of the scheme; speed where the CPU has AES instructions; long public study; and a standard that is in force.

## The key expansion {#sec:an-11-5}

[FIPS 197](#ref-fips-197) (section 5.2, Key Expansion) expands a key of $N_k$ words of 32 bits to one round key for every round and one more. For AES-256, $N_k = 8$:

| | AES-256 |
|---|---|
| Key | 256 bits, $N_k = 8$ |
| Rounds of the cipher | 14 |
| Round keys | 15 |
| Words of the expansion | 60; every eighth word goes through RotWord, SubWord and a round constant, and the word four after it through SubWord |
| Rounds of the key expansion | 7, with the round constants 01 to 40; the last one is cut short after one round key |
| Round keys made by a round of the expansion | two |

The first two round keys are the key itself, and after that one round of expansion serves two rounds of the cipher. Rijndael is designed to be cheap on the processors of the late 1990s, 8-bit smart cards among them, and its key expansion is one that such a card can compute on the fly ([Daemen and Rijmen](#ref-daemen-rijmen-2002), cited from memory). What is known to follow from it:

- The related-key attacks on the full AES-256 work through the slow spread of a difference in this key expansion: $2^{99.5}$ time and data under four related keys ([Biryukov and Khovratovich, 2009](#ref-biryukov-khovratovich-2009)), and with related keys up to 10 of the 14 rounds at a cost that can be carried out ([Biryukov, Dunkelman, Keller, Khovratovich and Shamir, 2010](#ref-biryukov-2010)).
- With one key the analytic attacks reach 9 of the 14 rounds ([Derbez, Fouque and Jean, 2013](#ref-derbez-2013)): five rounds are left.
- None of the related-key attacks applies to keys that are independent outputs of a PRF, which the AES key of every file is. With such keys AES-256 stands at its $2^{256}$, and the key expansion is no reason against it in this scheme.

The theory of key-length extension ([Gaži and Tessaro](#ref-gazi-tessaro-2012) and the work that follows it) caps every construction from a block cipher with a $\kappa$-bit key and an $n$-bit block at about $2^{\kappa+n}$ evaluations of the cipher, which tabulate it; this format claims nothing from AES beyond its own 256-bit key.
