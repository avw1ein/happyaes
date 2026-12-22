# Key search and the hash function {#ch:key-search}

## Key search {#sec:an-4}

With no partial-key test (@sec:an-3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | AES-256 | HappyAES 1.0.0, key file |
|---|---|---|
| Key bits | 256 | 256: $K$, the key of HMAC-SHA-256 |
| Guesses, classical | $2^{256}$ | $2^{256}$ |
| Grover iterations | $2^{128}$ | $2^{128}$ |
| Cost per guess or iteration | one AES-256 | the tag check: HMAC-SHA-256 for the MAC key and over the file, 9 SHA-256 compressions for the smallest file (@sec:an-5-6). The cipher is not needed |
| Data | a few known blocks | one file, any file made with the key file |
| Memory | the round keys | a SHA-256 state and a message block, a few hundred bytes |

AES-256 key search is [NIST](#ref-nist-pqc)'s reference for its highest post-quantum category (category 5); HappyAES with a key file of random keys stands at the same $2^{128}$ Grover iterations.

Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{128}$ iterations | Grover on 256 bits; every key of a file is an output of HMAC under $K$ (@sec:an-3) |
| The AES key of a file | $2^{192}$ iterations | no input or output of AES is seen, so a test of a guess of the 256-bit AES key needs the 128-bit input of AES as well: a search over 384 bits (@sec:an-7-1) |
| MAC key | $2^{128}$ iterations | a 256-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{128}$ iterations | 256-bit tag; the classical forgery attacks and what they need are in @sec:an-6 |
| **Whole scheme, key file** | **about $2^{128}$** | the level of AES-256 |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the AES key and the tweaks, so the parts are not independent, and nobody else has reviewed the construction. @Sec:an-3-1 proves about $2^{222}$ for $2^{32}$ files from two standard assumptions; @sec:an-3-2 proves the classical $2^{256}$ of the first table, with no factor of the number of files, in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, and @sec:an-3-3 about the same for many key files, $2^{255.4}$ for $2^{64}$ files in all, with no factor of their number.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (@sec:an-10).
- **Unicity.** One known block gives 128 bits of constraint against the 256 bits of $K$, and the tag of a file gives 256 more, so one file decides $K$. That is why the test of a guess needs one file and no more.
- **Many key files.** The salt of a file is in the message of its MAC key, and two files draw one salt with probability $2^{-128}$, so a guess of $K$ is tested on the files of one key file at a time. A search for one of $u$ key files takes about $2^{256}$ tests, as a search for one does: no test serves all key files at once (@sec:an-3-3).

## The choice of x: why HMAC-SHA-256 {#sec:an-5}

Every key of a file, every tweak and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it and why $x = 256$.

### Requirement 1: a key as long as the AES key {#sec:an-5-1}

HappyAES 1.0.0 encrypts with AES-256. The key $K$ of the format must therefore be at least as long as the AES key: $|K|\ge 256$ bits. A shorter $K$ would cap AES-256 at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. With $|K| = 256$ the key file of four keys of 16 hexadecimal digits and the 32 bytes of the output of Argon2 match the key of AES-256.

### Requirement 2: the quantum level of AES-256 {#sec:an-5-2}

Against a quantum computer, Grover's search over a 256-bit $K$ takes about $2^{128}$ evaluations, the level of AES-256 and of [NIST](#ref-nist-pqc)'s category 5. 256 bits is therefore the smallest $K$ that does not fall below AES-256. A longer $K$ would raise the level of the search for $K$ above that of AES-256, which the format cannot pass on: behind a tweak used twice (@sec:an-7-4) the AES-256 key is searched in $2^{128}$ Grover iterations whatever $K$ is.

### Requirement 3: a key as long as the output of HMAC {#sec:an-5-3}

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 256$ bits the fitting functions are those with $L = 256$: HMAC-SHA-256, or HMAC-SHA-512/256. HMAC-SHA-384 and HMAC-SHA-512 would ask for a key of 384 or 512 bits, which AES-256 cannot use, and they would give tags of 48 or 64 bytes.

### Requirement 4: the tag {#sec:an-5-4}

The tag has $x$ bits. With $x = 256$:

- guessing a tag succeeds with probability $2^{-256}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{128}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); @sec:an-6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{128}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{256}$ tries, each one a run of the key holder's program.

### Requirement 5: one output, one use {#sec:an-5-5}

One output of HMAC-SHA-256 is 32 bytes: exactly one AES-256 key, or the tweaks of two blocks of 16 bytes. No output is cut into pieces of different use. The AES-256 key is the whole output under its label, and the mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: $K$ as it is | 256 bits: $K$ as it is | 384 bits: more than AES-256 can use | 512 bits: more than AES-256 can use |
| Grover on that key | $2^{128}$, the level of AES-256 | $2^{128}$ | $2^{192}$, above what AES-256 passes on | $2^{256}$, above what AES-256 passes on |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one AES-256 key, or two tweaks | the same | one AES-256 key and 16 bytes of another use | two AES-256 keys, or four tweaks |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### Conclusion: x = 256 {#sec:an-5-6}

The format uses HMAC-SHA-256, a key file of 256 bits, 256 bits of output of Argon2, and a tag of 32 bytes. Of the two functions that meet all five requirements, HMAC-SHA-256 is the one implemented; [RFC 4231](#ref-rfc-4231) gives test vectors for it. SHA-256 and HMAC-SHA-256 are implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104) in `src/sha256.cpp`. They are the only primitive code of the program that is new to it, and they are checked against the examples of FIPS 180-4 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**. SHA-512 is not in the program.

**The cost of one guess of a key file.** A key of 32 bytes fills half a block of SHA-256, so HMAC uses it as it is. Testing a guess of $K$ on the smallest file takes exactly 9 compressions of SHA-256:

| Step | Compressions |
|---|---|
| HMAC under $K$: the inner and the outer key pad | 2 |
| the message `HappyAES 1.0.0 mac` and the salt, 34 bytes, with the padding of SHA-256 one block | 1 |
| the outer hash over the inner digest of 32 bytes | 1 |
| HMAC under the MAC key: the two key pads | 2 |
| header and one block, 56 bytes, with the padding two blocks | 2 |
| the outer hash | 1 |
| **Total** | **9** |

The tag of a longer file takes one more compression for every 64 bytes. No time for one guess is measured. Memory: one SHA-256 state of 32 bytes and one block of 64 bytes.
