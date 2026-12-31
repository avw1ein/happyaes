# Mathematical analysis of HappyAES 1.2.7

HappyAES writes and reads one file format, HappyAES 1.0.0: one AES-256 layer on a 128-bit block in CBC mode, with a secret tweak for every block (the XEX construction), a random salt and IV for every file, and keys, tweaks and tag from HMAC-SHA-256 under a 256-bit key $K$; a phrase gives $K$ through Argon2. This document says what the format gives an attacker, what each attack on it costs, and why the hash function of the format is SHA-256 (section 5). Everything refers to the code in [src/](src/): the cipher is [src/happyaes_cipher.cpp](src/happyaes_cipher.cpp), the derivation of the keys [src/keys.cpp](src/keys.cpp), the container [src/container.cpp](src/container.cpp) and SHA-256 with HMAC [src/sha256.cpp](src/sha256.cpp). Items marked **(tested)** are checked by a test of the suite (section 14). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of section 2. **An attack is costed in three things, work, data and memory, and only the first of them is a number of operations** (section 2.1). Section 3.1 reduces the confidentiality and the integrity of a file to two assumptions, one on HMAC-SHA-256 and one on AES-256, and to the birthday bound of the 128-bit block within one file. Section 3.2 bounds them in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher: there they hold up to about $2^{256}$ evaluations of the two, with no factor of the number of files, against an attacker without a quantum computer, where an evaluation of AES-256 counts in full only beside a search for the tweak keys; section 3.3 shows about the same for many key files, with no factor of their number: $2^{255.4}$ for $2^{64}$ files in all. Claims about the cost of an attack are heuristic arguments about a construction that nobody else has reviewed.

## Contents

1. [The scheme](#1-the-scheme)
2. [Attacker models](#2-attacker-models)
    - [2.1 What an attack costs: work, data and memory](#21-what-an-attack-costs-work-data-and-memory)
3. [The security argument: keys and tweaks from all bits of K](#3-the-security-argument-keys-and-tweaks-from-all-bits-of-k)
    - [3.1 The reduction](#31-the-reduction)
    - [3.2 The bound with ideal primitives](#32-the-bound-with-ideal-primitives)
    - [3.3 More than one key file](#33-more-than-one-key-file)
4. [Key search](#4-key-search)
5. [The choice of x: why HMAC-SHA-256](#5-the-choice-of-x-why-hmac-sha-256)
    - [5.1 Requirement 1: a key as long as the AES key](#51-requirement-1-a-key-as-long-as-the-aes-key)
    - [5.2 Requirement 2: the quantum level of AES-256](#52-requirement-2-the-quantum-level-of-aes-256)
    - [5.3 Requirement 3: a key as long as the output of HMAC](#53-requirement-3-a-key-as-long-as-the-output-of-hmac)
    - [5.4 Requirement 4: the tag](#54-requirement-4-the-tag)
    - [5.5 Requirement 5: one output, one use](#55-requirement-5-one-output-one-use)
    - [5.6 Conclusion: x = 256](#56-conclusion-x--256)
6. [Attacks on HMAC-SHA-256](#6-attacks-on-hmac-sha-256)
7. [Attacks on the single AES-256 layer and the tweak](#7-attacks-on-the-single-aes-256-layer-and-the-tweak)
    - [7.1 What a file shows of AES](#71-what-a-file-shows-of-aes)
    - [7.2 Why the tweak closes the door to structural attacks](#72-why-the-tweak-closes-the-door-to-structural-attacks)
    - [7.3 The cipher layer](#73-the-cipher-layer)
    - [7.4 A tweak used twice](#74-a-tweak-used-twice)
    - [7.5 Equal AES inputs within one file](#75-equal-aes-inputs-within-one-file)
    - [7.6 Simon-type attacks on the tweak](#76-simon-type-attacks-on-the-tweak)
    - [7.7 The mode under superposition queries](#77-the-mode-under-superposition-queries)
8. [Equal plaintext blocks](#8-equal-plaintext-blocks)
9. [Mode properties and key derivation](#9-mode-properties-and-key-derivation)
10. [The phrase: Argon2i and Argon2id with 2 GiB](#10-the-phrase-argon2i-and-argon2id-with-2-gib)
11. [AES-256](#11-aes-256)
    - [11.1 The cipher and this implementation](#111-the-cipher-and-this-implementation)
    - [11.2 What is known about AES-256](#112-what-is-known-about-aes-256)
    - [11.3 How each property meets this scheme](#113-how-each-property-meets-this-scheme)
    - [11.4 What the scheme needs from AES-256](#114-what-the-scheme-needs-from-aes-256)
    - [11.5 The key expansion](#115-the-key-expansion)
12. [Summary of the attacks: work, data and memory](#12-summary-of-the-attacks-work-data-and-memory)
    - [12.1 Beside AES-256-GCM: work, data and memory](#121-beside-aes-256-gcm-work-data-and-memory)
13. [What is not covered](#13-what-is-not-covered)
14. [Where the figures come from](#14-where-the-figures-come-from)
15. [References](#15-references)
    - [15.1 Papers and books](#151-papers-and-books)
    - [15.2 Standards and specifications](#152-standards-and-specifications)
    - [15.3 Statements without a named source](#153-statements-without-a-named-source)

## 1. The scheme

$K$ is 256 bits: the four keys of 16 hexadecimal digits of a key file, or 32 bytes of the output of Argon2 for a phrase (section 10). With $\mathrm{H}_X$ for HMAC-SHA-256 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$ and the 16-byte salt from the header of the file, the keys of a file are

$$k = \mathrm{H}_K\big(\text{"HappyAES 1.0.0 aes"}\,\|\,\text{salt}\big),\qquad
K_{tw} = \mathrm{H}_K\big(\text{"HappyAES 1.0.0 tweak"}\,\|\,\text{salt}\big),$$

$$K_{mac} = \mathrm{H}_K\big(\text{"HappyAES 1.0.0 mac"}\,\|\,\text{salt}\big),\qquad
\lambda = \mathrm{H}_K\big(\text{"HappyAES 1.0.0 pad"}\,\|\,\text{salt}\big)_{0}:$$

the AES-256 key $k$, the tweak key $K_{tw}$ and the MAC key $K_{mac}$ are 32 bytes each, a whole output, and the mask $\lambda$ of the length byte of the padding is the first byte of its output. The tweaks of the blocks $2j$ and $2j+1$ are the two halves of one output under the tweak key:

$$T_{2j}\,\|\,T_{2j+1} = \mathrm{H}_{K_{tw}}\big(\text{"HappyAES 1.0.0 block"}\,\|\,j\big),$$

with $j$ as 8 bytes, most significant first. Let $E_k$ be AES-256 ([FIPS 197](#ref-fips-197)) under $k$. For the padded plaintext blocks $m_0,\dots,m_{n-1}$ of 16 bytes:

$$u_i = m_i\oplus c_{i-1},\qquad c_i = E_k(u_i\oplus T_i)\oplus T_i,\qquad c_{-1} = \mathrm{IV}.$$

Decryption is $m_i = E_k^{-1}(c_i\oplus T_i)\oplus T_i\oplus c_{i-1}$. Writing $E_i(x) = E_k(x\oplus T_i)\oplus T_i$, the scheme is plain CBC over a family of permutations $E_0, E_1, \dots$ of which each member encrypts exactly one block.

A file is `magic | log2 m, t, p, v | salt | IV | c_0 ... c_(n-1) | tag`: the header of 40 bytes (the magic `48 41 01 00`, that is `H`, `A`, 1, 0; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant, 0 Argon2id and 1 Argon2i; a salt of 16 bytes; an IV of 16 bytes), the $n\ge 1$ blocks, and

$$\text{tag} = \mathrm{H}_{K_{mac}}(\text{header}\,\|\,c_0\,\|\cdots\|\,c_{n-1}),$$

32 bytes. Salt and IV are drawn from the system random generator inside the sealing routine (`seal`) on every encryption. No interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero salt or IV. The padding adds 1 to 16 bytes (section 9), so a message of $b$ bytes gives a file of $40 + 16(\lfloor b/16\rfloor + 1) + 32$ bytes, and the smallest file has 88.

Key material by mode:

| | Key file | Phrase |
|---|---|---|
| $K$ | the 32 bytes of the four keys | 32 bytes of the output of Argon2 over the phrase and the salt |
| $k$, $K_{tw}$, $K_{mac}$, $\lambda$ | HMAC-SHA-256 under $K$, as above | the same |
| Salt | input to every key under $K$ | input to Argon2 and to every key under $K$ |
| Varies per file | the salt, hence every key of the file and every tweak, and the IV | the salt, hence $K$ and everything derived from it, and the IV |

The labels share the prefix `HappyAES 1.0.0 ` and differ in the word after it (`aes`, `tweak`, `mac`, `pad` under $K$; `block` under $K_{tw}$), so every key and every tweak is a domain-separated output of a PRF. $K$ keys HMAC and nothing else: AES gets an output of HMAC, never bytes of $K$.

```mermaid
flowchart LR
    m["m_i (16 B)"] --> X1(("XOR"))
    C["c_(i-1) or IV"] --> X1
    T["T_i"] --> X1
    X1 --> L["AES-256 under k"]
    L --> X2(("XOR"))
    T --> X2
    X2 --> CI["c_i"]
    CI -.-> C
```

## 2. Attacker models

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if such an oracle existed.

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole test in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$. Two further terms are used: an **instance** is one permutation $E_i$, AES under the key of a file between the two XORs of one tweak; the **deployed scheme** is the file format, with the tweak and a fresh salt and IV for every encryption.

### 2.1 What an attack costs: work, data and memory

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this document gives all three for every attack (the table of section 12 has them side by side).

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of AES or of SHA-256 that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the structural attacks, texts of one instance or of one AES key. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | **nothing**: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table of a cipher | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess of $K$ is tested on the tag of one file: 9 compressions of SHA-256 for the smallest file (section 5.6) and a few hundred bytes of memory. For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For this scheme it is $2^{256}$ guesses, or $2^{128}$ Grover iterations (section 4).

**Every other attack in this document is limited by data.** Differential and linear cryptanalysis, slide attacks, period finding and the collision attacks on HMAC compare many texts of one instance, of one AES key or of one MAC key. The format gives an instance one block, an AES key one file and a MAC key one tag (sections 3, 6 and 7). In the deployed scheme the data of these attacks is not costly. **It does not exist, and no amount of work makes it.**

**Data comes at the speed of the key holder's machine.** A year has $2^{24.9}$ seconds. The program encrypts 266 MB/s with the threads that compute the tweaks ahead, on a machine with five cores or more (section 14), which is about $16.6$ million blocks of 16 bytes a second, or about $2^{48.9}$ blocks in a year:

| What is made | Rate | Whose machine |
|---|---|---|
| guesses of $K$ | 9 SHA-256 compressions each | the attacker's, and he may have any number of them |
| blocks of a file | about $2^{48.9}$ a year on one machine | the key holder's, and it is the only one |
| $2^{64}$ blocks of one file, 256 EiB, the birthday bound of a 128-bit block, from where on a count of equal values tells a file from random data (section 7.5) | about $2^{15.1}$ years of one machine, some 35 000 years | the key holder's |
| $2^{128}$ blocks of one file, $2^{132}$ bytes, what a linear distinguisher on AES-256 with one mask needs (section 7.3) | about $2^{79.1}$ years of one machine | the key holder's |

The attacker multiplies the first row by the machines he has, and nobody multiplies the others. A file is read into memory as a whole (section 9), so a file of one key holder holds what that machine's RAM holds, many orders of magnitude below $2^{64}$ blocks.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on what must be equal. Every text is held until the count is done, so the memory of such an attack is its data. A collision search among $2^{64}$ blocks holds 256 EiB; among $2^{128}$ tags of 32 bytes, $2^{133}$ bytes.

**Where data has decided.**

- *A block of 64 bits.* In the usual modes equal blocks appear after about $2^{32}$ blocks under one key, 32 GiB, whatever the length of the key. That much data can be had, and there it is the data that sets the limit of the cipher (the Sweet32 attack, [Bhargavan and Leurent](#ref-bhargavan-leurent-2016)). The block of AES has 128 bits, and the same limit lies at $2^{64}$ blocks (section 7.5).
- *AES-256.* The biclique attack takes $2^{254.4}$ computations, less than a factor of four below the key search, and $2^{40}$ chosen texts under one key, where the search needs a few known blocks ([Bogdanov, Khovratovich and Rechberger](#ref-bogdanov-2011); section 11.2). The related-key attack takes $2^{99.5}$ time and as many texts under four keys in a known relation ([Biryukov and Khovratovich](#ref-biryukov-khovratovich-2009); section 11.5): there the data is what decides, because no key holder encrypts under keys that an attacker relates. In this format no input or output of AES is ever visible and the AES keys are independent outputs of a PRF, so none of these attacks has its data (sections 7.1 and 11.3).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another.
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers, and to about $n$ for the period-finding attacks (section 7.6). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals and conclude that cheap QRAM that scales is unlikely with the proposals that exist, though not proven impossible; [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation. Both are known here from their abstracts.
- *In this document.* No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one file and no memory to speak of.

**How this document counts.** Every attack is listed with its work, its data and its memory. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. A data figure says which attacks the format excludes, and what would be left to an attacker if a tweak were ever used twice (section 7.4). The data figures are those of the cheapest attacks known here. They are not lower bounds.

## 3. The security argument: keys and tweaks from all bits of K

Assume that HMAC-SHA-256 under a 32-byte key is a pseudorandom function (PRF). To an attacker without $K$, the AES key, the tweak key, the MAC key and the mask of a file are then independent and uniform, new for every salt; and every tweak $T_i$ is an independent uniform string of 128 bits, since the two halves of a uniform 256-bit output are independent and uniform. Three things follow, and together they are the security argument of the scheme.

**1. What an attacker sees.** Write $x_i = m_i\oplus c_{i-1}$ for the chained input, which the attacker knows if he knows the plaintext, and $y_i = x_i\oplus T_i$ for the input of AES. Because $T_i$ is uniform, used for this block only and independent of everything before it, $y_i$ is uniform and independent of $x_i$. The ciphertext block is

$$c_i = E_k(y_i)\oplus T_i = x_i\oplus F(y_i),\qquad F(y) = E_k(y)\oplus y .$$

The scheme is therefore a one-time pad on $x_i$ whose pad is $F$ at a secret, uniform point that is never used again. All that a file gives an attacker is the list $F(y_0), F(y_1), \dots$ for independent uniform $y_i$ that he does not see. Choosing the plaintext changes nothing, since $y_i$ stays uniform, and there is no decryption oracle, since the tag is checked first.

**2. What that asks of AES.** Confidentiality holds as long as the list $F(y_0), F(y_1), \dots$ at uniform secret points cannot be told from uniform strings. Under the AES key of a file these values are independent draws from one distribution, that of $F(y)$ at a uniform $y$. For a mask $\alpha\ne 0$ the bias of $\alpha\cdot F(y)$ is the correlation of the linear approximation $\alpha\cdot y\oplus\alpha\cdot E_k(y)$, the one with the same mask on both sides of AES. The distribution of $F(y)$ is uniform exactly when all of these correlations are zero, so they are the complete leak. With a random permutation in the place of $E_k$ they are not zero. One of them takes about $2^{128}$ blocks of one file to see (section 7.3). All of them together show as equal values of $F$ at twice the rate of uniform strings, which takes a few times $2^{64}$ blocks of one file to see (section 7.5). For a file of $n$ blocks, an attacker's advantage is at most that against HMAC-SHA-256 under $K$ with four queries, plus that against HMAC-SHA-256 under the tweak key with $\lceil n/2\rceil$ queries and under the MAC key with one, plus that against AES-256 as a permutation seen at $n$ random inputs, plus $n(n-1)/2^{128}$; section 3.1 has the bound for any number of files, with its derivation. This is far less than the XEX proof asks of its cipher. That proof needs a strong pseudorandom permutation because a tweak is used for many blocks; here a tweak is used for one, and AES runs in the forward direction at inputs that nobody chooses. Two extreme cases show the range:

- With $E_k = \mathrm{id}$, $F = 0$ and the scheme outputs $x_i$ in clear. The cipher is necessary.
- With $E_k$ a fixed public linear map for which $E_k\oplus\mathrm{id}$ is invertible, $F(y)$ is exactly uniform and the scheme is perfectly secret in this model, although such a map is no cipher at all.

Under the PRF assumption AES is therefore not the first thing an attacker has to break. It has to keep the tweak from cancelling, to give values of $F$ that cannot be told from uniform strings, and to keep the tweaks out of sight (section 7.1). The confidentiality of the deployed scheme is carried by the tweak, that is by HMAC-SHA-256, as long as AES-256 at random inputs cannot be told from a random permutation and a file stays well below $2^{64}$ blocks (section 3.1).

**3. Key search.** The only secret behind $k$, $K_{tw}$, $K_{mac}$, $\lambda$ and every $T_i$ is $K$, and under the PRF assumption no output helps to find another output or a part of $K$. So **there is no partial-key test**: no guess of fewer than 256 bits can be confirmed or refuted, which leaves brute force over $K$ at about $2^{256}$, or Grover over $K$ for a quantum attacker (section 4). The AES key on its own cannot be searched, because no input or output of AES is ever seen (section 7.1). The cheapest test of a guess does not run the cipher at all: derive the MAC key and check the tag.

**What the argument rests on.**

- **The PRF assumption.** The generic attacks on HMAC-SHA-256 are a search over its 256-bit key and collisions in its 256-bit chaining state, which need about $2^{128}$ queries under one key. A file of $n$ blocks makes four queries under $K$, $\lceil n/2\rceil$ under its tweak key and one under its MAC key. Section 6 lists the published attacks on HMAC-SHA-256 and what each of them needs.
- **AES-256 at random inputs.** That AES-256 under a uniform key cannot be told from a random permutation by its values at uniform inputs that nobody chooses, in the forward direction. Section 11 says what is published about AES-256: under one key no attack on its 14 rounds gains more than a factor of four on the key search, and the one that gains it needs chosen texts.
- **The 128-bit block.** Two blocks of a file have equal inputs of AES with probability $2^{-128}$, and equal values of $F$ with probability $2^{-127}$. A file of a few times $2^{64}$ blocks with known plaintext can be told from random data by a count of these values (section 7.5).
- **One use per tweak.** The tweak depends on the salt and on the block index. The salt has 128 bits, so two files made with one key file share a salt with probability $2^{-128}$ per pair, and about $2^{64}$ files are needed before one such pair is expected. What a shared salt gives is in section 7.4.
- **AES-256 behind the tweak.** If a tweak were ever used twice, the blocks concerned would still be protected by AES-256 under one key, its standard use (section 7.4).

### 3.1 The reduction

This section states the argument of section 3 as a bound on the advantage of an attacker and derives it. It is for a key file: $K$ is 256 uniform bits, and the salt, the IV and the padding of every file come from a generator whose output is uniform.

**The two assumptions as advantages.**

- *HMAC-SHA-256 as a PRF.* A distinguisher puts up to $Q$ messages to a function and answers 0 or 1. $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ is the largest difference, over the distinguishers that run in time $t$, between the probability of the answer 1 when the function is HMAC-SHA-256 under a uniform key of 256 bits and that probability when it is a random function from messages to 256 bits.
- *AES-256 as a permutation at random inputs.* A distinguisher gets up to $Q$ pairs $(y, P(y))$ of a permutation $P$ of the 128-bit blocks, at inputs $y$ that are uniform, independent and not of its choice, and answers 0 or 1. $\mathrm{Adv}^{\mathrm{E}}(Q, t)$ is the largest difference, over the distinguishers that run in time $t$, between the probability of the answer 1 when $P$ is AES-256 under a uniform key and that probability when $P$ is a random permutation. A distinguisher that may choose its $Q$ inputs can draw them, so $\mathrm{Adv}^{\mathrm{E}}(Q, t)$ is at most the advantage against AES-256 as a pseudorandom permutation with $Q$ chosen inputs and no query to the inverse (section 11.4).

**The attacker.** $A$ runs in time $t$ and has two kinds of queries. It chooses each of them after the answers to those before it, and at the end it answers 0 or 1.

| Query | $A$ gives | $A$ gets | Number |
|---|---|---|---|
| Encryption | a message | a file | $q$ files, with $\sigma$ blocks in all and at most $n$ blocks in one file |
| Decryption | a file that no encryption query returned | the message, or the error | $q_d$ files |

**The two worlds.** In the real world `seal` and `unseal` answer under $K$. In the ideal world an encryption query for a message of $b$ bytes gets a header as `seal` writes it, with a fresh salt and IV, and after it $16(\lfloor b/16\rfloor + 3)$ uniform bytes in the place of the blocks and the tag; every decryption query gets the error. $\mathrm{Adv}(A)$ is the probability that $A$ answers 1 in the real world minus that probability in the ideal world.

A small $\mathrm{Adv}(A)$ is two properties at once:

- **Confidentiality.** The files show the number of blocks of a message and nothing else of it, to an attacker who chooses messages and submits files.
- **Integrity.** No file that `seal` did not make is accepted.

The two properties, and the order of this format, encryption and then a MAC over the ciphertext, are the subject of [Bellare and Namprempre](#ref-bellare-namprempre-2000), known here by its bibliographic record. The derivation below uses no result of that paper.

**The bound.** With $t'$ for $t$ and the time to answer the queries of $A$, that is to encrypt the $\sigma$ blocks and to compute the tags of the files submitted:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(4(q+q_d),\,t'\big) + (q+q_d)\,\mathrm{Adv}^{\mathrm{H}}\big(1+q_d,\,t'\big) + \frac{q_d}{2^{256}} + q\,\mathrm{Adv}^{\mathrm{H}}\big(\lceil n/2\rceil,\,t'\big) + q\,\mathrm{Adv}^{\mathrm{E}}(n,\,t') + \frac{\sigma\,(n-1)}{2^{128}} + \frac{q(q-1)}{2\,(2^{128}-1)} .$$

**The derivation.** Seven worlds lead from the real one, world 0, to the ideal one, world 6. Each step replaces one thing, and its cost is one term of the bound:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | HMAC-SHA-256 under $K$ | a random function $\rho$ | $\mathrm{Adv}^{\mathrm{H}}(4(q+q_d), t')$ |
| 2 | HMAC-SHA-256 under the MAC key of every salt | a random function $\mu_s$ for every salt $s$ | $(q+q_d)\,\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{256}$ |
| 4 | HMAC-SHA-256 under the tweak key of every file | a random function for every file | $q\,\mathrm{Adv}^{\mathrm{H}}(\lceil n/2\rceil, t')$ |
| 5 | AES-256 under the AES key of every file | a random permutation $\pi$ for every file | $q\,\mathrm{Adv}^{\mathrm{E}}(n, t')$ |
| 6 | the value $\pi(y_i)\oplus y_i$ of every block | 128 uniform bits | $\sigma(n-1)/2^{128}$ |
| all | the runs in which two files draw one salt | left out | $q(q-1)/(2\,(2^{128}-1))$ |

- **A salt drawn twice.** Let $S$ be the event that two of the $q$ encryption queries draw the same salt. `seal` draws a salt from the generator, among the $2^{128}-1$ values that are not all zero, and the salt depends on nothing else. So in every world $S$ has the same probability, at most $q(q-1)/2$ pairs times $1/(2^{128}-1)$. Let $P_i$ be the probability that in world $i$ the attacker answers 1 and $S$ does not happen. The probability of the answer 1 is at most $P_0 + \Pr[S]$ in world 0 and at least $P_6$ in world 6, so $\mathrm{Adv}(A)\le (P_0 - P_6) + \Pr[S]$, and step $i$ bounds $P_{i-1} - P_i$. Every distinguisher below runs $A$ once, answers its queries, and answers 1 when $A$ does and $S$ has not happened.
- **Step 1: the keys of a file.** The distinguisher answers the queries by the code of `seal` and `unseal`, with the function it is given in the place of HMAC-SHA-256 under $K$. A file takes four messages, the labels `aes`, `tweak`, `mac` and `pad`, each with the salt of the file: at most $4(q+q_d)$ in all. With HMAC-SHA-256 under $K$ this is world 0 and with a random function world 1, so $P_0 - P_1\le \mathrm{Adv}^{\mathrm{H}}(4(q+q_d), t')$. The four messages of a salt differ from each other and from those of every other salt: the message of `tweak` has 36 bytes, and those of `aes`, `mac` and `pad` have 34 and differ in the word before the salt ([src/keys.cpp](src/keys.cpp), `derive_keys`). In world 1 the AES key, the tweak key, the MAC key and the mask of a salt are therefore uniform, and independent of each other and of those of every other salt.
- **Step 2: the MAC keys.** At most $q+q_d$ salts occur, in the files made and in the files submitted. Without $S$ the MAC key of a salt makes one tag, and it checks at most $q_d$ submitted files: at most $1+q_d$ messages. The functions are replaced one salt at a time, in the order in which the salts occur. The distinguisher for a salt uses random functions for the salts before it, the function it is given for this salt, and HMAC-SHA-256 under keys that it draws for the salts after it. Each of the at most $q+q_d$ replacements costs at most $\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$.
- **Step 3: no submitted file is accepted.** The body of a file is the file without its tag: the header, which holds the salt $s$, and the blocks. In world 2 the tag of a body $x$ is $\mu_s(x)$, and `unseal` compares the tag before it decrypts ([src/container.cpp](src/container.cpp)), so a submitted file whose tag is not that of its body gets the error and nothing else. Take a submitted file with the body $x$ and the tag $\tau$. If an encryption query has returned the body $x$, it returned it with the tag $\mu_s(x)$, and $\tau$ is another value, since the file is none that was returned: the answer is the error. If not, nothing that $A$ has seen in world 3 before this query depends on $\mu_s(x)$, so $\tau$ is that value with probability $2^{-256}$. Worlds 2 and 3 run alike until a submitted file carries the tag of its body, which in world 3 happens to one of the $q_d$ files with probability at most $q_d/2^{256}$.
- **Step 4: the tweak keys.** From world 3 on, a submitted file meets no key. The tweak keys that are used are those of the $q$ files made, whose salts differ without $S$. A file puts the numbers of its pairs of blocks to HMAC-SHA-256 under its tweak key, with the label `block`: at most $\lceil n/2\rceil$ messages, which differ as the numbers do. The functions are replaced one file at a time, as in step 2, each at a cost of at most $\mathrm{Adv}^{\mathrm{H}}(\lceil n/2\rceil, t')$. In world 4 every output is 256 uniform bits and its two halves are the tweaks of two blocks, so the tweak of every block of every file is uniform and independent of every other tweak and of every key.
- **Step 5: the AES keys.** In world 4 the tweak $T_i$ of a block is uniform, used for this block only, and independent of the chained input $x_i = m_i\oplus c_{i-1}$, which is made from the message, the IV and the blocks before. So $y_i = x_i\oplus T_i$ is uniform and independent of $x_i$ and of everything made before it, whatever message $A$ chose, and $c_i = E_k(y_i)\oplus T_i = x_i\oplus y_i\oplus E_k(y_i)$. A file is therefore made alike by drawing a uniform $y_i$ for every block and computing $c_i$ from $x_i$, $y_i$ and $E_k(y_i)$, without a tweak. No file is decrypted, so AES runs in the forward direction only, under the AES keys of the $q$ files made, which without $S$ are uniform and independent. The permutations are replaced one file at a time. The distinguisher for a file uses random permutations for the files before it and AES-256 under keys that it draws for the files after it. For this file it takes a pair $(y_i, P(y_i))$ for every block, at most $n$ of them, and computes $c_i = x_i\oplus y_i\oplus P(y_i)$. Each replacement costs at most $\mathrm{Adv}^{\mathrm{E}}(n, t')$.
- **Step 6: the blocks.** In world 5 a block is $c_i = x_i\oplus v_i$ with $v_i = \pi(y_i)\oplus y_i$, and $\pi$ can be drawn value by value: at an input that the file has not had, it takes a uniform value among those it has not taken. In world 6, $v_i$ is 128 uniform bits. For every block draw a uniform $y_i$ and a uniform $z_i$. World 6 takes $v_i = z_i\oplus y_i$, which is uniform and independent of everything before it. World 5 takes $\pi(y_i) = z_i$, and so the same $v_i$, unless $y_i$ is the input of an earlier block of the file or $z_i$ is the value of $\pi$ at one. The two worlds run alike until one of these two happens. For the block with the number $i$ of a file each of them has a probability of at most $i/2^{128}$, which for a file of $n_f$ blocks adds up to at most $n_f(n_f-1)/2^{128}$, and for all files to at most $\sigma(n-1)/2^{128}$.
- **World 6 is the ideal world.** A block is $c_i = m_i\oplus c_{i-1}\oplus v_i$ with 128 uniform bits $v_i$ that are used for nothing else, so it is uniform whatever the message, the padding, the mask, the IV and the blocks before it are. The tag of a file is the value of $\mu_s$ at one message, for a salt that no other file has, so it is uniform and independent of everything else. Every decryption query gets the error.

**What the bound says.**

- **An attacker on the format is an attacker on one of the two primitives.** Four of the seven terms are advantages against HMAC-SHA-256 as a PRF and against AES-256 at random inputs. The reduction does not say how large they are: that is the subject of sections 6 and 11.
- **Three terms are numbers.** A guessed tag, $q_d/2^{256}$. A salt drawn twice, about $q^2/2^{129}$: $2^{-65}$ for $2^{32}$ files (section 7.4); the bounds of sections 3.2 and 3.3 have no such term. Equal values within a file, at most $n^2/2^{128}$ for a file of $n$ blocks: $2^{-64}$ for a file of $2^{32}$ blocks, 64 GiB.
- **The term of the blocks is the birthday bound of the 128-bit block, and an attack reaches half of it.** With known plaintext, $v_i = m_i\oplus c_{i-1}\oplus c_i$ is visible. Two blocks of a file have equal values with probability $2^{-127}$, twice that of two uniform strings, and a count of the equal values has an advantage of about $n^2/2^{129}$ for a file of $n$ blocks, as long as $n$ is well below $2^{64}$ (section 7.5). The term comes from the mode and from the length of the block and not from AES-256: it stands with a random permutation in its place.
- **Integrity does not rest on AES.** Steps 1 to 3 are the integrity of a file. AES is not in them, and neither is the number of blocks of a file. A salt drawn twice leaves them standing, with two tags under one MAC key and $2+q_d$ messages in the place of $1+q_d$. If the key search is the best attack on HMAC-SHA-256 (the factors below), the three terms come to about $(q+q_d+1)\,t/2^{256}$ for the work $t$, which reaches 1 at about $2^{223}$ for $2^{32}$ files made and as many submitted.
- **AES forward, at inputs that nobody chooses.** Step 5 puts no chosen input to AES and no query to its inverse: the tweak makes every input uniform whatever the message is, and from world 3 on nothing is decrypted. The standard use of AES-256 asks more of it, a pseudorandom permutation at chosen inputs, and the XEX proof asks for one in both directions (section 3).
- **Hiding its input is not asked of AES.** The bound asks of AES-256 that its values at random inputs look like those of a random permutation. That $y\mapsto E_k(y)\oplus y$ cannot be inverted, which keeps the tweaks out of sight (sections 7.1 and 11.4), is not in the bound: under the PRF assumption a tweak that became known would show nothing of another tweak or of a key.
- **The factors $q$ and $q+q_d$.** A replacement of one key at a time costs the advantage against one key, times the number of keys. If the search for a key is the best attack on each key, with an advantage of about $t/2^{256}$ for the work $t$, the four terms come to about $(3q + q_d)\,t/2^{256}$. For $2^{32}$ files that reaches 1 at a work of about $2^{222}$, where the count of section 4 has $2^{256}$. The difference is the search for one of many keys at once. In this format a guess of a MAC key is tested on one file at a time, because the message that is tagged holds the salt of its file, and the AES key and the tweak key of a file cannot be tested on their own (section 7.1). The reduction does not make that count. Section 3.2 makes it, in a model in which both primitives are ideal, and reaches about $2^{256}$ with no factor of the number of files.
- **A quantum computer with classical queries (Q1).** Every distinguisher runs $A$ once, from start to end, and answers classical queries, and the three numbers hold for any attacker. The bound therefore holds for an attacker with a quantum computer, with $\mathrm{Adv}^{\mathrm{H}}$ and $\mathrm{Adv}^{\mathrm{E}}$ taken over distinguishers with a quantum computer and classical queries.

**What the bound does not cover.**

- **A phrase.** There $K$ is an output of Argon2 over the phrase and the salt, and it is unknown as far as the phrase is. A bound for that mode needs a model of Argon2 and a count of the guesses of the phrase (section 10).
- **More than one key file.** The bound is for one $K$. Section 3.3 bounds many key files in the model of section 3.2.
- **Blocks near the birthday bound.** The term of the blocks is 1 or more where the blocks of all files times those of the largest file reach about $2^{128}$: for one file of $2^{64}$ blocks, 256 EiB, as for $2^{64}$ files of $2^{32}$ blocks, 64 GiB each. There the bound says nothing (section 7.5).
- **$2^{64}$ files or more.** There the term of the salts is about $1/2$ or more, and a salt drawn twice is to be expected (section 7.4). The bounds of sections 3.2 and 3.3 have no such term.
- **Superposition queries (Q2)** (sections 7.6 and 7.7).
- **What is outside the two worlds.** A generator whose output is not uniform, side channels (section 9), and an implementation that does not compute what section 1 says.
- **Review.** Nobody else has checked the derivation.

### 3.2 The bound with ideal primitives

The bound of section 3.1 replaces one key at a time, and each replacement costs the advantage against one key, which includes a search for that key with all of the work: that is where its factors $q$ and $q+q_d$ come from. This section counts the search itself. It does so in a model in which both primitives are ideal, and there the terms of the evaluations of the primitives reach 1 at about $2^{256}$, with no factor of the number of files. An evaluation of AES-256 is counted in two ways, with the tweaks known and with the tweaks secret, and the bound takes the smaller count. Section 3.1 leaves out the runs in which two files draw one salt; in this model they are counted, and they cost a term of $2^{-128}$ for $2^{64}$ blocks in all. It is for a key file, as section 3.1 is, and for an attacker without a quantum computer.

**The model.**

- *HMAC-SHA-256 as a keyed random function.* $R$ maps a key of 32 bytes and a message to 256 bits, every value uniform and independent of all the others (a keyed random oracle). The format takes $R(X, M)$ wherever section 1 has $\mathrm{H}_X(M)$, and the attacker can evaluate $R$ at any key and message, as it can compute HMAC-SHA-256. [Dodis, Ristenpart, Steinberger and Tessaro](#ref-dodis-2012) show that HMAC on a Merkle-Damgård hash function such as SHA-256, with keys of one fixed length shorter than its block, is indifferentiable from such a function if its compression function is ideal, up to a term below $13c^2/2^{256}$ for $c$ evaluations of the compression function in all. By the composition theorem of indifferentiability ([Maurer, Renner and Holenstein](#ref-maurer-2004)), a bound proven with $R$ then holds for HMAC up to that term, in a game with one attacker in one stage, as this one is; [Ristenpart, Shacham and Shrimpton](#ref-ristenpart-2011) prove it with concrete terms for such games and show that it fails for games of more than one stage. Every key of this format has 32 bytes, against a block of 64. The term reaches 1 at about $2^{126}$ evaluations, so from an ideal compression function the bound of this section holds up to about $2^{126}$; its $2^{256}$ takes HMAC-SHA-256 itself as the random function. HMAC-SHA-256 is not one: the generic attacks of section 6 tell it from one with about $2^{128}$ tags under one key, some of them on chosen messages, and this format makes one tag under a key, on a message that nobody chooses.
- *AES-256 as an ideal cipher.* $E$ gives every key of 256 bits its own permutation of the 128-bit blocks, uniform and independent of those of the other keys, and the attacker can evaluate $E$ and its inverse under any key. AES-256 is not an ideal cipher: a difference in its key can be followed through the key expansion, and the related-key attacks rest on that (section 11.5). The AES keys of this format are values of $R$ at different messages, and no two of them stand in a known relation.

**The attacker.** $A$ has the queries of section 3.1: $q$ files made, with $\sigma$ blocks in all and at most $n$ in one file, and $q_d$ files submitted. Besides, it makes $q_h$ evaluations of $R$ and $q_e$ of $E$ or its inverse. Of the evaluations of $R$, $q_K$ are at messages of 34 or 36 bytes, $q_{tw}$ at messages of 28 bytes and $q_{mac}$ at messages of 56 bytes or more, so $q_K + q_{tw} + q_{mac}\le q_h$. Its running time does not enter: the bound holds for every attacker with these numbers. The two worlds are those of section 3.1, with $R$ and $E$ in both; in the ideal world they have nothing to do with the files.

**The bound.**

$$\mathrm{Adv}(A)\;\le\;\frac{q_K+q_{mac}+q_d}{2^{256}} + \frac{\beta\,q_e}{2^{256}} + \frac{q(q-1)}{2^{257}} + \frac{\sigma\,(n-1)}{2^{128}} + \frac{\sigma(\sigma-1)}{(2^{128}-1)^2} ,$$

with

$$\beta \;=\; \min\Big\{\,1+\frac{\sigma(\sigma+7)}{2\,(2^{128}-1)},\;\; \frac{\sigma}{2^{127}} + \frac{q\,q_{tw}}{2^{256}}\Big\} .$$

The factor $\beta$ is what one evaluation of AES-256 counts, in units of $2^{-256}$. Its first value is the count for an attacker that knows every tweak. Its second value uses that the tweaks are secret, and it is the smaller of the two unless the attacker also evaluates $R$ at messages of 28 bytes under about $2^{256}/q$ keys or more (step 4 below). For $q\,q_{tw}\le 2^{128}$, with rounded figures:

| Blocks in all | $2^{32}$ | $2^{48}$ | $2^{60}$ |
|---|---|---|---|
| $\beta$ | $2^{-95}$ | $2^{-79}$ | $2^{-67}$ |
| Evaluations of AES-256 at which $\beta q_e/2^{256}$ is 1 | $2^{351}$ | $2^{335}$ | $2^{323}$ |

**The derivation.** Five worlds lead from the real one, world 0, to the ideal one, world 4. A function that only the format uses is one that $A$ cannot evaluate. If two worlds run alike until an event happens, the probabilities of the answer 1 in them differ by at most the probability of that event, and each step bounds that probability:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | $R$ under $K$, at the messages of the keys of a salt | a random function $\rho$ that only the format uses | $q_K/2^{256}$ |
| 2 | $R$ under the MAC key of every salt, at the bodies that hold the salt | a random function $\mu_s$ for every salt $s$, that only the format uses | $q_{mac}/2^{256}$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{256}$ |
| 4 | the block $E_k(y_i)\oplus T_i$ and the tag of every file | $z_i\oplus T_i$, with 128 uniform bits $z_i$, and 256 uniform bits | $q(q-1)/2^{257} + \sigma(n-1)/2^{128} + \sigma(\sigma-1)/(2^{128}-1)^2 + \beta q_e/2^{256}$ |

- **A salt drawn twice.** Unlike section 3.1, the derivation does not leave out the runs in which two files draw one salt. Two such files have one AES key, one tweak key and one MAC key in every world, since $R$ and $\rho$ are functions. Steps 1 to 3 do not need the salts to differ, and step 4 counts what a shared AES key changes. With $P_i$ the probability that $A$ answers 1 in world $i$, $\mathrm{Adv}(A) = P_0 - P_4$, and step $i$ bounds $P_{i-1} - P_i$.
- **Step 1: $K$.** The format evaluates $R$ under $K$ at the four messages of a salt, which have 34 or 36 bytes. Its other messages have other lengths: 28 bytes under a tweak key, and under a MAC key a body (section 3.1, step 3) of 56 bytes or more, since `unseal` refuses a file with less than one block before it computes the tag ([src/container.cpp](src/container.cpp)). World 1 takes $\rho$ for the values under $K$. Worlds 0 and 1 run alike until $A$ evaluates $R$ under $K$ at a message of 34 or 36 bytes. In world 1 nothing uses $K$, so $A$ chooses its keys knowing nothing of it, and the event has a probability of at most $q_K/2^{256}$.
- **Step 2: the MAC keys.** In world 1 the MAC key of a salt $s$ is a value of $\rho$, and the format evaluates $R$ under it at bodies that hold $s$ at bytes 8 to 23: those of the files it makes with $s$, and those of the files submitted with $s$. World 2 takes $\mu_s$ for these values. Worlds 1 and 2 run alike until $A$ evaluates $R$ at a message $x$ of 56 bytes or more under the MAC key of the salt at bytes 8 to 23 of $x$. An evaluation can meet the key of that one salt only, and in world 2 nothing uses that key, so the event has a probability of at most $q_{mac}/2^{256}$. By the lengths of the messages, an evaluation counts in step 1 or in step 2, and not in both.
- **Step 3: no submitted file is accepted.** As step 3 of section 3.1, with $\mu_s$ a function that only the format uses: at most $q_d/2^{256}$.
- **Step 4: the blocks and the tags.** In world 3 nothing is decrypted, and the AES key $k$ of a salt serves the blocks of the files made with that salt and nothing else of the format. Its permutation can be drawn value by value, as in step 6 of section 3.1, at the inputs of the blocks and at the evaluations of $A$ under $k$, and $\mu_s$ at the bodies of the files made with $s$. World 4 draws a uniform $z_i$ for every block and outputs $c_i = z_i\oplus T_i$, gives every file 256 uniform bits as its tag, and answers the evaluations of $A$ from permutations that the files do not touch. World 3 takes $E_k(y_i) = z_i$, and the same 256 bits for the value of $\mu_s$ at the body of the file, which give the same block and the same tag, and the two worlds run alike unless one of four events happens:
    - *Two files with different salts and one AES key.* The AES keys of two salts are values of $\rho$ at different messages: at most $q(q-1)/2^{257}$.
    - *Equal inputs or equal outputs within a file.* In world 4 the input $y_i = m_i\oplus c_{i-1}\oplus T_i$ of a block after the first is uniform and independent of the inputs before it, whatever the tweaks are, because $c_{i-1} = z_{i-1}\oplus T_{i-1}$; and $z_i$ is uniform. As in step 6 of section 3.1: at most $\sigma(n-1)/2^{128}$.
    - *Equal inputs or equal outputs between two files with one salt.* Such files have one AES key. Take two files of $n'$ and $n''$ blocks, the second made after the first. The salt, the IV and the $z_i$ of the second are drawn in its query, independent of each other and after $A$ has chosen its message. Its salt is that of the first file with probability $1/(2^{128}-1)$. The input of its first block takes a given value with probability at most $1/(2^{128}-1)$, since the IV is uniform among the $2^{128}-1$ values that are not all zero, and the input of a later block with $2^{-128}$, by $z_{i-1}$. So each of its blocks has the input of one of the $n'$ blocks of the first file with probability at most $n'/(2^{128}-1)$, and the output with at most $n'/2^{128}$. With the salt that is at most $2n'n''/(2^{128}-1)^2$ for the two files, and $\sigma(\sigma-1)/(2^{128}-1)^2$ over all pairs, since every file has a block. Two files with one salt and one body would have one tag in world 3 and two independent ones in world 4; but their first blocks $z_0\oplus T_0$ would be equal, with one $T_0$ under one salt, so they would have equal outputs, an event of this kind.
    - *An evaluation of $A$ that meets a block.* It is under the AES key of a file, and its input is the input $y_i$ of a block of that file or its output is the output $z_i$, whether the file is made before it or after. In world 4 the AES keys are used for nothing, so they are independent of everything that $A$ sees. There are two counts of this event, and its probability is at most the smaller of them, $\beta q_e/2^{256}$. The first count holds even if $A$ knows every tweak, and with it every $y_i$ and $z_i$, and it comes to at most $(q_e/2^{256})\big(1+\sigma(\sigma+7)/(2\,(2^{128}-1))\big)$:
        - *A value that $A$ chooses*, the input of $E$ or the output of $E^{-1}$. The largest number of blocks that share one input is at most one more than the number of pairs of blocks with equal inputs, and on average there are at most $\sigma(\sigma-1)/(2\,(2^{128}-1))$ such pairs, since two blocks have equal inputs with probability at most $1/(2^{128}-1)$, by the IV or the $z_{i-1}$ of the later one; the same holds for the outputs. The evaluation meets those blocks only if its key is that of one of their files, $2^{-256}$ for each: at most $\big(1+\sigma(\sigma-1)/(2\,(2^{128}-1))\big)/2^{256}$ for an evaluation.
        - *A value that $E$ draws*, the output of $E$ or the input of $E^{-1}$. It is uniform among the values not yet taken under its key, and the $y_i$ and $z_i$ of a block made after it are uniform, the input of a first block among $2^{128}-1$ values. Under a key with at most $2^{127}$ evaluations, at least $2^{127}$ values are free, so the value is that of a given block with probability at most $2^{-127}$. The key is that of the block's file with probability $2^{-256}$, so over all blocks an evaluation meets one with probability at most $2\sigma/2^{384}$. There are at most $q_e/2^{127}$ keys with more evaluations, and one of the $q$ files has one of them with probability at most $q\,q_e/2^{383}$, which is at most $2\sigma q_e/2^{384}$, since every file has a block.
        - *The second count: the tweaks are secret.* In world 4 a block is $c_i = z_i\oplus T_i$ with $z_i$ uniform and used for nothing else, so nothing that $A$ sees, at any point of the run, depends on a tweak, on a tweak key or on an AES key. An evaluation with the input $a$ and the output $b$, whichever of the two $A$ chose, meets block $i$ of a file only if its key is the AES key of the file and $a = y_i$ or $b = z_i$. With $x_i = m_i\oplus c_{i-1}$ these say $T_i = a\oplus x_i$ or $T_i = b\oplus c_i$: the tweak is one of two values that are fixed by what $A$ sees. The tweak is one half of the value of $R$ under the tweak key of the file at the message of the block, 28 bytes. There are two cases:
            - *$A$ never evaluates $R$ under that tweak key at that message.* The value of $R$ is then uniform whatever $A$ sees, and independent of the AES key, which is a value of $\rho$ at another message. The evaluation meets the block with probability at most $2\cdot 2^{-128}\cdot 2^{-256}$: over the $\sigma$ blocks and the $q_e$ evaluations, at most $\sigma q_e/2^{383}$.
            - *$A$ evaluates $R$ under the tweak key of a salt, at a message of 28 bytes, and $E$ under the AES key of the same salt.* The two keys are values of $\rho$ at two messages, uniform and independent of each other and of what $A$ sees. $A$ evaluates $R$ at messages of 28 bytes under at most $q_{tw}$ keys and $E$ under at most $q_e$ keys: at most $q_{tw}q_e/2^{512}$ for a salt, and $q\,q_{tw}q_e/2^{512}$ for the at most $q$ salts of the files made.

          Together, at most $(q_e/2^{256})\big(\sigma/2^{127} + q\,q_{tw}/2^{256}\big)$.
- **World 4 is the ideal world.** A block is $z_i\oplus T_i$ with $z_i$ uniform and used for nothing else, so it is uniform whatever the message, the padding and the tweak are, also where two files have one salt and so one tweak. The tag of a file is 256 uniform bits. Every decryption query gets the error. The format still evaluates $R$ under the tweak keys, and nothing that $A$ sees depends on those values, so $R$ and $E$ have nothing to do with the files.

**What the bound says.**

- **About $2^{256}$ evaluations of HMAC-SHA-256, with no factor of the number of files.** The terms of the evaluations are $(q_K + q_{mac} + q_d)/2^{256}$ and $\beta q_e/2^{256}$, with $\beta$ at most $1+2^{-8}$ below $2^{60}$ blocks in all, 16 EiB. They reach 1 at about $2^{256}$ evaluations, for $2^{32}$ files as for one, and the evaluations that reach it are those of $R$ at the messages of the keys and of the tags: the key search of section 4, which does not run the cipher. That is the count of section 4, as a bound, where section 3.1 proves about $2^{222}$ for $2^{32}$ files.
- **An evaluation of AES-256 counts in full only beside a search for the tweak keys.** For an attacker with $q\,q_{tw}\le 2^{128}$, $\beta$ is about $\sigma/2^{127}$, $2^{-67}$ for $2^{60}$ blocks in all, and the term $\beta q_e/2^{256}$ reaches 1 at about $2^{383}/\sigma$ evaluations of AES-256, $2^{323}$. That is the search of section 7.1 for an AES key together with the input of a block, $2^{384}$, made against $\sigma$ blocks at once and at the input and the output of an evaluation. The evaluations of $R$ at messages of 28 bytes are in no term of their own: a guess of a tweak key is tested only by an evaluation of AES-256.
- **The term $q\,q_{tw}/2^{256}$ of $\beta$ is a count, and no attack known here reaches it.** It takes any evaluation of $R$ under the tweak key of a salt together with any evaluation of $E$ under the AES key of that salt. A test needs more: the evaluation of $E$ at the one input that the guessed tweak gives for a block of a file with that salt. The count is the product of two guesses of 256 bits, and since $\beta$ is at most its first value, it never raises the bound above the count with known tweaks.
- **Both counts are reached at toy sizes, and the term $q\,q_{tw}/2^{256}$ is not.** [tools/toy_format.py](tools/toy_format.py) runs three attackers in world 4, with keys of 8 bits, blocks of 6 bits, two files of two blocks and 16 evaluations of $E$. One that is told the input of a block meets a block in 0.064 of the runs, where $q_e/2^{8}$ is 0.0625. One that is not told it and evaluates $R$ nowhere meets a block in 0.0073 of the runs, where the count $2\sigma q_e/(2^{6}\,2^{8})$ is 0.0078. One that also makes 16 guesses of a tweak key has evaluated $R$ under the tweak key and $E$ under the AES key of one salt in 0.0073 of the runs, where the count $q\,q_{tw}q_e/2^{16}$ is 0.0078, and meets a block of such a salt in 0.0006.
- **The number of files is limited by the blocks alone.** The bound has no term of the salts. Of the terms of the files and the blocks, $\sigma(n-1)/2^{128}$, the birthday bound of the 128-bit block within each file, reaches 1 first where the files have more than one block: where the blocks of all files times those of the largest file, less one, come to $2^{128}$. The other two reach 1 only near $2^{128}$ blocks or files in all. For files of one size these terms stay below 1 up to about $2^{128}$ files of one block, $2^{116}$ files of 1 KiB, $2^{96}$ of 1 MiB, $2^{76}$ of 1 GiB and $2^{64}$ of 64 GiB, and a count of equal values within the files reaches about half of $\sigma(n-1)/2^{128}$ (section 7.5). For files of one block, an attacker who has one message encrypted again and again reaches about half of $\sigma(\sigma-1)/(2^{128}-1)^2$: two of its files with one salt and one IV are one file, which [tools/toy_format.py](tools/toy_format.py) shows at toy sizes.
- **Why there is no factor $q$.** A guess of a key is tested on one key, or on about one, by three properties of the format:
    - the messages under $K$ have 34 or 36 bytes and those under a MAC key 56 or more, so an evaluation of $R$ is a guess at $K$ or at a MAC key, and not at both;
    - every message under a MAC key holds the salt of its file, so a guess of a MAC key is tested on the files of one salt;
    - the inputs of AES are uniform, by the IV and the chaining, so a chosen input is that of about one block, and a guess of an AES key is tested on about one file.
- **What the tweak adds in this model.** No step concerns the tweak keys, and the first count of step 4 holds even if $A$ knows every tweak: it needs a secret AES key and uniform inputs, and the IV and the chaining give those. With known tweaks the bound is about $(q_K + q_{mac} + q_e + q_d)/2^{256}$. The secret tweak takes the evaluations of AES-256 out of it: $\beta$ falls from about 1 to about $\sigma/2^{127}$. In the bound of section 3.1 the tweak makes the inputs of AES uniform and independent of the message, so that AES-256 is asked to be a permutation at random inputs only (step 5 there).
- **Integrity rests on HMAC-SHA-256 alone.** By steps 1 to 3, a file that `seal` did not make is accepted with probability at most $(q_K + q_{mac} + q_d)/2^{256}$, for any number of files and of blocks, whether or not two files have one salt.
- **A model in the place of assumptions.** The bound holds for every attacker with these numbers of evaluations, whatever its running time, since in the model there is nothing else to break. It rests on the model instead: an attack on the format below the bound has to use a property of HMAC-SHA-256 or of AES-256 that a random function or an ideal cipher does not have. The bound of section 3.1 rests on two standard assumptions about the functions themselves.

**The same count from HMAC-SHA-256 as a PRF.** The model of this section takes HMAC-SHA-256 for a random function. With AES-256 alone taken for an ideal cipher, the first count of step 4 follows from HMAC-SHA-256 as a PRF, without the factor of the number of files of section 3.1. Let $\mathrm{Adv}^{\mathrm{H}}_u(Q, t)$ be $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ of section 3.1 with $u$ functions in the place of one: the distinguisher puts up to $Q$ messages in all, each to a function of its choice and no message to two of them, and the functions are HMAC-SHA-256 under $u$ independent uniform keys of 256 bits, or $u$ independent random functions. For the attacker of section 3.1 with $q_e$ evaluations of $E$ or its inverse besides, and with $t'$ for $t$ and the time to answer its queries and its evaluations:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(4(q+q_d),\,t'\big) + \mathrm{Adv}^{\mathrm{H}}_{q+q_d}\big(q+q_d,\,t'\big) + \frac{q_d}{2^{256}} + \frac{q_e}{2^{256}}\Big(1+\frac{\sigma(\sigma+7)}{2\,(2^{128}-1)}\Big) + \frac{q(q-1)}{2^{257}} + \frac{\sigma\,(n-1)}{2^{128}} + \frac{\sigma(\sigma-1)}{(2^{128}-1)^2} .$$

- **Step 1** is step 1 of section 3.1, with a distinguisher that draws $E$ value by value, as the evaluations of $A$ and the blocks need it. No run is left out: files with one salt share their keys, as in this section.
- **Step 2: the MAC keys at once.** The distinguisher is given $q+q_d$ functions and takes one for every salt, in the order in which the salts occur. To the function of a salt it puts the bodies of the files with that salt, made or submitted: at most $q+q_d$ messages in all. A body holds its salt, so no message goes to two functions. With HMAC-SHA-256 under uniform keys this is the world after step 1, and with random functions a world in which a function $\mu_s$ that only the format uses makes the tags of every salt.
- **Steps 3 and 4** are those of this section, step 4 with its first count. The AES key of a salt is a value of $\rho$ that nothing else uses, and the first count asks nothing of the tweaks, which here are values of HMAC-SHA-256 under a key that is another value of $\rho$. The second count is not open here: it needs the tweaks of a file to be uniform, and every file puts the same messages to its tweak key, so the tweak keys are replaced one file at a time only, at the cost $q\,\mathrm{Adv}^{\mathrm{H}}(\lceil n/2\rceil, t')$ of section 3.1.
- **What it says.** Replacing the functions one at a time bounds $\mathrm{Adv}^{\mathrm{H}}_u$ by $u$ times the advantage for one. How far below that it lies is a property of HMAC-SHA-256 and not of the reduction. [Backendal, Bellare, Günther and Scarlata](#ref-backendal-2023) reduce the advantage against HMAC for many keys, with no factor of their number, to three advantages against the compression function of SHA-256: as a PRF keyed by its chaining value, as a PRF keyed by its message block, and as a PRF keyed by its message block under related keys, those that the two pads of HMAC make of one key (their Theorem 10). Each of the three is for many keys at once, in a game in which one input may be put under every key, and no result known here bounds them. If the search for a key is the best attack, each of the two advantages is about $t/2^{256}$, since a body holds its salt and a guess is tested against one MAC key at a time, and the terms that grow with the work come to about $3\,t/2^{256}$: 1 at a work of about $2^{254.4}$, where section 3.1 has about $2^{222}$ for $2^{32}$ files. The count of the evaluations of $E$ is of classical evaluations, as in the rest of this section.

**What the bound does not cover.**

- **A quantum computer.** An attacker with one evaluates $R$ and $E$ in superposition, as Grover's algorithm does, and the count of this section is of classical evaluations. For such an attacker with classical queries (Q1) the bound of section 3.1 holds, and the key search of section 4 takes $2^{128}$ iterations.
- **The functions themselves.** The model replaces them. From an ideal compression function of SHA-256, the result of Dodis et al. carries the bound only to about $2^{126}$ evaluations of that function, and an ideal cipher has no related keys, which AES-256 has (section 11.5).
- **Blocks near the birthday bound.** Where the blocks of all files times those of the largest file reach about $2^{128}$, as for one file of $2^{64}$ blocks or $2^{96}$ files of 1 MiB, the term $\sigma(n-1)/2^{128}$ is 1 or more and the bound says nothing (section 7.5).
- **What section 3.1 does not cover:** a phrase, and what is outside the two worlds. More than one key file is the subject of section 3.3.
- **Review.** Nobody else has checked the derivation.

### 3.3 More than one key file

Sections 3.1 and 3.2 are for one key file. This section bounds the files of many key files at once, in the model of section 3.2 and against an attacker without a quantum computer. The terms of the evaluations of the primitives reach 1 at about $2^{256}/\nu$ evaluations for any number of key files, where $\nu$, a bound on the expected largest number of key files that make files with one salt, is at most $1+2^{-65}$ for $2^{32}$ files in all, about 1.5 for $2^{64}$, and at most 34.04 below $2^{128}$. It is the setting of the bounds for many users of AES-256-GCM ([Bellare and Tackmann](#ref-bellare-tackmann-2016), [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018)), which section 12.1 puts beside it.

**The attacker.** There are $u$ key files, whose keys $K_1,\dots,K_u$ are 256 uniform bits each and independent of each other. $A$ has the queries of section 3.2, and each query names a key file: $q$ files made in all, with $\sigma$ blocks in all and at most $n$ in one file, and $q_d$ files submitted, none of them to a key file that returned it. A file submitted to a key file is *foreign* if that key file has made no file with its salt before; $q_f$ of the files submitted are foreign. $A$ makes $q_h$ evaluations of $R$, of which $q_K$ are at messages of 34 or 36 bytes, $q_{tw}$ at messages of 28 bytes and $q_{mac}$ at messages of 56 bytes or more, and $q_e$ of $E$ or its inverse. As in section 3.2, its running time does not enter. In the real world `seal` and `unseal` answer under the key of the key file named. In the ideal world every file made is a header and uniform bytes, as in section 3.1, and every file submitted gets the error.

**The bound.**

$$\mathrm{Adv}(A)\;\le\;\frac{\nu\,(q_K+q_{mac})+q_d}{2^{256}} + \frac{q_f}{2^{242}} + \frac{1}{2^{268}} + \frac{u(u-1)}{2^{257}} + \frac{\beta\,q_e}{2^{256}} + \frac{q(q-1)}{2^{257}} + \frac{\sigma\,(n-1)}{2^{128}} + \frac{\sigma(\sigma-1)}{(2^{128}-1)^2} ,$$

with

$$\nu \;=\; \sum_{t=1}^{u}\min\Big\{1,\;\frac{q^{t}}{t!\,(2^{128}-1)^{t-1}}\Big\} .$$

and with $\beta$ of section 3.2, in which $q$ is the number of files made in all.

The factor $\nu$ is at least the expected largest number of key files that make a file with one salt (the derivation below). It is 1 for one key file and at most $u$. For many key files it depends on the number of files in all, as below with rounded figures, and below $2^{128}$ files it is at most 34.04, since $34!$ is below $2^{128}-1$ and $35!$ above it:

| Files in all | $2^{32}$ | $2^{64}$ | $2^{80}$ | $2^{96}$ | $2^{112}$ | below $2^{128}$ |
|---|---|---|---|---|---|---|
| $\nu$ | $1+2^{-65}$ | 1.5 | 2.0 | 3.04 | 7.0 | at most 34.04 |
| $2^{256}/\nu$ | $2^{256.0}$ | $2^{255.4}$ | $2^{255.0}$ | $2^{254.4}$ | $2^{253.2}$ | at least $2^{250.9}$ |

From $2^{128}$ files on, the last term of the bound exceeds 1.

For one key file the bound is that of section 3.2 plus $q_f/2^{242} + 2^{-268}$, so section 3.2 is the sharper one. There the keys of every salt are replaced, also those of a salt that the key file does not make, and a file submitted with such a salt costs $2^{-256}$ in step 3. With many key files that replacement would make an evaluation of $R$ under a guess a test of every key file, since a file with any salt can be submitted to every one of them; this section replaces the keys of the salts that a key file makes and no others, and counts what a file submitted with another salt can do.

**The derivation.** Three worlds lead from the real one, world 0, to the ideal one, world 4. Steps 1 to 3 of section 3.2 become one step, from world 0 to a world 3 in which every file submitted gets the error, and step 4 is that of section 3.2. A key file $j$ and a salt $s$ with which it makes a file, at any point of the run, are an *instance* $(j,s)$; the files of an instance share their keys, as the files with one salt do in section 3.2.

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 to 3 | $R$ under $K_j$ at the four messages of the salt of every instance $(j,s)$; $R$ under the MAC key of every instance, at the bodies that hold its salt; the answer to every file submitted | a random function $\rho_j$ for every key file and a random function $\mu_{j,s}$ for every instance, which only the format uses; the error, with a check of the file at the end of the run | $\big(\nu(q_K+q_{mac})+q_d\big)/2^{256} + q_f/2^{242} + 2^{-268} + u(u-1)/2^{257}$, and a share of $\sigma(\sigma-1)/(2^{128}-1)^2$ |
| 4 | the block $E_k(y_i)\oplus T_i$ and the tag of every file | $z_i\oplus T_i$, with 128 uniform bits $z_i$, and 256 uniform bits | $q(q-1)/2^{257} + \sigma(n-1)/2^{128} + \beta q_e/2^{256}$, and the rest of $\sigma(\sigma-1)/(2^{128}-1)^2$ |

- **Salts drawn twice.** The derivation leaves out no run. Files of one key file with one salt share their keys, as in section 3.2; files of two key files with one salt have keys from two keys $K_j$. Let $M$ be the largest number of key files that make a file with one salt. $M\ge t$ needs $t$ files with one salt, and $t$ given files have one salt with probability $1/(2^{128}-1)^{t-1}$, since a salt is drawn among $2^{128}-1$ values, independent of everything before it. So $\Pr[M\ge t]\le\binom{q}{t}/(2^{128}-1)^{t-1}\le q^t/\big(t!\,(2^{128}-1)^{t-1}\big)$, and since $M\le u$, the expected value $\mathrm{E}[M] = \sum_{t\ge 1}\Pr[M\ge t]$ is at most $\nu$. With $P_i$ the probability that $A$ answers 1 in world $i$, $\mathrm{Adv}(A) = P_0 - P_4$, as in section 3.2.
- **Steps 1 to 3: the keys, the tags and the files submitted.** World 3 takes $\rho_j(M)$ in the place of $R(K_j, M)$ at the four messages $M$ of the salt of every instance $(j,s)$, and $\mu_{j,s}(x)$ in the place of $R$ under the MAC key of the instance at every body $x$ that holds $s$. It answers every file submitted with the error, and checks the file at the end of the run, when it is known which salts each key file makes: a file submitted to key file $j$ with a salt $s$ that $j$ makes, before or after, by $\mu_{j,s}$; any other as `unseal` checks it, by $R(R(K_j, M_s), x)$ with $M_s$ the message of `mac` with $s$, where a MAC key that is that of an instance with $s$ stands for its function $\mu$. The checks change nothing that $A$ sees. In world 3 nothing that $A$ sees depends on a key $K_j$, on the MAC key of an instance, or on a value of $\mu_{j,s}$ other than the tags of the files of the instance, and a value of $R$ at a message of 34 or 36 bytes, or of 56 bytes or more, that $A$ has not evaluated is uniform, whatever $A$ has seen. Worlds 0 and 3 run alike, and the check of every file submitted decides in world 3 as `unseal` does in world 0, unless one of six events happens, each bounded in world 3:
    - *$A$ evaluates $R$ under $K_j$ at a message of 34 or 36 bytes with a salt that key file $j$ makes,* before or after it makes it. The keys are uniform and independent of what $A$ sees, and at most $M$ key files make the salt of the message: at most $M/2^{256}$ for an evaluation, and with $\mathrm{E}[M]\le\nu$ at most $\nu q_K/2^{256}$ for all of them.
    - *$A$ evaluates $R$ under the MAC key of an instance, at a body that holds its salt:* at most $M/2^{256}$ for an evaluation, in the same way, and $\nu q_{mac}/2^{256}$ for all of them. By the lengths of the messages, an evaluation counts in this event or in the one before, and not in both.
    - *Two key files have one key:* at most $u(u-1)/2^{257}$. World 3 would then take values of $R$ under that key from two functions, or from one function and from $R$; the count of the last event also takes the key of a key file independent of the others.
    - *Two key files that make one salt have one MAC key for it.* Their tags would then be values of one function, which world 3 takes from two. The two MAC keys are values of two functions $\rho_j$, equal with probability $2^{-256}$, and two files have one salt with probability $1/(2^{128}-1)$: at most $q(q-1)/\big(2^{257}(2^{128}-1)\big)$ over the pairs of files of two key files. For such a pair that is less than its share of $\sigma(\sigma-1)/(2^{128}-1)^2$, which step 4 needs for the pairs of files of one key file only.
    - *A file submitted to a key file that makes its salt passes its check,* whether the key file makes the salt before or after: at most $q_d/2^{256}$, as in step 3 of section 3.2. A body that the instance has made before has another tag in the file, since the file is none that the key file returned, and any other value of $\mu_{j,s}$ is one that $A$ had not seen when it chose the tag.
    - *A file submitted to a key file that never makes its salt passes its check.* The file is foreign. Let it have the salt $s$, the body $x$ and the tag $\tau$, let it be submitted to key file $j$, and let $m'$ key files make $s$. Let $w$ be the number of keys at which $A$ has evaluated $R$ at $x$ with the value $\tau$, and $c$ the number of keys at which $A$ has evaluated $R$ at $M_s$ with the value one of those $w$ keys. In world 3, $K_j$ and the MAC keys of the $m'$ instances with $s$ are uniform and independent of what $A$ has seen, and three cases make up the probability:
        - $K_j$ is one of the $c$ keys: $c/2^{256}$.
        - $K_j$ is another key at which $A$ has evaluated $R$ at $M_s$. The MAC key is then the value that $A$ got, and the file passes only if that value is the MAC key of one of the $m'$ instances, or if a value of $R$ at $x$ that $A$ has not evaluated is $\tau$: at most $(m'+1)/2^{256}$ over all such keys.
        - $K_j$ is a key at which $A$ has not evaluated $R$ at $M_s$. The MAC key is then uniform: one of the $w$ keys with probability $w/2^{256}$, the MAC key of one of the $m'$ instances with probability $m'/2^{256}$, and otherwise the tag is a value of $R$ that $A$ has not seen, $\tau$ with probability $2^{-256}$.

      Together, at most $(c+w+2+2m')/2^{256}$ for the file. Let $m$ be the largest number of evaluations of $A$ at one message of 34 bytes, or of 56 bytes or more, that give one value. Then $w\le m$ and $c\le m\,w\le m^2$. Every such evaluation gives a uniform value, so $t$ evaluations at one message give one value with probability at most $2^{-256(t-1)}$, and $m\ge 100$ has a probability of at most $\binom{q_K+q_{mac}}{100}\,2^{-256\cdot 99}\le 2^{256}/100!$, which is below $2^{-268}$, for $q_K+q_{mac}\le 2^{256}$; above that the first term of the bound exceeds 1. With $m\le 99$ and $m'\le M$, a foreign file passes with probability at most $(9902+2M)/2^{256}$, and the $q_f$ of them with at most $q_f(9902+2\nu)/2^{256}$, which is below $q_f/2^{242.7}$ since $\nu\le 34.04$: at most $q_f/2^{242} + 2^{-268}$ with the runs in which $m\ge 100$.
- **Step 4: the blocks and the tags.** As step 4 of section 3.2, over the $q$ files of all key files, with an instance in the place of a salt. The AES key of the files of an instance $(j,s)$ is the value of $\rho_j$ at the message of `aes` with $s$, so the AES keys of two instances are values of two functions, or of one function at two messages: uniform and independent. Two files of two instances have one AES key with probability $2^{-256}$, at most $q(q-1)/2^{257}$ over all pairs. Two files of one instance have one key file and one salt, and the count of section 3.2 for two files with one salt holds for them, within the share of the pairs of files of one key file in $\sigma(\sigma-1)/(2^{128}-1)^2$. Equal inputs or outputs within a file, and an evaluation of $A$ that meets a block, are counted as there, with both counts of the evaluation: the tweak key and the AES key of an instance are values of $\rho_j$ at two messages, uniform and independent of each other and of what $A$ sees, and there are at most $q$ instances.
- **World 4 is the ideal world,** as in section 3.2.

**A check at toy sizes.** [tools/toy_format.py](tools/toy_format.py) runs the format with keys and values of 8 bits, blocks of 8 bits, three salts and four key files, against an attacker that makes files with every key file; submits the files of one key file to another, altered files and files built from the keys of a guess; and evaluates $R$ and $E$. In 1500 runs, almost all of them with files that share a salt within a key file and between key files, and most of them with a key file that makes the salt of a foreign file submitted to it before, worlds 0 and 3 run alike, checks included, in every run without one of the six events, and worlds 3 and 4 in every run without an event of step 4. A world 3 with one function for every salt, and step 4 without the event of two files of one instance, fail that check. That shows the lists of events complete at those sizes; what the events cost is the count above.

**What the bound says.**

- **About $2^{256}/\nu$, for any number of key files.** The terms of the evaluations of $R$ and $E$ are $\nu(q_K+q_{mac})/2^{256}$ and $\beta q_e/2^{256}$, with $\beta$ at most $1+2^{-8}$ below $2^{60}$ blocks in all and about $\sigma/2^{127}$ without a search for the tweak keys (section 3.2). They reach 1 at about $2^{256}/\nu$ evaluations of $R$ at the messages of the keys and of the tags: $2^{256}$ for $2^{32}$ files in all, $2^{255.4}$ for $2^{64}$, and at least $2^{250.9}$ below $2^{128}$, whatever the number of key files. The number of key files enters one term, $u(u-1)/2^{257}$, two key files with one key: $2^{-129}$ for $2^{64}$ key files. The factor $\nu$ grows with the number of files in all, and more key files do not raise it above the values of the table.
- **Why there is no factor $u$.** An evaluation of $R$ under a guess counts against the key files that make the salt of its message, and a foreign file tests a guess against one key file:
    - every message under $K$ holds a salt, and $R$ under $K_j$ is replaced at the salts that key file $j$ makes and at no others, so an evaluation of $R$ under a guess at such a message is a guess at the keys of the key files that make its salt, at most $M$ of them;
    - every message under a MAC key holds the salt of its file, so a guess of a MAC key is a guess at the MAC keys of the instances of one salt;
    - a file submitted is checked under the key of the key file that it is submitted to, so a foreign file tests a guess against that key file and no other.

  Where every user encrypts one message under one nonce, as the attacker of Bellare and Tackmann can arrange, one evaluation tests a guess of a GCM key against all users at once (section 12.1).
- **The factor $\nu$ is a count, and no attack known here gains it.** At a salt that $M$ key files make, a guess at a message with the salt is a guess at $M$ keys and meets one of them with probability $M/2^{256}$, as the derivation counts. A test of the guess needs a value of each of the $M$ key files, though: the tag of one of its files, over a body with the IV of that file, or a block of one of its files under its AES key. A search at that salt therefore takes $M+1$ evaluations for a guess and reaches about $M q_h/\big((M+1)\,2^{256}\big)$, below $q_h/2^{256}$, the term of one key file. [tools/toy_format.py](tools/toy_format.py) runs that search with keys of 12 bits, eight key files and seven salts, where $\nu$ is 3.64: its guesses meet a key at the rate that the derivation counts, and its advantage is 0.08, against 0.13 for $q_h/2^{12}$ and 0.46 for $\nu q_h/2^{12}$.
- **A foreign file tests about one guess.** The term $q_f/2^{242}$ comes from the largest value of $c+w+2+2m'$, $9902+2M$ with $m\le 99$: the keys at which the attacker's evaluations reach the tag of the file, and values that it cannot see, two for every key file that makes the salt of the file and two more. For $q_h\le 2^{128}$, $m\le 2$ except with a probability below $2^{-130}$, and the term is $(8+2\nu)\,q_f/2^{256} + 2^{-130}$ instead: about $11\,q_f/2^{256}$ for $2^{64}$ files in all. In [tools/toy_format.py](tools/toy_format.py), with keys of 8 bits, a foreign file built against every value of $R$ at its body passes with a probability of 0.019, where the count is 0.061. A file submitted is judged by the key holder's program, so the $q_f$ files are data, not work.
- **No term of the salts.** The bound has no term for files that share a salt, within a key file or between key files, and none for a key file that makes the salt of a foreign file submitted to it before. Files with one salt cost the term $\sigma(\sigma-1)/(2^{128}-1)^2$ of section 3.2, $2^{-128}$ for $2^{64}$ blocks in all, and the factor $\nu$; as in section 3.2, the number of files is limited by the blocks alone.
- **Integrity rests on HMAC-SHA-256 alone.** By steps 1 to 3, a key file accepts a file that it did not make with probability at most $\big(\nu(q_K+q_{mac})+q_d\big)/2^{256} + q_f/2^{242} + 2^{-268} + u(u-1)/2^{257} + q(q-1)/\big(2^{257}(2^{128}-1)\big)$, for any number of key files, files and blocks, whether or not files share salts.

**What the bound does not cover.**

- **What section 3.2 does not cover:** a quantum computer, the functions themselves, a phrase, blocks near the birthday bound, and what is outside the two worlds.
- **Key files that are not uniform and independent,** such as key files made from one another or from a source with too little entropy.
- **Review.** Nobody else has checked the derivation.

## 4. Key search

With no partial-key test (section 3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | AES-256 | HappyAES 1.0.0, key file |
|---|---|---|
| Key bits | 256 | 256: $K$, the key of HMAC-SHA-256 |
| Guesses, classical | $2^{256}$ | $2^{256}$ |
| Grover iterations | $2^{128}$ | $2^{128}$ |
| Cost per guess or iteration | one AES-256 | the tag check: HMAC-SHA-256 for the MAC key and over the file, 9 SHA-256 compressions for the smallest file (section 5.6). The cipher is not needed |
| Data | a few known blocks | one file, any file made with the key file |
| Memory | the round keys | a SHA-256 state and a message block, a few hundred bytes |

AES-256 key search is [NIST](#ref-nist-pqc)'s reference for its highest post-quantum category (category 5); HappyAES with a key file of random keys stands at the same $2^{128}$ Grover iterations.

Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{128}$ iterations | Grover on 256 bits; every key of a file is an output of HMAC under $K$ (section 3) |
| The AES key of a file | $2^{192}$ iterations | no input or output of AES is seen, so a test of a guess of the 256-bit AES key needs the 128-bit input of AES as well: a search over 384 bits (section 7.1) |
| MAC key | $2^{128}$ iterations | a 256-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{128}$ iterations | 256-bit tag; the classical forgery attacks and what they need are in section 6 |
| **Whole scheme, key file** | **about $2^{128}$** | the level of AES-256 |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the AES key and the tweaks, so the parts are not independent, and nobody else has reviewed the construction. Section 3.1 proves about $2^{222}$ for $2^{32}$ files from two standard assumptions; section 3.2 proves the classical $2^{256}$ of the first table, with no factor of the number of files, in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, and section 3.3 about the same for many key files, $2^{255.4}$ for $2^{64}$ files in all, with no factor of their number.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (section 10).
- **Unicity.** One known block gives 128 bits of constraint against the 256 bits of $K$, and the tag of a file gives 256 more, so one file decides $K$. That is why the test of a guess needs one file and no more.
- **Many key files.** The salt of a file is in the message of its MAC key, and two files draw one salt with probability $2^{-128}$, so a guess of $K$ is tested on the files of one key file at a time. A search for one of $u$ key files takes about $2^{256}$ tests, as a search for one does: no test serves all key files at once (section 3.3).

## 5. The choice of x: why HMAC-SHA-256

Every key of a file, every tweak and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it and why $x = 256$.

### 5.1 Requirement 1: a key as long as the AES key

HappyAES 1.0.0 encrypts with AES-256. The key $K$ of the format must therefore be at least as long as the AES key: $|K|\ge 256$ bits. A shorter $K$ would cap AES-256 at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. With $|K| = 256$ the key file of four keys of 16 hexadecimal digits and the 32 bytes of the output of Argon2 match the key of AES-256.

### 5.2 Requirement 2: the quantum level of AES-256

Against a quantum computer, Grover's search over a 256-bit $K$ takes about $2^{128}$ evaluations, the level of AES-256 and of [NIST](#ref-nist-pqc)'s category 5. 256 bits is therefore the smallest $K$ that does not fall below AES-256. A longer $K$ would raise the level of the search for $K$ above that of AES-256, which the format cannot pass on: behind a tweak used twice (section 7.4) the AES-256 key is searched in $2^{128}$ Grover iterations whatever $K$ is.

### 5.3 Requirement 3: a key as long as the output of HMAC

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 256$ bits the fitting functions are those with $L = 256$: HMAC-SHA-256, or HMAC-SHA-512/256. HMAC-SHA-384 and HMAC-SHA-512 would ask for a key of 384 or 512 bits, which AES-256 cannot use, and they would give tags of 48 or 64 bytes.

### 5.4 Requirement 4: the tag

The tag has $x$ bits. With $x = 256$:

- guessing a tag succeeds with probability $2^{-256}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{128}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); section 6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{128}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{256}$ tries, each one a run of the key holder's program.

### 5.5 Requirement 5: one output, one use

One output of HMAC-SHA-256 is 32 bytes: exactly one AES-256 key, or the tweaks of two blocks of 16 bytes. No output is cut into pieces of different use. The AES-256 key is the whole output under its label, and the mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: $K$ as it is | 256 bits: $K$ as it is | 384 bits: more than AES-256 can use | 512 bits: more than AES-256 can use |
| Grover on that key | $2^{128}$, the level of AES-256 | $2^{128}$ | $2^{192}$, above what AES-256 passes on | $2^{256}$, above what AES-256 passes on |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one AES-256 key, or two tweaks | the same | one AES-256 key and 16 bytes of another use | two AES-256 keys, or four tweaks |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### 5.6 Conclusion: x = 256

The format uses HMAC-SHA-256, a key file of 256 bits, 256 bits of output of Argon2, and a tag of 32 bytes. Of the two functions that meet all five requirements, HMAC-SHA-256 is the one implemented; [RFC 4231](#ref-rfc-4231) gives test vectors for it. SHA-256 and HMAC-SHA-256 are implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104) in [src/sha256.cpp](src/sha256.cpp). They are the only primitive code of the program that is new to it, and they are checked against the examples of FIPS 180-4 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**. SHA-512 is not in the program.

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

## 6. Attacks on HMAC-SHA-256

A guess of $K$ is tested on the tag (section 4), and every key and every tweak of a file is an output of HMAC-SHA-256. This section says what the scheme gives an attacker of HMAC-SHA-256 to work with, which attacks on it are published, and what each of them needs. The generic results are those of the papers named, for HMAC with a hash function whose chaining state has $l$ bits and whose output has $n$ bits; for SHA-256, $l = n = 256$.

**What an attacker has.** HMAC-SHA-256 runs under three keys, each of 32 bytes, less than the block of 64 bytes of SHA-256, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | four for a file: the AES key, the tweak key, the MAC key and the mask of the length byte | $\lceil n/2\rceil$ for a file of $n$ blocks | one for a file |
| Input | a label and the salt: 34 or 36 bytes | a label and a block-pair index: 28 bytes | header and ciphertext: 56 bytes or more |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the label is fixed and the index is the number of a pair of blocks | nobody: at offset 8 it holds the random salt and IV, 256 bits, and then ciphertext |
| Output | never visible: three outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: the tweaks stay on both sides of AES (section 7.1) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt enters the tweak key | one, because the salt enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and IV are drawn inside the sealing routine, and every ciphertext block is $x_i\oplus F(y_i)$ at a point $y_i$ that he does not know (section 3).

**Generic attacks.** These hold for HMAC with any hash function of the same construction.

| Attack | Work | Data | Memory | Gives |
|---|---|---|---|---|
| Key search (section 4) | $2^{256}$ guesses; $2^{128}$ Grover iterations | one file | a few hundred bytes | the key |
| Guessing a tag | one success in $2^{256}$ tries | every try is judged by the key holder's program | none | one accepted file |
| Collision in the chaining state ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995), CRYPTO 1995) | the collision search over the data | $\sqrt2\cdot 2^{l/2}$, about $2^{128.5}$, tagged messages under one MAC key; then a few tags on messages of the attacker's choice | the tags of the data, about $2^{133}$ bytes, for the collision search | a valid tag on a message that the key holder did not tag |
| Selective forgery ([Guo, Peyrin, Sasaki and Wang](#ref-guo-2014), CRYPTO 2014) | about $2^{l/2} = 2^{128}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | a valid tag on a message that the attacker named beforehand |
| State recovery, and telling HMAC-SHA-256 from HMAC with an ideal compression function ([Leurent, Peyrin and Wang](#ref-leurent-peyrin-wang-2013), ASIACRYPT 2013; ePrint 2014/406) | about $2^{l/2} = 2^{128}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | the chaining state after a message |
| Universal forgery ([Guo et al.](#ref-guo-2014)) | about $2^{3l/4} = 2^{192}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | a valid tag on a message that someone else chose |
| Internal keys from a table ([Guo et al.](#ref-guo-2014)) | a table that takes $2^{l} = 2^{256}$ work once; then about $2^{2l/3} \approx 2^{171}$ for the outer and $2^{3l/4} = 2^{192}$ for the inner key of each MAC key | tags on chosen messages under one MAC key | the table | the two internal keys of one MAC key, with which tags can be computed |
| The same with short messages ([Dinur and Leurent](#ref-dinur-leurent-2014), CRYPTO 2014; ePrint 2014/441) | above $2^{l/2}$ and below $2^{l}$, by a trade-off with the length of the messages | tags on chosen messages under one MAC key | not worked out here | state recovery and universal forgery for hash functions that limit the length of a message. SHA-256 limits it to $2^{64}$ bits |
| Related keys ([Peyrin, Sasaki and Wang](#ref-peyrin-sasaki-wang-2012), ASIACRYPT 2012; ePrint 2012/684) | about $2^{n/2} = 2^{128}$ queries | a key as long as the block of the hash function, and tags under a second key in a fixed relation to the first | not worked out here | a distinguisher and forgeries |
| Superposition queries ([Hosoyamada and Iwata](#ref-hosoyamada-iwata-2021), CRYPTO 2021; ePrint 2021/774) | about $2^{n/3}\approx 2^{85}$ quantum queries, proven tight with the compression function as a random oracle | the keyed function as a quantum oracle (Q2) | quantum memory for the queries | tells HMAC from a random function |

**How they meet the scheme.**

- **Number of tags.** Up to the birthday bound, $2^{l/2}$ queries, HMAC is proven to be a pseudorandom function if the compression function of the hash is one ([Bellare](#ref-bellare-2006), CRYPTO 2006, ePrint 2006/043; [Gaži, Pietrzak and Rybár](#ref-gazi-pietrzak-rybar-2014), CRYPTO 2014, ePrint 2014/578, with a bound that they show to be tight). **Every classical attack in the table below the first two rows therefore needs tagged messages that add up to about $2^{128}$ blocks of SHA-256 or more under one MAC key, $2^{134}$ bytes.** A MAC key of this format tags one file. Among $2^{64}$ files of any length two equal tags occur with probability about $2^{-129}$.
- **Chosen messages.** Each of the same attacks also needs tags on messages that the attacker put together. The scheme makes no such tag. A message under the MAC key holds the random salt and IV, 256 bits, so a given message comes out of the sealing routine with probability at most $2^{-256}$ per file.
- **Known messages alone.** Two files with equal tags would show a collision and no more. A file joined from the head of one file and the tail of another has a valid tag when the chaining states of the two agree at the joint, and they are under different MAC keys. That has probability about $2^{-256}$ and cannot be seen from outside, so it is a guess of the same kind as guessing the tag.
- **Under $K$ and the tweak key.** All of these attacks work from tags. Under $K$ and under the tweak key no output is visible, so they have nothing to work from (section 7.1).
- **Related keys.** The keys have 32 bytes and the block of SHA-256 has 64, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{128}$ iterations (section 4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. The MAC key is an output of HMAC under $K$, so finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents (section 3).

**SHA-256 itself.** [SHA-256](#ref-fips-180-4) has 64 steps. The published attacks on the hash function reach:

| Attack | Steps of 64 | Work, data and memory |
|---|---|---|
| Collision | 31 in practice ([Li, Liu, Wang, Dong and Sun](#ref-li-2024-31), ASIACRYPT 2024; before it [Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024, with $2^{49.8}$ time and $2^{48}$ memory) | no key and no oracle: a collision of the unkeyed function |
| Semi-free-start collision, with an initial value of the attacker's choice | 39 in practice ([Li, Liu and Wang](#ref-li-liu-wang-2024)) | the same |
| Collision with a quantum computer | 38 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) | the same |
| Preimage | 45, at $2^{255.5}$; 52 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) | the same |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)), and a collision of reduced SHA-256 needs no key. No attack on HMAC-SHA-256 with the full hash function that costs less than the generic ones is known here.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (section 10).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The SHA-256 of this program ([src/sha256.cpp](src/sha256.cpp)) is checked against [RFC 4231](#ref-rfc-4231) and for branches and memory addresses that depend on a secret (section 9). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-256 that reaches the content of a file is the key search of section 4: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file and a few hundred bytes of memory. Everything published below that figure is a forgery or a distinguisher. **It needs tagged messages of about $2^{128}$ SHA-256 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

## 7. Attacks on the single AES-256 layer and the tweak

The published quantum results that this section uses, known here from their abstracts unless stated otherwise:

- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-linear), *Quantum differential and linear cryptanalysis*, ToSC 2016(1): differential and linear distinguishers get at most a quadratic speed-up in Q2 (about $p^{-1/2}$ queries for a differential of probability $p$); in Q1 the data cannot be amplified, so only the offline key guessing gets a Grover speed-up.
- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-period), *Breaking symmetric cryptosystems using quantum period finding*, CRYPTO 2016: [Simon's algorithm](#ref-simon-1997) in Q2 breaks CBC-MAC, PMAC, GMAC, GCM and OCB with $O(n)$ queries. The Even-Mansour break by the same method is [Kuwakado and Morii 2012](#ref-kuwakado-morii-2012), cited from memory.
- [Leander and May](#ref-leander-may-2017), *Grover meets Simon*, ASIACRYPT 2017: in Q2, whitening keys add essentially nothing, because an FX construction is broken in about the time Grover takes on the inner cipher alone.
- [Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki, Schrottenloher](#ref-bonnetain-2019-offline), *Quantum attacks without superposition queries: the offline Simon's algorithm*, ASIACRYPT 2019: Even-Mansour and FX fall in Q1 with about $2^{n/3}$ classical queries to one instance and comparable quantum time.
- [Anand, Targhi, Tabia, Unruh](#ref-anand-2016), *Post-quantum security of the CBC, CFB, OFB, CTR and XTS modes*, PQCrypto 2016: CBC needs a quantum-secure PRP, with counterexamples otherwise; XTS is not IND-qCPA from a standard-secure PRF.

### 7.1 What a file shows of AES

The tweak is secret and stands on both sides of AES, so **no input and no output of AES is ever visible**. Known plaintext gives, for every block,

$$x\oplus E_k(x) = m_i\oplus c_{i-1}\oplus c_i \qquad\text{for an unknown } x = y_i .$$

That is all. The consequences, each with its three costs:

- **The AES key cannot be searched on its own.** To test a guess of $k$ against one block, the attacker has to find an $x$ with $x\oplus E_k(x)$ equal to the known value, a search over about $2^{128}$ values of $x$ for every guess. One block does not even decide: for a wrong key such an $x$ exists with probability about $1 - 1/e$, as for any random function, so about 390 known blocks are needed before $2^{256}$ wrong keys are all excluded. **Work**: about $2^{256}$ guesses of $k$ times $2^{128}$ for each, $2^{384}$, far above the search for $K$; for Grover a search over the 384 bits of $k$ and $x$ together, $2^{192}$ iterations. **Data**: about 390 known blocks of one file. **Memory**: negligible. In the model of section 3.2 this count is a term of the bound: without evaluations of HMAC-SHA-256 under a tweak key, $q_e$ evaluations of AES-256 meet one of $\sigma$ blocks with probability at most $\sigma q_e/2^{383}$.
- **The tweaks stay hidden.** To learn $T_i$ the attacker would need $y_i$, which means inverting $y\mapsto E_k(y)\oplus y$ without $k$. So no output of HMAC-SHA-256 under $K$ or under the tweak key ever reaches him: he sees only what AES makes of them. Compare two simpler constructions: HMAC output XORed onto the data would give a byte of HMAC output for every known byte of plaintext, and a linear map in place of AES would let $c_i\oplus x_i = (E\oplus\mathrm{id})\,y_i$ be solved for $y_i$ and so for $T_i$. Under the PRF assumption this adds nothing; it matters only if HMAC-SHA-256 has a property that needs known outputs to be used, and none is known (section 6).
- **No known pair of $E_k$.** Every known plaintext block is a known pair of $E_i$, an instance that encrypts nothing else. The attacks on AES-256 of section 11.2 need pairs of $E_k$ itself, and a file has none.

### 7.2 Why the tweak closes the door to structural attacks

Differential cryptanalysis, slide attacks and the other structural attacks compare texts under the **same** permutation with a known input difference. Here block $i$ is encrypted by $E_i$ and block $j$ by $E_j$; relative to $E_k$ their inputs differ by $\Delta u\oplus T_i\oplus T_j$ and their outputs by $\Delta c\oplus T_i\oplus T_j$, where $T_i\oplus T_j$ is an unknown PRF output. The attacker therefore knows neither the input nor the output difference of AES for any two blocks, in this file or in any other file, because the salt enters the tweak key and the AES key. There is no pair to analyse. An attack that needs an input of AES to come twice cannot ask for one: within a file two blocks have the same input by chance, at the rate of random 128-bit values, and what that shows is in section 7.5. This holds in Q2 as well: a superposition query to the encryption carries a fresh salt and IV, so even such a query reaches a family $\{E_i\}$ under a fresh AES key that is never queried again.

Linear cryptanalysis is the one exception: an approximation with the same mask on both sides passes through the tweak (section 7.3), and all of these approximations together are the count of equal values of section 7.5.

This depends on the salt and the IV being fresh for every encryption, which [src/container.cpp](src/container.cpp) enforces: both are drawn inside `seal` from the system random generator, no interface accepts them from a caller, and an all-zero value or a failure of the generator stops the program with error 14. The tweak alone would not prevent a repeat across files, since a constant XOR is transparent to differences; the randomisation does.

| Attack on AES through the tweak | Work | Data | Memory |
|---|---|---|---|
| Differential, slide, integral, biclique | — | pairs or structures of texts of one instance with known differences; the format gives one text per instance and no known difference | — |
| Equal-mask linear distinguisher with one mask (section 7.3) | a count over the data | about $2^{128}$ known blocks under one AES key, that is in one file: $2^{132}$ bytes | a few counters: the data is counted as it comes |
| All equal masks together: the count of equal values of $m_i\oplus c_{i-1}\oplus c_i$ (section 7.5) | a sort of the values | a few times $2^{64}$ known blocks under one AES key, that is in one file: 256 EiB and more | the values: the data, kept |

### 7.3 The cipher layer

**The leak is the equal-mask correlations of AES-256.** For a mask $\alpha$, $\alpha\cdot F(y_i)$ is biased by the correlation $c_\alpha$ of $\alpha\cdot y\oplus\alpha\cdot E_k(y)$ (section 3). If AES-256 under the key of a file behaves as a random permutation, the expected square of such a correlation is about $2^{-128}$, so a typical $|c_\alpha|$ is about $2^{-64}$. To see one correlation $c$ takes about $c^{-2}$ samples: **$2^{128}$ known blocks under one AES key, and the AES key of a file encrypts that one file.** The design of AES puts every linear trail over four rounds below a correlation of $2^{-75}$ (section 11.2), so no single trail through the fourteen rounds comes near $2^{-64}$.

**All masks together take a few times $2^{64}$ blocks.** Two blocks of a file have equal values of $F$ with probability

$$\Pr\big[F(y_i) = F(y_j)\big] = \frac{1}{2^{128}}\Big(1 + \sum_{\alpha\ne 0} c_\alpha^2\Big).$$

For a random permutation the $2^{128}-1$ squares add up to 1 on average, so the probability is $2^{-127}$, twice that of two uniform strings. A count of the equal values measures that sum, and it tells a file from random data with **a few times $2^{64}$ known blocks of one file** (section 7.5). With either count the result is a distinguisher on one file, and no key.

**Without the tweak, AES-256 remains.** Should the tweak ever fail, through a repeated salt (section 7.4) or through a fault in an implementation that drops it, the blocks concerned are protected by AES-256 as it is normally used:

| | Work | Data | Memory |
|---|---|---|---|
| AES-256 in CBC without the tweak: key search | $2^{256}$; $2^{128}$ Grover iterations | a known block | the round keys |
| the same with the biclique attack | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |

Behind the tweak, $2^{256}$ is a work figure without a data figure to raise it, the same work as the search for $K$. The format therefore does not allow the tweak or the randomisation to be switched off, and the tests check that two encryptions share neither salt, IV nor first block **(tested)**.

### 7.4 A tweak used twice

A tweak is used twice only when two files have the same AES key and the same tweak key, which needs two files made with one key file and the same random salt of 128 bits. Among $N$ files of one key file that happens with probability about $N^2/2^{129}$: about $2^{-65}$ for $2^{32}$ files, and an even chance near $2^{64}$ files. In phrase mode the salt enters Argon2 as well, and two files share a $K$ only with the same phrase and the same salt.

If it happened, the two files would share every key and every tweak, and their IVs would differ. Blocks at equal positions would then be two texts of one instance $E_i$, with an input difference $\Delta u$ that the attacker knows with known plaintext and an output difference $\Delta c$ that he sees: a known pair of differences of AES-256 under one key. Those blocks are protected by AES-256 under one key, as in its standard use, **about $2^{256}$ work classically and $2^{128}$ Grover iterations**, with the two files as data and negligible memory. The two files also share the MAC key, so two tags under one key exist. Equal plaintext blocks at equal positions with equal chain values would show as equal ciphertext blocks. In the model of section 3.2 a salt drawn twice costs a term of $\sigma(\sigma-1)/(2^{128}-1)^2$, for equal inputs or outputs of AES between the files of one salt, $2^{-128}$ for $2^{64}$ blocks in all, and no more.

### 7.5 Equal AES inputs within one file

Within one file all blocks go through one AES key. Two blocks have equal inputs of AES, $y_i = y_j$, at the rate of random 128-bit values, $2^{-128}$ for a pair: **an even chance needs about $2^{64}$ blocks, 256 EiB, in one file**, and a file is read into RAM as a whole.

**What equal inputs show.** With $y_i = y_j$ the values $F(y_i)$ and $F(y_j)$ are equal, and $F(y_i) = m_i\oplus c_{i-1}\oplus c_i$ is what known plaintext shows of a block (section 7.1). Equal inputs therefore show as equal values of $m_i\oplus c_{i-1}\oplus c_i$. Two different inputs give equal values as well, when $E_k(y_i)\oplus E_k(y_j) = y_i\oplus y_j$, which for a random permutation in the place of $E_k$ has the probability $1/(2^{128}-1)$. Together two blocks have equal values with probability $2^{-127}$, twice the $2^{-128}$ of two uniform strings, and one half of the equal pairs comes from equal inputs.

**A file told from random data.** Among the $n$ blocks of a file about $n^2/2^{128}$ pairs with equal values are expected, and among $n$ uniform strings $n^2/2^{129}$. A count of the equal pairs tells the one from the other:

| Blocks of one file | Size | Equal pairs expected in a file | In uniform strings | Advantage of the count |
|---|---|---|---|---|
| $2^{64}$ | 256 EiB | 1 | 0.5 | 0.24 |
| $2^{65}$ | 512 EiB | 4 | 2 | 0.44 |
| $2^{66}$ | 1 ZiB | 16 | 8 | 0.76 |
| $2^{67}$ | 2 ZiB | 64 | 32 | 0.98 |

**Work**: a sort of the values. **Data**: a few times $2^{64}$ known blocks of one file. **Memory**: those values, 256 EiB and more. Well below $2^{64}$ blocks the advantage is about $n^2/2^{129}$: $2^{-65}$ for a file of $2^{32}$ blocks, 64 GiB. The bound of section 3.1 has the term $n(n-1)/2^{128}$ for the blocks of a file, twice that advantage. Over many files the counts add up, each within its file: $q$ files of $n$ blocks give about $q\,n^2/2^{128}$ equal pairs where uniform strings give $q\,n^2/2^{129}$, so $2^{96}$ known files of 1 MiB are told from random data as one file of $2^{64}$ blocks is, and the term of the blocks in the bounds of section 3 adds up over the files as well. The count is the equal-mask linear distinguisher of section 7.3 with all masks at once.

**What the count gives.**

- *The file.* An attacker who knows the plaintext tells the file from random data. The count gives no key.
- *The tweaks.* An equal pair has equal inputs with probability $1/2$, and then $T_i\oplus T_j = x_i\oplus x_j$: the XOR of two tweaks, which are halves of outputs of HMAC-SHA-256. Under the PRF assumption it shows nothing of another tweak or of a key, and neither tweak is used again.
- *The plaintext.* Equal values mean $m_i\oplus m_j = c_{i-1}\oplus c_i\oplus c_{j-1}\oplus c_j$. The right-hand side is visible for every pair of blocks, and it is the XOR of the two plaintext blocks with probability $2^{-127}$, where a value that says nothing is right with $2^{-128}$. Which pairs have equal values shows only to an attacker who knows both blocks. A block that stands at about $2^{64}$ places of a file, among about $2^{64}$ known blocks, is the case of the Sweet32 attack ([Bhargavan and Leurent](#ref-bhargavan-leurent-2016)): of the values that the pairs propose for it, the right one comes at twice the rate of any other, twice on average among these $2^{128}$ pairs where any other value comes once. In plain CBC a pair with $c_i = c_j$ shows itself and gives $m_i\oplus m_j = c_{i-1}\oplus c_{j-1}$ for certain.

**Equal ciphertext blocks.** Here $c_i = c_j$ comes at the rate of uniform blocks, about $2^{-128}$ for a pair, and it says $E_k(y_i)\oplus E_k(y_j) = T_i\oplus T_j$, an equation in unknown tweaks. It shows nothing of the plaintext.

### 7.6 Simon-type attacks on the tweak

For a fixed block index $i$, $E_i(x) = E_k(x\oplus T_i)\oplus T_i$ is an FX construction around AES-256 with the same whitening on both sides. Each known period-finding attack needs a shape and a number of queries to one instance:

- **Even-Mansour** ([Kuwakado and Morii 2012](#ref-kuwakado-morii-2012); offline version in Q1 by [Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): $E(x) = P(x\oplus k_1)\oplus k_2$ with $P$ public. Here AES is keyed. Not applicable.
- **FX, Grover meets Simon** ([Leander and May 2017](#ref-leander-may-2017)), Q2: for the right guess of the 256-bit AES key $k$, the function $x\mapsto E_i(x)\oplus E_k(x)$ has the period $T_i$, so a Grover search over $k$ with [Simon](#ref-simon-1997) inside would find $k$ in about $2^{128}$ iterations, each with about 128 superposition queries to the one instance $E_i$, and then $T_i$. **Work**: about $2^{128}$ Grover iterations. **Data**: superposition queries to one instance, about $2^{135}$ in all. **Memory**: the qubits of the circuit. That data does not exist for files: an instance encrypts one classical block, files are made by the owner's machine only, and a superposition query to the encryption would carry a fresh salt and so a fresh AES key and fresh tweaks. One query reaches a function that is never queried again, and Simon needs $O(n)$ queries to one function.
- **Offline Simon in Q1** ([Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): trades about $2^{n/3}$ classical queries to one FX instance, $2^{43}$ for $n = 128$, for a Grover search over the inner key with Simon reusing the stored queries. **Data**: $2^{43}$ texts of one instance. The format gives one.
- **Independent tweaks, not a geometric sequence.** XTS derives its tweaks as $\Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, so consecutive tweaks are related by a public linear map. Here every $T_i$ is a PRF output, so no linear relation between $T_i$ and $T_j$ exists for Simon to exploit across indices (section 9).
- **Period finding on the mode.** [Kaplan et al.](#ref-kaplan-2016-period) break CBC-MAC and GCM by constructing a function of the message that is periodic in a key-dependent value. CBC encryption with a fresh random IV per query is not such a function, and here each query also has a fresh salt.

None of the Simon-type attacks obtains a function with a hidden period from the deployed scheme. This is an argument about shapes and about data, not a proof of qPRP security of AES.

### 7.7 The mode under superposition queries

[Anand et al.](#ref-anand-2016) show that CBC and [XTS](#ref-ieee-1619) are not IND-qCPA secure from a standard-secure PRP alone, but CBC is from a quantum-secure PRP. The deployed scheme differs from their CBC in three ways, none of which is a proof:

1. Each block is encrypted by its own permutation $E_i$ (XEX inside CBC), so the chaining never feeds two blocks through the same permutation.
2. The salt is fresh per encryption, so every query, superposition or not, meets a fresh AES key and a fresh family $\{E_i\}$. The IND-qCPA counterexamples and the Simon attacks all query one fixed keyed function many times.
3. The IV is random.

What the Q2 security of the deployed scheme then rests on is that $E_i$ behaves as a strong pseudorandom permutation under a *single* superposition query, a smaller requirement than the quantum-secure PRP of [Anand et al.](#ref-anand-2016), and not shown for AES. The scheme's quantum security beyond Grover rests on never reusing an instance, which the file format enforces. Standard AES-GCM and CBC-based schemes are likewise not secure against superposition queries; the sensible assumption for both is that no such oracle exists.

## 8. Equal plaintext blocks

**Why the tweak makes chaining a second line.** With $m_i = m_j$ at different positions, the inputs of AES are $m_i\oplus c_{i-1}\oplus T_i$ and $m_j\oplus c_{j-1}\oplus T_j$, already unrelated by the tweak alone. Chaining is kept because it costs one XOR per block and makes $c_i$ depend on the whole prefix of the message, which the tweak alone does not provide.

**Tested.** The unit tests in [test/test_primitives.cpp](test/test_primitives.cpp):

- encrypt the blocks $A, B, A$ and require blocks 0 and 2 of the ciphertext to differ in at least 34 of 128 bits;
- feed the same input to AES at block 0 and at blocks 1 and 2, and require unrelated outputs;
- require the two tweaks of a pair to differ in at least 34 of 128 bits, and the tweak pairs of indices that differ in any one of the 8 bytes of the index to differ in at least 80 of 256 bits;
- require a changed bit of the AES key or of the tweak key to change the ciphertext;
- require one changed bit or byte at the input of a block to change between 34 and 94 of the 128 output bits, in both directions;
- seal the same plaintext twice and require the two containers to share neither salt, IV nor first block.

## 9. Mode properties and key derivation

| Property | Result |
|---|---|
| Determinism | Random salt, IV and padding: the same message encrypts to unrelated ciphertext **(tested)**. |
| Padding | Always at least one byte and at most one block (`pad16`): random fill, and a last byte that holds the number of data bytes of the last block (0 to 15) in its low four bits and four random bits above them, XORed with the mask $\lambda$. The mask adds nothing to the security, since the length byte is inside the encrypted and authenticated block. `unpad16` runs only after authentication and wipes what it removes. |
| Integrity | Encrypt-then-MAC with HMAC-SHA-256 over header and ciphertext, compared in constant time (`ct_equal`), checked before any decryption. Truncation, a changed byte anywhere, another magic and a wrong key all fail with error 13 **(tested)**. |
| Oracles | Every failure of a container returns the same error 13, so there is no padding or length oracle. The checks of magic, size and KDF bytes fail before the KDF runs and are therefore faster, but they depend only on public data. |
| KDF bytes and denial of service | In phrase mode the KDF runs before the tag can be checked, since the MAC key comes from it. Decryption accepts only the two sets of KDF bytes that encryption writes (`kdf_written`), so a file cannot make a guess cheap for whoever opens it, and it cannot ask for more than the default work: 2 GiB and 6 passes of Argon2i, or 2 GiB and 1 pass of Argon2id. Any other bytes are error 13 before Argon2 runs **(tested)**. The memory is checked against what the machine has before it is allocated (error 7). |
| Error propagation | Moot: damaged data is rejected whole. At the cipher level, as in any CBC, one flipped bit in $c_i$ garbles $m_i$ fully and flips exactly the same bit in $m_{i+1}$, which is why the MAC is required. |
| Repeated blocks | Equal plaintext blocks give unrelated ciphertext blocks (section 8) **(tested)**. |
| Full-block collisions | Equal ciphertext blocks come at the rate of uniform blocks and show nothing of the plaintext. Equal inputs of AES need about $2^{64}$ blocks in one file for an even chance; with known plaintext they show as equal values of $m_i\oplus c_{i-1}\oplus c_i$, which come at twice the rate of uniform strings (section 7.5). |
| Data ceiling | The program reads the whole file into memory, so the practical limit per file is RAM. |
| Timing of the cipher | AES-256 is either the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), chosen at run time, or the bitsliced portable code ([src/aes.cpp](src/aes.cpp)) with no table, no branch and no memory address that depends on key or data. Both give the same bytes **(tested)**. SHA-256, for the keys, the tweaks and the tag, is likewise either the SHA instructions of the CPU or portable code without a table or a branch on its input, with the same bytes **(tested)**. Threads that compute the tweaks of a large file ahead (section 14) change when a tweak is computed, not what is computed or how long it takes. On arm64 the data-independent timing mode (DIT) is switched on where the CPU has it. Encryption and decryption time depends only on the size of the file. |
| Cost | One AES-256 encryption per block, one HMAC-SHA-256 call per two blocks for the tweaks (two compressions with the pad states computed once), a quarter of a compression per block for the tag, and three XORs of 16 bytes per block. |
| Memory hygiene (Linux) | Core dumps are off (`RLIMIT_CORE` 0) and the process is not dumpable (`PR_SET_DUMPABLE` 0), so a crash leaves no core file and processes of the same user cannot read its memory. Every buffer that holds data or a secret is wiped by its allocator before it is released, so growth leaves no stale copy; blocks of 64 KiB and more get a mapping of their own that is excluded from core dumps (`MADV_DONTDUMP`). The key file and the phrase are read without stdio into locked memory (`mlock`, as far as `RLIMIT_MEMLOCK` allows) that is wiped. Keys, round keys, the keyed HMAC states and the KDF intermediates are wiped in destructors, on error paths too: a failure is an exception that unwinds to `main`, so the destructors run. A window of the stack is locked and wiped before the program ends (`lock_stack`, `scrub_stack`), and the process ends with `_exit`. The threads that compute the tweaks of a large file ahead have stacks of their own, locked as far as the limit allows, excluded from core dumps and wiped by the thread before it ends, and the tweaks they compute are in locked memory that is wiped when the file is done. The 2 GiB of Argon2 are a `memfd_secret` mapping when the kernel has it (Linux 5.14 and later) and the limits allow, which the kernel never swaps and removes from its own direct map; otherwise they are locked with `mlock` where the limit allows, and else they can be swapped out, which `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` makes error 15. The residue scan of the end-to-end test searches the memory of the exited process, after encryption, decryption and a failed authentication: the phrase, the text and bytes of the key file, the plaintext, and for a container the AES key and its round keys, the tweak key and its keyed HMAC state, the MAC key and the tweaks of the first two blocks are found nowhere, and a control mark on the heap and on the stack is found **(tested)**. Root, a debugger with the rights for it and hibernation, which writes all RAM to disk, are outside what any of this stops; encrypted swap closes the gap of a table that is not locked. |
| Memory hygiene (macOS) | The allocators, wiping, stack window and thread stacks of Linux, with `mlock` as far as the system allows; there is no `memfd_secret`, so the 2 GiB of Argon2 are locked where the system allows and can be paged out otherwise (`requirelock` makes that error 15). Core dumps are off (`RLIMIT_CORE` 0), the process denies debuggers (`PT_DENY_ATTACH`), and the program is signed with the hardened runtime and without `get-task-allow`, which refuses injected libraries. The output file carries its temporary name from the start: macOS has no files without a name. The residue scan runs on macOS with the scan binary, which searches the readable and writable regions of the exited process (`mach_vm_region`) for the same values; the end-to-end test checks this on the macOS runners. Root is outside what any of this stops. |
| Memory hygiene (Windows) | The same allocators, wiping and stack window, also in each thread that computes tweaks, with `VirtualAlloc` and `VirtualLock` (after raising the working set) in place of `mmap` and `mlock`; there is no `memfd_secret`, so the 2 GiB of Argon2 are locked where the working set allows and can be paged out otherwise (`requirelock` makes that error 15). Blocks of 64 KiB and more, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps. The access list of the process and of each of its threads gives the owner no right to read or write its memory, and mitigation policies forbid code generated at run time, extension points, remote images and child processes. The process ends with `TerminateProcess`. The residue scan runs on Windows with the scan binary, which searches the committed private memory of the exited process (`VirtualQuery`) for the same values; the end-to-end test checks this on the Windows runners. An administrator and a process with the debug privilege are outside what any of this stops. |
| CRC-32 (e-mail form) | Unkeyed, detects damage in transmission only. The HMAC is the authentication. |

**Key derivation.**

- **All four keys from all of $K$.** $k$, $K_{tw}$, $K_{mac}$ and $\lambda$ are outputs of HMAC-SHA-256 under the 32 bytes of $K$ at four inputs that differ in the label, each with the salt. Every key depends on every bit of $K$ and on the salt; two files never share a key unless they share a salt (section 7.4). The keys are checked against an implementation that shares no code with the program **(tested)**.
- **Separate keys.** $K$ keys HMAC and nothing else. AES gets an output of HMAC, tweaks and tag are computed under two further outputs. No key bytes are used by two primitives, and a key of one use says nothing about the key of another under the PRF assumption.
- **The key file.** Four keys of 16 hexadecimal digits, one per line, the first word of a line; the rest of the line is a comment, empty lines and lines that start with `;` are skipped, and what follows the fourth key is not read. All 256 bits count. Decoding a digit has no branch and no table index that depends on it (`hex_digit`) **(tested)**. A key file that cannot be read this way is error 5, which names the file and never its contents.
- **The cost of the derivation.** Ten compressions of SHA-256 for a file: two for the key pads of $K$ and two for each of the four keys.

**The per-block tweak.** The tweak is the XEX construction ([Rogaway, 2004](#ref-rogaway-2004); the core of [XTS](#ref-ieee-1619)) around AES-256: $E_i(x) = E_k(x\oplus T_i)\oplus T_i$ with $T_i$ a PRF output of the key, the salt and the block index. The choices behind it:

- **Same mask on both sides.** With $E_k = \mathrm{id}$ the masks would cancel and the scheme would output $u_i$ in clear, so AES is necessary. Because every mask is used once, the scheme asks of AES only that $E_k(y)\oplus y$ at a secret random $y$ looks random (section 3). A construction that masked one side only would be HMAC output XORed onto the data and would show that output to anyone with known plaintext; with both sides masked an attacker sees $E_k(y)\oplus y$ and never a $T_i$ (section 7.1).
- **Secret, not public, masks.** A public value for every block (a counter, a hash of the index) would leave the input and output differences of AES known to the attacker and change nothing. The mask must be a PRF of the key.
- **Independent masks, not a geometric sequence.** XTS derives its masks as $\Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, related by a public linear map. Here every $T_i$ is a fresh PRF output, so $T_i\oplus T_j$ is unknown for every pair. This costs one HMAC call for every two blocks instead of one multiplication for every block, and it is why no two blocks have a known difference (section 7.2) and why no Simon-type attack finds a linear relation between masks (section 7.6).
- **Two tweaks from one output.** One output of HMAC-SHA-256 is 32 bytes and a tweak is 16, so one call gives the tweaks of the blocks $2j$ and $2j+1$ (section 5.5). The two halves of a uniform output are independent and uniform.
- **The salt in the tweak key.** The salt is random for every file and covered by the tag. It enters the tweak key, so two files made with one key file share no tweak unless their salts are equal (section 7.4). In phrase mode the salt changes $K$ as well; including it again is harmless.
- **Domain separation.** Every use of HMAC under one key has a label of its own: the name of the format and a word (`aes`, `tweak`, `mac`, `pad` under $K$, `block` under the tweak key). No two uses under one key ever have the same input, and a later format with another name in its labels gives the same key file unrelated keys.
- **Chaining kept.** CBC inside the tweak costs one XOR and makes $c_i$ depend on the whole prefix of the message (section 8).

**Constant-time verification (tested, not proved).** The tests with the label `constant-time` check, for AES-256 (the portable code: key expansion and encryption, both directions), SHA-256, HMAC, BLAKE2b, the comparison of tags, `hex_digit`, the derivation of the keys, the cipher, `pad16`, `seal`, Argon2i and the canonical form of a phrase: (1) with Valgrind's Memcheck, secrets marked as uninitialised, that no conditional jump and no memory address depends on them, with g++ and clang++ at -O0, -O2 and -O3, and that a deliberate leak is caught (`ct_valgrind`, `ct_valgrind_detects_a_leak`); (2) that `hex_digit` has no conditional branch and the functions that make the canonical form of a phrase no division instruction (`ct_branches`); (3) with `HAPPYAES_TIMING_TESTS=ON`, a statistical timing test ([Welch's t](#ref-welch), fixed against random inputs) that fails when $|t| > 10$ in all three rounds (`ct_timing`). This shows that the compilers used did not introduce a branch or a data-dependent address and that no timing difference of the size these tests can resolve exists on the machines they run on. It does not cover other compilers, other CPUs or microarchitectural effects below the noise. Valgrind and the timing test run on native builds; under emulation they do not run, or mean nothing. The workflow `constant-time.yml` runs them on GitHub's runners when the code they check changes: `ct_valgrind` and `ct_branches` on Linux x86-64 and arm64 with both compilers at the three levels, and `ct_timing` on Linux, macOS and Windows, x86-64 and arm64. Locally, arm64 runs under QEMU and gets only `ct_branches`. Out of scope by design: Argon2id (section 10) and `unpad16`, which runs after authentication on a length that the size of the output shows anyway.

## 10. The phrase: Argon2i and Argon2id with 2 GiB

- **Canonical form.** The phrase is first brought into a canonical form, which is part of the file format: it must be well-formed UTF-8 without control characters; it is normalised to NFKC ([Unicode 18.0.0](#ref-unicode)) with the default-ignorable code points removed; a byte order mark, a carriage return and trailing spaces are removed. At least 20 and at most 1000 code points must be left, and the line that is read holds at most 16000 bytes. The same rules hold for encryption and decryption, so a phrase gives the same keys on every system however it is typed: composed or decomposed accents, full-width forms, the kinds of space. Case and look-alike characters are not merged. An attacker who guesses phrases never had to try those spellings apart, because a guess is a text too. A phrase of random printable ASCII is not changed at all.
- **Argon2.** Argon2 ([RFC 9106](#ref-rfc-9106), version 0x13) over the canonical phrase and the 16-byte salt gives the 32 bytes $K$; from $K$ on everything is as with a key file. The implementation is the project's own, with BLAKE2b, and passes the vectors of RFC 9106 for both variants and vectors of the reference implementation **(tested)**.
- **Parameters.** $m = 2^{21}$ KiB (2 GiB) and $p = 4$ lanes for both variants. Argon2i, the default, has $t = 6$ passes (header bytes `15 06 04 01`); Argon2id has $t = 1$ pass (`15 01 04 00`), the first recommendation of [RFC 9106](#ref-rfc-9106), section 4. The lanes are computed one after another.
- **The two variants.** A phrase goes through Argon2i unless the word `argon2id` or `HAPPYAES_ARGON2ID=1` asks for Argon2id when encrypting; `argon2i` and `HAPPYAES_ARGON2I=1` name the default. A word goes before a variable, and with both variables set Argon2i is used. The variant is byte 7 of the header and an input of Argon2's initial hash, so the two variants give different keys for the same phrase and salt, and the tag covers the byte. Decryption reads the variant from the header. **Why six passes:** [RFC 9106](#ref-rfc-9106), section 7.2, gives the best known time-memory attacks on Argon2i, a reduction of the time-area product by a factor of 3 for 3 passes at 1 GiB, growing by about 0.5 with every doubling of memory, and says that the passes must exceed the binary logarithm of the memory minus 26 to prevent them completely. With memory counted in bytes ($2^{31}$) that is more than 5, so $t = 6$; the RFC does not state the unit, so this is the reading that is safe either way. For Argon2id with one pass the best known attack, the low-storage attack on its first half together with the ranking attack on its second half, reduces the time-area product by a factor of about 2.1 (the same section of the RFC). Argon2i is the default because it addresses its memory independently of the phrase, which a machine that shares its processor with code that its owner does not trust needs (below).
- **Work per guess.** $t\cdot m$ block compressions, $6\cdot 2^{21}$ with Argon2i and $2^{21}$ with Argon2id, each two BLAKE2b-style rounds over 1 KiB, plus a few BLAKE2b hashes and the 9 SHA-256 compressions of the tag check. Argon2i adds 7.6 s and Argon2id 1.8 s to the running time of the program (section 14). **Memory per guess: 2 GiB.** **Data: one file.** All output bytes come from the same memory-hard computation, so a test through the structure of the plaintext saves nothing.
- **Memory-hardness.** An attacker who keeps less than the full 2 GiB must recompute the missing blocks; for Argon2i the six passes are what stands against the known trade-offs. A GPU or ASIC must give every parallel guess its own 2 GiB and its own memory bandwidth, which removes most of the advantage over a CPU that a cheap hash-based KDF would give. **Here memory is a cost that the attacker pays for every guess in parallel: $2^{30}$ guesses at once need $2^{61}$ bytes of RAM.**
- **Strength.** The number of guesses times that cost. The 20 code points of the minimum are set for random input: 20 printable ASCII characters carry about 131 bits, and 39 carry 256 (6.57 bits each), as do about 20 Diceware words. English text carries about 1 to 1.5 bits per character, so a 20-character sentence gives only $2^{20}$ to $2^{30}$ guesses, and 171 to 256 characters of it are needed for 256 bits. The level of section 4 applies to random keys, and a key file reaches it directly.
- **Quantum.** Grover halves the entropy: $H$ bits of phrase entropy give about $2^{H/2}$ iterations, each a reversible Argon2 over 2 GiB of memory. That makes each iteration expensive; no published cost of it is known here. To reach $2^{128}$ quantum security from a phrase takes 256 bits of entropy: about 39 random printable characters, or 171 to 256 characters of English text. Any AES-256 key made from a phrase has the same limit. In this mode the phrase, not the 256-bit key, is the limit for every attacker.
- **Human factor.** The phrase is the only part of the system chosen by a person, and a memorable phrase follows the statistics of a language, which is what a guessing program exploits. Typing errors, reuse and disclosure are not addressed by any KDF. A random string from a password manager, or a key file, avoids this.
- **Side channels.** With Argon2i every address of the 2 GiB table is computed from public values (pass, lane, slice, position, the parameters) and never from the phrase, so observation of the cache during the KDF learns nothing about it; the `constant-time` tests check this with Valgrind for a secret phrase through Argon2i. Argon2id addresses its memory by data derived from the phrase from the second half of its first pass on, so on a shared machine observation of that access pattern can test phrase guesses offline; its first half is data-independent, and the trade-off attacks that pure data-independent addressing permits are blocked by the dependent half. This is the compromise [RFC 9106](#ref-rfc-9106) recommends. Before the KDF, with either variant, the phrase is brought into its canonical form without a branch, a memory address or a division that depends on its characters: every Unicode table is read from its first entry to its last for every character, a choice is made with a mask, and the order comes from a sort whose comparisons are fixed by the number of its elements ([Knuth](#ref-knuth-1998), algorithm 5.2.2M). A local observer can learn the length of the line that is typed, the length of its canonical form and that a phrase was refused; the characters stay hidden. The terminal and the keyboard driver are outside the program.
- **Resource check.** Before the 2 GiB are allocated, the program compares the requirement with `MemAvailable` from `/proc/meminfo` and with the address-space and data limits of the process (on macOS: the free, inactive and purgeable pages; on Windows: the free physical memory, the free commit limit and the memory limit of a job object), and stops with error 7 if either is too small; without this, Linux would overcommit the allocation and kill the process when the pages are touched. The check reads only public data and runs before any key material is derived **(tested)**.
- **Header limits.** The KDF bytes are read before the tag can be checked. When a file is read they must be one of the two sets that encryption writes; anything else is error 13 before the phrase is used ([src/keys.cpp](src/keys.cpp), `kdf_written`). A file therefore cannot make the phrase of whoever opens it go through a small table or fewer passes, where a guess is cheap. Changing the bytes changes the keys, so a modified header also fails authentication. A container made with a key file carries the bytes of Argon2id (`15 01 04 00`); nothing reads them, and the tag covers them.

## 11. AES-256

Sections 3 to 10 treat AES-256 as a random permutation for every key. This section says what is known about the real cipher, how each known property meets the scheme, and what the scheme needs from it. The results quoted are the standard ones of the open literature and are cited from memory, not checked against the papers; what is said of the key expansion in section 11.5 follows the text of the standard.

### 11.1 The cipher and this implementation

AES ([FIPS 197](#ref-fips-197), 2001) is the cipher Rijndael of Joan Daemen and Vincent Rijmen with a block of 128 bits, chosen in 2000 in an open competition. AES-256 has a 256-bit key and 14 rounds on a state of 4 by 4 bytes. A round replaces every byte by the S-box (the inverse in the field of 256 elements followed by an affine map), rotates the rows of the state by 0 to 3 places (ShiftRows), multiplies every column by a fixed matrix over that field (MixColumns; left out in the last round) and XORs a round key. The key expansion makes the 15 round keys of 128 bits from the key (section 11.5; [Daemen and Rijmen](#ref-daemen-rijmen-2002)).

[src/aes.cpp](src/aes.cpp) is this cipher and nothing else: no round, table or schedule is changed, so the published analysis applies as it stands. Its portable code is bitsliced, works on four blocks of 16 bytes at once and holds one bit of every byte in a machine word ([Käsper and Schwabe](#ref-kasper-schwabe-2009) describe a bitsliced AES that resists timing attacks), with the S-box and its inverse as boolean circuits of [Boyar and Peralta](#ref-boyar-peralta-2010), 113 and 121 gates ([src/aes_sbox_ct.h](src/aes_sbox_ct.h)): no table, and no branch or address that depends on a secret. Where the CPU has AES instructions and the build has the code for them ([src/aes_x86.cpp](src/aes_x86.cpp) with AES-NI on x86-64, [src/aes_arm.cpp](src/aes_arm.cpp) with the ARMv8 Cryptography Extensions on arm64; the CMake option `HAPPYAES_HW_AES`), they are used instead, chosen at run time. Both circuits are checked on all 256 bytes against the S-box computed from its definition, both implementations against the vectors of [FIPS 197](#ref-fips-197) (appendix C.3) and [SP 800-38A](#ref-sp-800-38a) (F.1.5), and the portable code against the instructions of the CPU on random keys and blocks **(tested)**.

### 11.2 What is known about AES-256

| Property or attack | Work | Data | Memory |
|---|---|---|---|
| Exhaustive key search | $2^{256}$ | a few known blocks | the round keys |
| Bicliques on the full AES-256 ([Bogdanov, Khovratovich and Rechberger, 2011](#ref-bogdanov-2011)): exhaustive search with a saving of less than a factor of four | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |
| Reduced rounds, one key: 9 of the 14 rounds ([Derbez, Fouque and Jean, 2013](#ref-derbez-2013)) | about $2^{203}$ | about $2^{120}$ | about $2^{203}$ |
| Differential and linear cryptanalysis: the cipher is designed against both (the wide trail strategy); any four rounds have at least 25 active S-boxes, which puts a differential trail over four rounds below $2^{-150}$ and the correlation of a linear trail below $2^{-75}$ ([Daemen and Rijmen](#ref-daemen-rijmen-2002)) | no attack on the full cipher | pairs of texts under one key, with known inputs and outputs | — |
| Integral (Square) attack: 6 rounds in the first analysis ([Daemen, Knudsen and Rijmen, 1997](#ref-daemen-knudsen-rijmen-1997)), 8 rounds of AES-256 ([Ferguson et al., 2000](#ref-ferguson-2000)) | reduced rounds only | structures of chosen texts under one key | reduced rounds only |
| Related keys: the full AES-256 ([Biryukov and Khovratovich, 2009](#ref-biryukov-khovratovich-2009); section 11.5) | $2^{99.5}$ | $2^{99.5}$ texts under four keys in a known relation | — |
| Grover's algorithm ([Grassl, Langenberg, Roetteler and Steinwandt, 2016](#ref-grassl-2016), count the gates and qubits of the circuit) | about $2^{128}$ iterations | a few known blocks | a circuit of some thousands of qubits |

- **Group structure.** The round functions of Rijndael generate the alternating group ([Wernsdorf, 2002](#ref-wernsdorf-2002)): AES is not a group.
- **Complementation and special classes of keys.** No complementation property, and no class of keys with special properties is known.
- **Block length.** 128 bits: in the usual modes collisions between blocks appear after about $2^{64}$ blocks.
- **Software side channels.** An implementation with S-box tables leaks the key through the cache ([Osvik, Shamir and Tromer, 2006](#ref-osvik-2006)). That is a property of such code, not of the cipher, and this program has no such table.
- **Status.** [FIPS 197](#ref-fips-197) is in force and AES-256 is an approved algorithm. Key search on AES-256 defines the highest of the [NIST post-quantum categories](#ref-nist-pqc), category 5.

In a quarter of a century of public analysis no attack on the 14 rounds under one key is known that gains more than a factor of four on a key search; the attacks below $2^{254}$ need keys in a known relation. **Every attack in the table needs texts under one AES key, or under related keys, with their inputs or their outputs known.**

### 11.3 How each property meets this scheme

| AES-256 property | In the deployed scheme |
|---|---|
| 256-bit key | cannot be searched on its own: no input or output of AES is visible, so a guess of the key comes with a search over the input of AES, 384 bits in all (section 7.1) |
| 128-bit block | equal inputs of AES after about $2^{64}$ blocks of one file; with known plaintext they show as equal values of $m_i\oplus c_{i-1}\oplus c_i$, and a count of these tells a file of a few times $2^{64}$ blocks from random data (section 7.5) |
| Bicliques, reduced-round and integral attacks | need inputs and outputs of AES under one key, chosen in structures; a file gives neither (section 7.2) |
| Differential and linear properties | differences do not pass the tweak; equal-mask linear approximations do: one of them needs about $2^{128}$ blocks of one file, all of them together a few times $2^{64}$ (sections 7.3 and 7.5) |
| Related keys | the AES key is an output of a PRF; no two files have keys in a known relation (section 11.5) |
| Not a group, no complementation | nothing to guard against |
| Grover on AES-256, $2^{128}$ | needs a known pair of AES; within the format only after a tweak is used twice (section 7.4) |
| Table lookups in software | none: bitsliced or the instructions of the CPU (section 9) |

### 11.4 What the scheme needs from AES-256

- **In the deployed scheme**, that the values $E_k(y)\oplus y$ at secret random points $y$ look like those of a random permutation (section 3), and that the inversion of $y\mapsto E_k(y)\oplus y$ is as hard as for a random permutation, which keeps the tweaks hidden (section 7.1). The reduction of section 3.1 gets the first from AES-256 as a pseudorandom permutation that is seen in the forward direction at random inputs, which is less than the pseudorandom permutation at chosen inputs of its standard use; the second is not part of the reduction. Every known attack on AES needs inputs and outputs of AES, or many texts under one key with known differences, or texts under related keys, and the scheme provides none of them.
- **Behind a tweak used twice**, the full strength of AES-256 against a key search with known differences: $2^{256}$ work, $2^{128}$ Grover iterations (section 7.4), the level of the search for $K$. There is no further layer.
- **What AES-256 gives.** A key as long as $K$ and as one output of HMAC-SHA-256 (section 5), so that the one line of defence behind the tweak stands at the level of the scheme; speed where the CPU has AES instructions; long public study; and a standard that is in force.

### 11.5 The key expansion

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

## 12. Summary of the attacks: work, data and memory

The level of the scheme with a key file is the first row. **Every row below it that costs less work needs data that the format does not make**: texts of one instance, $2^{64}$ or $2^{128}$ blocks of one file, $2^{128}$ tags under one MAC key, or a superposition oracle.

| Attack | Work | Data | Memory | Section |
|---|---|---|---|---|
| Search for $K$, key file | $2^{256}$ guesses of 9 SHA-256 compressions | one file | a few hundred bytes | 4, 5.6 |
| The same with Grover (Q1) | $2^{128}$ iterations | one file | a circuit for HMAC-SHA-256 | 4 |
| Search for a phrase | (guesses of the phrase) $\times$ ($6\cdot 2^{21}$ or $2^{21}$ Argon2 block compressions) | one file | **2 GiB for every guess in parallel** | 10 |
| Search for the AES key of a file alone | $2^{256}\times 2^{128} = 2^{384}$; $2^{192}$ Grover iterations | about 390 known blocks | negligible | 7.1 |
| Guessing a tag | $2^{256}$ tries | every try judged by the key holder's program | none | 6 |
| Generic forgeries and state recovery on HMAC-SHA-256 | $2^{128}$ to $2^{192}$ | **about $2^{128}$ tags under one MAC key**, on chosen messages; the format gives one tag per MAC key, on a message nobody chooses | up to the data, $2^{133}$ bytes | 6 |
| Differential, slide, integral, biclique on AES | — | **texts of one instance with known differences; the format gives one text per instance** | — | 7.2 |
| Equal-mask linear distinguisher on AES with one mask | a count | **about $2^{128}$ known blocks of one file, $2^{132}$ bytes** | a few counters | 7.3 |
| Count of equal values of $m_i\oplus c_{i-1}\oplus c_i$ within a file: equal AES inputs, and all equal masks together | a sort | **a few times $2^{64}$ known blocks of one file, 256 EiB and more**; it tells the file from random data and gives no key | the values, 256 EiB and more | 7.5 |
| A tweak used twice: AES-256 under one key | $2^{256}$; $2^{128}$ Grover iterations | **two files of one key file with the same 128-bit salt: an even chance near $2^{64}$ files** | negligible | 7.4 |
| Grover meets Simon on one instance (Q2) | $2^{128}$ iterations | **superposition queries to one instance; files are classical, and every query has a fresh salt** | qubits of the circuit | 7.6 |
| Offline Simon (Q1) | a Grover search over the AES key, with Simon on the stored texts | **$2^{43}$ texts of one instance; the format gives one** | the texts | 7.6 |
| HMAC under superposition queries (Q2) | — | **about $2^{85}$ quantum queries to the keyed function** | quantum memory | 6 |

### 12.1 Beside AES-256-GCM: work, data and memory

AES-256-GCM ([SP 800-38D](#ref-sp-800-38d)) is the standard construction that [README.md](README.md) and [SECURITY.md](SECURITY.md) name for whoever needs a reviewed one. This section puts the attacks on it beside those on this format, each with its work, its data and its memory: first where this format asks more of an attacker, then where the two stand level, then where AES-256-GCM gives more, and last the bounds for many keys. What is said of GCM is checked against the text of SP 800-38D, of [Len, Grubbs and Ristenpart](#ref-len-2021), of sections 5.2 and 5.3 of [Kaplan et al.](#ref-kaplan-2016-period), and of the theorems of [Bellare and Tackmann](#ref-bellare-tackmann-2016) and of [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018) that are named; what is derived for this section is in section 15.3.

**AES-256-GCM as a file format.** One key $K$ of 256 bits encrypts every file, as one key file does here. With $E_K$ for AES-256 under $K$, a file has:

- an IV of 96 bits, drawn at random and written in the file;
- the blocks $c_i = m_i\oplus E_K(\mathrm{IV}\,\|\,i+2)$, with the number as 32 bits: counter mode, without padding;
- a tag of 128 bits, $E_K(\mathrm{IV}\,\|\,1)\oplus\mathrm{GHASH}_H(c)$, where GHASH is a polynomial in the hash subkey $H = E_K(0^{128})$ whose coefficients are the blocks of the ciphertext and a block with its length.

The standard limits a file to $2^{39}-256$ bits, $2^{32}-2$ blocks, just under 64 GiB (its section 5.2.1.1), and a key with random IVs to $2^{32}$ files, so that an IV comes twice with a probability of at most $2^{-32}$ (its sections 8 and 8.3). Three differences decide the rows below:

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| Keys | one AES key for all files | an AES key, a tweak key and a MAC key for every file, from $K$ and the salt (section 1) |
| Inputs of AES | the IV and the number of the block: known to everyone | $y_i$: uniform and secret (section 3) |
| Tag | 128 bits: a polynomial in $H$, which comes from the AES key and serves every file | 256 bits: HMAC-SHA-256 under the MAC key of the file |

**Where this format asks more of an attacker.**

| Attack | On | Work | Data | Memory |
|---|---|---|---|---|
| An IV or a salt drawn twice | AES-256-GCM | negligible: the XOR of the two ciphertexts is the XOR of the two plaintexts, and the two files are likely to give $H$, with which a valid tag is computed for any ciphertext under that IV (SP 800-38D, appendix A) | **two files of one key with the same 96-bit IV: a probability of $2^{-33}$ for $2^{32}$ files, an even chance near $2^{48}$ files** | negligible |
| | HappyAES | $2^{256}$; $2^{128}$ Grover iterations: AES-256 under one key (section 7.4) | two files of one key file with the same 128-bit salt: a probability of $2^{-65}$ for $2^{32}$ files, an even chance near $2^{64}$ files | negligible |
| Count of equal blocks: it tells files from random data and gives no key | AES-256-GCM | a sort | **about $2^{64}$ known blocks under one key, in all its files together** | the blocks, 256 EiB |
| | HappyAES | a sort | a few times $2^{64}$ known blocks in one file; the blocks of two files do not add up (section 7.5) | the values, 256 EiB and more |
| A forged file, made by changing a file | AES-256-GCM | about $2^{128}/n$ tries with a file of $n$ blocks, $2^{96}$ with the longest: a try is accepted with a probability of about $n/2^{128}$, and an accepted try leaks information about $H$ and raises the probability of the next (SP 800-38D, appendix B) | one file of the key; every try is judged by the key holder's program | negligible |
| | HappyAES | $2^{256}$ tries, whatever the length of the file; an accepted try shows nothing of a key (section 6) | every try is judged by the key holder's program | none |
| One file that $k$ keys accept | AES-256-GCM | about $k^2$ operations: for $2^{16}$ keys under thirty minutes on a desktop computer ([Len, Grubbs and Ristenpart](#ref-len-2021)) | none: the file is computed from the $k$ keys | about $k$ blocks, 1 MiB for $2^{16}$ keys |
| | HappyAES | for two keys a collision of SHA-256: about $2^{128}$ by the birthday bound of an output of 256 bits | none | not worked out here |
| Superposition queries (Q2) | AES-256-GCM | Simon's algorithm | **$O(n)$ queries, $n = 128$, with an empty message and associated data in superposition, each under a random IV of its own**; they give $H$ and with it forgeries ([Kaplan et al.](#ref-kaplan-2016-period)) | the qubits of the circuit |
| | HappyAES | no attack of this kind is known here (sections 7.6 and 7.7) | a query meets a fresh salt and so fresh keys; the tag is HMAC-SHA-256 under the MAC key of one file, and telling HMAC from a random function takes about $2^{85}$ quantum queries under one key (section 6) | — |

- **An IV or a salt drawn twice.** Both formats draw the value at random, and neither can rule out a repeat. The rows differ in its probability, by the 32 bits that a salt is longer than an IV, and in what a repeat gives. In AES-256-GCM it gives the XOR of two plaintexts and, likely, the key of the tags. Here it leaves the blocks concerned to AES-256 under one key and two tags to HMAC-SHA-256 under one key: no plaintext and no key at less than $2^{256}$ work.
- **Blocks add up under one key, and not across keys.** Under one AES key no two pads $E_K(\mathrm{IV}\,\|\,i)$ are equal, and among $\sigma$ uniform blocks about $\sigma^2/2^{129}$ equal pairs are expected, so the count has an advantage of about $\sigma^2/2^{129}$ for $\sigma$ known blocks in all files of the key, and of 0.39 at $2^{64}$ blocks; SP 800-38D names $2^{64}$ blocks as a reasonable limit for a key (its appendix B). Here the count is made file by file (section 7.5). For $q$ files of $n$ blocks each the advantages are about $(qn)^2/2^{129}$ and $q\,n^2/2^{129}$: for $2^{32}$ files of 16 MiB, $2^{20}$ blocks each, $2^{-25}$ and $2^{-57}$.
- **One file for many keys.** The tag of GCM is linear in the blocks of the ciphertext, so a ciphertext with the same valid tag under $k$ keys is the solution of $k$ linear equations. Its use is against a key that comes from a list, such as a phrase, when the key holder shows whether a submitted file was accepted: one submitted file tests $k$ entries of the list, and a key among $m\cdot k$ is found in roughly $m + \log k$ submitted files ([Len, Grubbs and Ristenpart](#ref-len-2021)). In this format a file that two keys $K\ne K'$ accept gives a collision of SHA-256. The two MAC keys are $\mathrm{H}_K$ and $\mathrm{H}_{K'}$ at one message, and the two tags are HMAC-SHA-256 under the two MAC keys at one message. HMAC puts a key of 32 bytes, XORed with a fixed pad, at the head of the first block of its inner hash and of its outer hash ([src/sha256.cpp](src/sha256.cpp)). If the MAC keys are equal, the outer hashes under $K$ and $K'$ have different first blocks and the same value; if they differ, the outer hashes of the tag do. Short of such a collision a submitted file tests one key, and one phrase: two phrases that give one $K$ with the salt of the file are a collision of the 256-bit output of Argon2. This is no help to an attacker who has a file of the key holder: with it a guess is tested without the key holder, in both formats (section 4).
- **Known pairs of AES.** Every known block of plaintext of a GCM file is a known pair of AES-256, the input $\mathrm{IV}\,\|\,i$ and the output $m\oplus c$, and all files of a key give pairs under that key. A file of this format gives none (section 7.1). No published attack on AES-256 turns known pairs at inputs that the attacker does not choose into less work than the key search (section 11.2), so this difference changes what an attacker has and no figure of the tables. In both formats AES runs in the forward direction only.
- **Superposition queries** are the model Q2, which no stored file offers (section 2).

**Where the two stand level.**

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| Key search: work | $2^{256}$ guesses; $2^{128}$ Grover iterations | the same (section 4) |
| Key search: data and memory | one file with a few known blocks; the round keys | one file; a few hundred bytes |
| One file with known plaintext, told from random data | an advantage of about $n^2/2^{129}$ for $n$ blocks, because no two pads are equal: $2^{-65}$ for the longest file, $2^{32}$ blocks | an advantage of about $n^2/2^{129}$, because equal values come at twice the rate of uniform strings: $2^{-65}$ for a file of $2^{32}$ blocks (section 7.5) |
| A file with a wrong tag | the output is FAIL and no plaintext (SP 800-38D, section 7.2) | error 13 before anything is decrypted (section 9) |
| A key from a phrase | the phrase and the function that makes a key of it set the level; both are outside the mode | the phrase and Argon2 set the level (section 10) |

**Where AES-256-GCM gives more.**

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| What the argument assumes | one thing: AES-256 under one key cannot be told from a random permutation at inputs that the attacker knows | two things, both standard: HMAC-SHA-256 as a PRF, which is what the expansion of HKDF assumes ([RFC 5869](#ref-rfc-5869)) and what the proofs of section 6 derive from its compression function; and AES-256 at random inputs that nobody chooses, which follows from the assumption of AES-256-GCM and asks less of AES (section 3.1). What this format adds is HMAC-SHA-256: an attack on it as a PRF is an attack on the confidentiality of this format and not on that of AES-256-GCM |
| Work at which the terms of the primitives in the bound reach 1, for $2^{32}$ files, if the key search is the best attack on each primitive | about $2^{256}$: AES is replaced once, under its one key | about $2^{222}$: a replacement for every file (section 3.1). That is what the method of the proof gives, and no attack at that level is known. The factor of the number of files counts a search for one of many keys at once, and in this format a guess of a key is tested on one file at a time, so the count of section 4 has $2^{256}$. Section 3.2 proves $2^{256}$ with no factor of the number of files, in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, against an attacker without a quantum computer. With AES-256 alone as an ideal cipher it proves a bound without that factor from HMAC-SHA-256 as a PRF for many keys at once, an assumption beyond the two of the row above, which [Backendal, Bellare, Günther and Scarlata](#ref-backendal-2023) reduce, with no factor of the number of keys, to assumptions on the compression function of SHA-256 for many keys at once; no bound on those is known here. If the key search is the best attack on HMAC-SHA-256 under many keys as well, the bound from HMAC-SHA-256 as a PRF reaches 1 at about $2^{254.4}$. Section 3.3 proves the $2^{256}$ for $2^{32}$ files of any number of key files |
| Review | a recommendation of NIST, with requirements for implementations that are validated (SP 800-38D, section 9), and proofs in the literature ([McGrew and Viega](#ref-mcgrew-viega-2004); [Iwata, Ohashi and Minematsu](#ref-iwata-2012)), known here by their bibliographic records | nobody else has checked the argument (section 13) |

The tables hold figures of attacks only. This format encrypts 140 MB/s on one core and 266 MB/s with the threads that compute the tweaks ahead (section 14); no speed of AES-256-GCM is measured here.

**AES-256-GCM with a key for every file.** A format can derive the AES key of a file from $K$ and a random salt, as this format derives its keys, and run GCM under that key. That is not the mode of SP 800-38D alone, and what follows is derived here from the rows above. Four of them change:

- the blocks of two files do not add up;
- an IV comes twice under one key only in two files with the same salt;
- a superposition query meets a fresh $H$;
- an argument of the kind of section 3.1 has a replacement for every file, and so the factor of the number of files, and it rests on the function that derives the keys as a PRF, as this format rests on HMAC-SHA-256. Of the bounds for many keys with an ideal cipher (below), that of Bellare and Tackmann keeps the factor, and that of Hoang, Tessaro and Thiruvengadam has in its place the number of keys that share a nonce, plus 128, up to $2^{126}$ evaluations of AES; how the function that derives the keys enters them is not worked out here.

The others stay as they are: what an IV used twice under one key gives, the tag of 128 bits with its probability of $n/2^{128}$ for a try, one file for many keys, and the known pairs of AES.

**Many keys, in a model with an ideal cipher.** The rows above are for one key. [Bellare and Tackmann](#ref-bellare-tackmann-2016) and [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018) bound GCM for $u$ users with a uniform key each, against an attacker who makes $p$ evaluations of the block cipher, which they take for an ideal cipher; GCM has nothing in the place of HMAC-SHA-256. Section 3.3 bounds this format for $u$ key files, with $q_e$ evaluations of AES-256 as an ideal cipher and $q_h$ of HMAC-SHA-256 as a keyed random function. For AES-256, with a key of 256 bits and a block of 128:

| | AES-256-GCM: Bellare and Tackmann, Theorem 6.2 | AES-256-GCM: Hoang, Tessaro and Thiruvengadam, Theorem 3.1 | HappyAES 1.0.0: section 3.3 |
|---|---|---|---|
| Taken for ideal | AES-256 | AES-256 | AES-256 and HMAC-SHA-256 |
| Nonces | chosen by the attacker, each once for a user | chosen by the attacker, with at most $d$ users encrypting under one nonce | a salt and an IV that `seal` draws for every file |
| The terms of the evaluations | $u\,p/2^{256}$ | $(d+128)\,p/2^{256}$, and $2pq/2^{384}$ for $q$ messages encrypted and checked | $\big(\nu(q_K+q_{mac})+\beta q_e\big)/2^{256}$, with $\nu$ at most $u$ and about 1.5 for $2^{64}$ files in all, and $\beta$ at most $1+\sigma(\sigma+7)/\big(2\,(2^{128}-1)\big)$ |
| Proven for | any $p$ | $p\le 2^{126}$, a hypothesis of the theorem | any $q_h$ and $q_e$ |
| Where those terms reach 1 | at $2^{256}/u$ evaluations: $2^{224}$ for $2^{32}$ users | not within $p\le 2^{126}$: there they are at most about $(d+128)/2^{130}$ | at about $2^{256}/\nu$ evaluations, for any number of key files: $2^{255.4}$ for $2^{64}$ files in all, at least $2^{250.9}$ below $2^{128}$ |
| An attack that reaches the terms | every user encrypts one message under one nonce, and one evaluation tests a guess against all $u$ keys: about $2^{256}/u$ evaluations find one key (their section 1) | the same attack on the $d$ users of one nonce reaches $d\,p/2^{256}$ (their section 3.2); they name none for $128\,p/2^{256}$, which comes from their bound of 128 on the number of blocks with one value | the key search of section 4, on one key file at a time; none known here gains $\nu$, since a guess at a salt of several key files needs a test for each of them (section 3.3) |
| The terms of the blocks | for every user, about the square of the blocks that it encrypts and checks, over $2^{129}$ | $\big(\sigma(2B+195) + 192\,qB\big)/2^{128}$, for $\sigma$ blocks in all, at most $B$ encrypted under one key and $q$ messages encrypted and checked; an attack reaches about $\sigma B/2^{131}$ (their section 3.2) | $\sigma(n-1)/2^{128}$: every file has keys of its own, so in the place of $B$ stand the $n$ blocks of a file |

- **For one key the level is the same.** With $u = 1$ the term of Bellare and Tackmann is $p/2^{256}$, and section 3.2 has $(q_K+q_{mac}+\beta q_e)/2^{256}$, with $\beta$ at most about 1: both reach 1 at about $2^{256}$, the level of the key search.
- **For many keys the proofs differ more than the formats.** The factor $u$ of Bellare and Tackmann is reached by an attack where the users encrypt under one nonce, which their attacker can arrange; the random IVs of the file format of this section do not give it. Hoang, Tessaro and Thiruvengadam have in its place $d$, the number of users of one nonce, which is small where the attacker does not choose the nonces (their section 6), and their theorem holds up to $2^{126}$ evaluations. Section 3.3 has neither limit, in a model that takes HMAC-SHA-256 for a keyed random function as well. In the place of $u$ or $d$ it has $\nu$, the counterpart of $d$ for salts that `seal` draws: a bound on the expected largest number of key files that make files with one salt, about 1.5 for $2^{64}$ files in all and at most 34.04 below $2^{128}$, which no attack known here gains (section 3.3). Against AES-256-GCM with random IVs and many keys, the attacks known here gain over the key search no more than the number of keys that share an IV.
- **The blocks.** Hoang, Tessaro and Thiruvengadam show that the term of the blocks falls as a key encrypts fewer blocks, and that an attack reaches it: in their words, "re-keying only improves multi-user security". This format makes the keys of every file anew, so its $B$ is one file.

**Taken together.**

- **The level is the same.** The cheapest attack on both is the search for the key: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file.
- **Below that level both are limited by data, and this format puts the data further away.** A repeated salt has a probability of $2^{-65}$ where a repeated IV has $2^{-33}$, for $2^{32}$ files, and it gives AES-256 under one key where a repeated IV gives the XOR of two plaintexts and forgeries. The $2^{64}$ blocks of the count have to be in one file, where under one GCM key the files add up. A forged file takes $2^{256}$ tries, where a changed GCM file of $n$ blocks takes about $2^{128}/n$. A file is accepted under one key, short of a collision of SHA-256.
- **The price is review, a second assumption and, from the assumptions, a proof of a lower level.** AES-256-GCM rests on AES-256 alone, and it is a standard whose proofs are published. This format rests on AES-256, of which it asks less than AES-256-GCM does, and on HMAC-SHA-256 as a PRF. Both are standard assumptions, and the argument is that of this document. The bound of section 3.1 proves about $2^{222}$ for $2^{32}$ files, where the count of section 4, and every attack known here, has $2^{256}$. Section 3.2 proves the $2^{256}$ in a model that takes both primitives for ideal ones.
- **Many keys.** Section 3.3 proves about $2^{256}/\nu$, $2^{255.4}$ for $2^{64}$ files in all, with no factor of the number of key files, in a model that takes both primitives for ideal ones. The bounds for many keys of AES-256-GCM take AES-256 alone for an ideal cipher; they have a factor of the number of keys, which an attack reaches when the users share a nonce, or they hold up to $2^{126}$ evaluations.

## 13. What is not covered

- **No review, and proofs from two assumptions or from a model only.** Section 3.1 reduces the confidentiality and the integrity of a file, with a key file, to the PRF assumption and the assumption on AES-256, with a term of about $n^2/2^{128}$ for a file of $n$ blocks. It does not say what an attack on either assumption costs: those figures are cost models and heuristic arguments. It loses a factor of the number of keys, so it proves a lower level than the count of section 4 gives (section 3.1). Section 3.2 proves the level of that count in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, which the functions themselves are not, against an attacker without a quantum computer, and section 3.3 proves about the same in that model for many key files, $2^{255.4}$ for $2^{64}$ files in all, with no factor of their number. Nobody else has checked these derivations. A phrase and superposition queries are outside all three, and more than one key file is outside sections 3.1 and 3.2. A standard construction such as AES-256-GCM gives a reviewed level; section 12.1 puts the two side by side.
- **The PRF assumption.** The scheme rests on HMAC-SHA-256 under a 32-byte key being a pseudorandom function. Section 6 lists what is known against it.
- **AES-256.** The scheme rests on AES-256 under a uniform key being a permutation that cannot be told from a random one by its values at random inputs. Section 11 says what is published about AES-256, cited from memory; this document adds no cryptanalysis of AES-256 to it.
- **A file of about $2^{64}$ blocks or more, or many large files.** With a few times $2^{64}$ known blocks of one file, 256 EiB and more, a count of equal values tells the file from random data, and so it does with a few times $2^{96}$ known files of 1 MiB; the bounds of sections 3.1, 3.2 and 3.3 say nothing there (section 7.5). A file is read into memory as a whole, so no file comes near it, and no realistic use comes near so many files.
- **Other implementations.** The format enforces a fresh salt and IV; a fault in another implementation of the format that reused them would leave the blocks to AES-256 without the tweak (section 7.3).
- **Superposition queries.** The Q2 security of the scheme rests on never reusing an instance, not on a proven property of AES (section 7.7).
- **Side channels of the hardware.** The constant-time tests cover branches, memory addresses and timing differences that they can resolve, with the compilers and on the machines that run them. They do not cover power or electromagnetic measurements (section 6) or effects below the noise.
- **A host that reads memory.** Root, a debugger with the rights for it and hibernation can read what the program holds (section 9).
- **The phrase.** In phrase mode the limit is the entropy of the phrase and the person who chooses it (section 10). The quantum cost of a reversible Argon2 is not costed here.
- **Quantum memory.** Where an attack would need a quantum memory addressed by a quantum state, its cost is not stated (section 2.1).
- **More than about $2^{64}$ files under one key file.** Beyond that a repeated salt is to be expected (section 7.4), and the bound of section 3.1 says nothing. Sections 3.2 and 3.3 have no term of the salts, and their bounds reach 1 there only at the birthday bound of the blocks: about $2^{96}$ files of 1 MiB. No realistic use comes near it.

## 14. Where the figures come from

**Derived.** The levels $2^{256}$ and $2^{128}$, $2^{384}$ and $2^{192}$ for the AES key alone, the data figures $2^{64}$ and $2^{128}$ blocks, $2^{128}$ tags, the probabilities of a repeated salt and of equal tags, the rate $2^{-127}$ of equal values within a file and the advantages of their count, the numbers in the bounds of sections 3.1, 3.2 and 3.3, the values of the factor $\nu$ of section 3.3 and the numbers of files at which the terms reach 1, and the 9 compressions of a guess follow from the sizes of the format and the code, by the arguments of the sections named. The figures for the attacks on HMAC and on AES are those of the papers cited, with $l = n = 256$ for HMAC-SHA-256, and so is the limit of about $2^{126}$ evaluations of the compression function on the model of section 3.2. The figures on equal values within a file are checked by [tools/equal_values.py](tools/equal_values.py). The figures of sections 3.1 to 3.3 are checked by [tools/bound_figures.py](tools/bound_figures.py), and the derivations of sections 3.2 and 3.3 are run at toy sizes by [tools/toy_format.py](tools/toy_format.py) (section 15.3). The figures of section 12.1 for AES-256-GCM are those of [SP 800-38D](#ref-sp-800-38d) and of the papers named there; the probability of a repeated IV, the advantages of the count of equal blocks under one key, the collision behind a file that two keys accept, the rows for a key for every file and the levels at which the terms of the bounds for many keys reach 1 are derived for that section (section 15.3).

**Counted from the code.** The compressions of SHA-256 and the AES calls of a file follow from [src/keys.cpp](src/keys.cpp), [src/happyaes_cipher.cpp](src/happyaes_cipher.cpp), [src/container.cpp](src/container.cpp) and [src/sha256.cpp](src/sha256.cpp). A file of $n$ blocks takes, to encrypt or to decrypt, $n$ AES-256 encryptions or decryptions with one key expansion, and

$$15 + 2\lceil n/2\rceil + \lceil (49 + 16n)/64\rceil$$

compressions of SHA-256: 10 for the keys, 2 for the key pads of the tweak key, 2 for each pair of blocks, and for the tag 2 for its key pads, one for the outer hash and $\lceil (49 + 16n)/64\rceil$ for header and ciphertext. That is 19 for the smallest file and 29 for the 10 blocks of [test/format-1.0.0/hello.bin](test/format-1.0.0/hello.bin).

**Tested.** The statements marked **(tested)** are checked by the tests of the suite, built and run locally with `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` on Linux x86-64, with the preset `arm64` for Linux arm64, cross-built and run under QEMU user mode or built on an arm64 machine, and with the preset `s390x` for the byte order of the format on a big-endian CPU (`tools/check_local.sh` runs all of them). The workflow `build.yml` runs them natively on GitHub's Linux, macOS and Windows runners for x86-64 and arm64 on every push of code to a branch, and the release workflow runs them again on the release binaries: static Linux binaries on `ubuntu-22.04` and `ubuntu-22.04-arm`, the universal macOS binary on `macos-26` (and its files on `macos-15-intel`), Windows binaries built with MSVC on `windows-2025-vs2026` and `windows-11-arm`. A test fails when its statement does not hold. [TESTING.md](TESTING.md) describes the tests.

| Check | Test |
|---|---|
| SHA-256 against FIPS 180-4 (the empty message, "abc", two blocks, one million times "a"); HMAC-SHA-256 against RFC 4231, test cases 2 and 6 | `primitives` |
| AES-256, both implementations, against FIPS 197 (C.3) and SP 800-38A (F.1.5); the S-box circuits on all 256 bytes; the portable code against the instructions of the CPU on random keys and blocks; decryption inverts encryption | `primitives` |
| The keys of the format, one block through AES, the tweaks of blocks 0 and 1 and of blocks 258 and 259, and three blocks in CBC, with fixed key bytes and salt, against stored answers | `primitives`; the answers come from an implementation that shares no code with the program (Python's `hmac` and `hashlib` and the AES of the `cryptography` library), which is not in the repository |
| A phrase gives the keys of a key file whose bytes are the output of Argon2 | `primitives` |
| BLAKE2b, Argon2i and Argon2id against RFC 9106 and the reference implementation; CRC-32 | `primitives` |
| Equal blocks, tweaks, key bits, diffusion (section 8); a fresh salt, IV and first block for every container | `primitives` |
| Containers cut short, with a changed byte, another magic, another key, KDF bytes that encryption does not write | `primitives`, `e2e`: error 13 |
| The files of [test/format-1.0.0/](test/format-1.0.0/): binary with the key file, e-mail form with an ASCII phrase, with a phrase outside ASCII, and with a phrase through Argon2id | `e2e`: they decrypt |
| The residue scan (section 9) | `e2e` |
| Error 7 for too little memory | `e2e`, native builds |
| No secret-dependent branch or address; no branch in `hex_digit`, no division in the canonical form of a phrase; timing | `ct_valgrind`, `ct_valgrind_detects_a_leak`, `ct_branches`, and with `HAPPYAES_TIMING_TESTS=ON` `ct_timing` |
| The Unicode tables of the canonical form, pinned by a SHA-256 over them | `primitives`, `unicode_check` |
| Files made by the x86-64 build and by the arm64 build open in both | `test_e2e --interop-make` and `--interop-check` |

**Measured.** The times come from the build of the `ci` preset on an Intel Core Ultra 7 265 (x86-64, AES-NI and the SHA extensions, 20 cores) under Linux, the median of three runs, with a key file unless said otherwise. On one core the program is bound to one core (`taskset -c 3`) and starts no threads; with the threads it computes the tweaks ahead on four of them. The times of the cipher come from the code of commit d328e03, those of a phrase from program 1.0.0, whose Argon2 is the same and runs on one thread. The peak memory of a run with a phrase is 2.0 GiB.

| What | One core | With the threads |
|---|---|---|
| 1 MiB, to encrypt and to decrypt | 0.009 s and 0.008 s | 0.005 s and 0.004 s |
| 16 MiB, to encrypt and to decrypt, with the AES and SHA instructions of the CPU | 0.12 s and 0.095 s, 140 and 177 MB/s | 0.063 s and 0.041 s, 266 and 409 MB/s |
| 16 MiB, to encrypt and to decrypt, with the portable code (`-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF`) | 0.73 s and 0.39 s | 0.56 s and 0.22 s |
| Added by a phrase through Argon2i, the default | 7.6 s | 7.6 s |
| Added by a phrase through Argon2id | 1.8 s | 1.8 s |

The timing test (`ct_timing`, section 9) on GitHub's runners comes from the workflow `constant-time.yml` for program 1.2.0 (commit 50c3734), at scale 10: the largest $|t|$ of a class other than the control is 3.31 (`macos-26`, four blocks in CBC), and at most 2.52 on `macos-15-intel`, `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2025-vs2026` and `windows-11-arm`, against the limit of 10; the early-exit compare of the control gives $|t|$ from 367 to 76575. [TESTING.md](TESTING.md), section 7, has the figure of each runner.

## 15. References

The works that this document cites, with the sections that cite them. How far a statement taken from a work is checked against it is said in the section that cites it. The data of the papers are those of bibliographic records (Crossref, CiNii for Kuwakado and Morii, the publisher's page for Li, Liu, Wang, Dong and Sun, the page of the USENIX Association for Len, Grubbs and Ristenpart), the ePrint numbers those of the IACR ePrint archive, and the RFCs those of the RFC Editor.

### 15.1 Papers and books

- <a id="ref-anand-2016"></a>Anand, Targhi, Tabia and Unruh. *Post-Quantum Security of the CBC, CFB, OFB, CTR, and XTS Modes of Operation.* PQCrypto 2016, pp. 44-63. [doi:10.1007/978-3-319-29360-8_4](https://doi.org/10.1007/978-3-319-29360-8_4). Sections 7 and 7.7.
- <a id="ref-backendal-2023"></a>Backendal, Bellare, Günther and Scarlata. *When Messages Are Keys: Is HMAC a Dual-PRF?* CRYPTO 2023, pp. 661-693. [doi:10.1007/978-3-031-38548-3_22](https://doi.org/10.1007/978-3-031-38548-3_22). ePrint 2023/861. Sections 3.2 and 12.1.
- <a id="ref-bellare-2006"></a>Bellare. *New Proofs for NMAC and HMAC: Security Without Collision-Resistance.* CRYPTO 2006, pp. 602-619. [doi:10.1007/11818175_36](https://doi.org/10.1007/11818175_36). ePrint 2006/043. Section 6.
- <a id="ref-bellare-namprempre-2000"></a>Bellare and Namprempre. *Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm.* ASIACRYPT 2000, pp. 531-545. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Section 3.1.
- <a id="ref-bellare-tackmann-2016"></a>Bellare and Tackmann. *The Multi-user Security of Authenticated Encryption: AES-GCM in TLS 1.3.* CRYPTO 2016, pp. 247-276. [doi:10.1007/978-3-662-53018-4_10](https://doi.org/10.1007/978-3-662-53018-4_10). ePrint 2016/564. Sections 3.3 and 12.1.
- <a id="ref-bhargavan-leurent-2016"></a>Bhargavan and Leurent. *On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN.* ACM CCS 2016, pp. 456-467. [doi:10.1145/2976749.2978423](https://doi.org/10.1145/2976749.2978423). The Sweet32 attack. Sections 2.1 and 7.5.
- <a id="ref-biryukov-2010"></a>Biryukov, Dunkelman, Keller, Khovratovich and Shamir. *Key Recovery Attacks of Practical Complexity on AES-256 Variants with up to 10 Rounds.* EUROCRYPT 2010, pp. 299-319. [doi:10.1007/978-3-642-13190-5_15](https://doi.org/10.1007/978-3-642-13190-5_15). Section 11.5.
- <a id="ref-biryukov-khovratovich-2009"></a>Biryukov and Khovratovich. *Related-Key Cryptanalysis of the Full AES-192 and AES-256.* ASIACRYPT 2009, pp. 1-18. [doi:10.1007/978-3-642-10366-7_1](https://doi.org/10.1007/978-3-642-10366-7_1). Sections 2.1, 11.2 and 11.5.
- <a id="ref-bogdanov-2011"></a>Bogdanov, Khovratovich and Rechberger. *Biclique Cryptanalysis of the Full AES.* ASIACRYPT 2011, pp. 344-371. [doi:10.1007/978-3-642-25385-0_19](https://doi.org/10.1007/978-3-642-25385-0_19). Sections 2.1, 7.3 and 11.2.
- <a id="ref-bonnetain-2019-offline"></a>Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki and Schrottenloher. *Quantum Attacks Without Superposition Queries: The Offline Simon's Algorithm.* ASIACRYPT 2019, pp. 552-583. [doi:10.1007/978-3-030-34578-5_20](https://doi.org/10.1007/978-3-030-34578-5_20). Sections 7 and 7.6.
- <a id="ref-boyar-peralta-2010"></a>Boyar and Peralta. *A New Combinational Logic Minimization Technique with Applications to Cryptology.* Experimental Algorithms, SEA 2010, pp. 178-189. [doi:10.1007/978-3-642-13193-6_16](https://doi.org/10.1007/978-3-642-13193-6_16). ePrint 2009/191. The circuits of the AES S-box. Section 11.1.
- <a id="ref-daemen-knudsen-rijmen-1997"></a>Daemen, Knudsen and Rijmen. *The Block Cipher Square.* Fast Software Encryption 1997, pp. 149-165. [doi:10.1007/BFb0052343](https://doi.org/10.1007/BFb0052343). Section 11.2.
- <a id="ref-daemen-rijmen-2002"></a>Daemen and Rijmen. *The Design of Rijndael: AES - The Advanced Encryption Standard.* Springer, 2002, ISBN 3-540-42580-2. [doi:10.1007/978-3-662-04722-4](https://doi.org/10.1007/978-3-662-04722-4). Sections 7.3, 11.1, 11.2 and 11.5.
- <a id="ref-derbez-2013"></a>Derbez, Fouque and Jean. *Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting.* EUROCRYPT 2013, pp. 371-387. [doi:10.1007/978-3-642-38348-9_23](https://doi.org/10.1007/978-3-642-38348-9_23). Sections 11.2 and 11.5.
- <a id="ref-dinur-leurent-2014"></a>Dinur and Leurent. *Improved Generic Attacks against Hash-Based MACs and HAIFA.* CRYPTO 2014, pp. 149-168. [doi:10.1007/978-3-662-44371-2_9](https://doi.org/10.1007/978-3-662-44371-2_9). ePrint 2014/441. Section 6.
- <a id="ref-dodis-2012"></a>Dodis, Ristenpart, Steinberger and Tessaro. *To Hash or Not to Hash Again? (In)Differentiability Results for $H^2$ and HMAC.* CRYPTO 2012, pp. 348-366. [doi:10.1007/978-3-642-32009-5_21](https://doi.org/10.1007/978-3-642-32009-5_21). ePrint 2013/382. Section 3.2.
- <a id="ref-ferguson-2000"></a>Ferguson, Kelsey, Lucks, Schneier, Stay, Wagner and Whiting. *Improved Cryptanalysis of Rijndael.* Fast Software Encryption 2000, pp. 213-230. [doi:10.1007/3-540-44706-7_15](https://doi.org/10.1007/3-540-44706-7_15). Section 11.2.
- <a id="ref-gazi-pietrzak-rybar-2014"></a>Gaži, Pietrzak and Rybár. *The Exact PRF-Security of NMAC and HMAC.* CRYPTO 2014, pp. 113-130. [doi:10.1007/978-3-662-44371-2_7](https://doi.org/10.1007/978-3-662-44371-2_7). ePrint 2014/578. Section 6.
- <a id="ref-gazi-tessaro-2012"></a>Gaži and Tessaro. *Efficient and Optimally Secure Key-Length Extension for Block Ciphers via Randomized Cascading.* EUROCRYPT 2012, pp. 63-80. [doi:10.1007/978-3-642-29011-4_6](https://doi.org/10.1007/978-3-642-29011-4_6). ePrint 2012/158. Section 11.5.
- <a id="ref-grassl-2016"></a>Grassl, Langenberg, Roetteler and Steinwandt. *Applying Grover's Algorithm to AES: Quantum Resource Estimates.* PQCrypto 2016, pp. 29-43. [doi:10.1007/978-3-319-29360-8_3](https://doi.org/10.1007/978-3-319-29360-8_3). Section 11.2.
- <a id="ref-grover-1996"></a>Grover. *A fast quantum mechanical algorithm for database search.* STOC '96, pp. 212-219. [doi:10.1145/237814.237866](https://doi.org/10.1145/237814.237866). Section 2.
- <a id="ref-guo-2014"></a>Guo, Peyrin, Sasaki and Wang. *Updates on Generic Attacks against HMAC and NMAC.* CRYPTO 2014, pp. 131-148. [doi:10.1007/978-3-662-44371-2_8](https://doi.org/10.1007/978-3-662-44371-2_8). Section 6.
- <a id="ref-hoang-2018"></a>Hoang, Tessaro and Thiruvengadam. *The Multi-user Security of GCM, Revisited: Tight Bounds for Nonce Randomization.* ACM CCS 2018, pp. 1429-1440. [doi:10.1145/3243734.3243816](https://doi.org/10.1145/3243734.3243816). ePrint 2018/993. Sections 3.3 and 12.1.
- <a id="ref-hosoyamada-iwata-2021"></a>Hosoyamada and Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model.* CRYPTO 2021, pp. 585-615. [doi:10.1007/978-3-030-84242-0_21](https://doi.org/10.1007/978-3-030-84242-0_21). ePrint 2021/774. Section 6.
- <a id="ref-hosoyamada-sasaki-2021"></a>Hosoyamada and Sasaki. *Quantum Collision Attacks on Reduced SHA-256 and SHA-512.* CRYPTO 2021, pp. 616-646. [doi:10.1007/978-3-030-84242-0_22](https://doi.org/10.1007/978-3-030-84242-0_22). ePrint 2021/292. Section 6.
- <a id="ref-iwata-2012"></a>Iwata, Ohashi and Minematsu. *Breaking and Repairing GCM Security Proofs.* CRYPTO 2012, pp. 31-49. [doi:10.1007/978-3-642-32009-5_3](https://doi.org/10.1007/978-3-642-32009-5_3). Section 12.1.
- <a id="ref-jaques-rattew-2025"></a>Jaques and Rattew. *QRAM: A Survey and Critique.* Quantum 9, 2025, article 1922. [doi:10.22331/q-2025-12-02-1922](https://doi.org/10.22331/q-2025-12-02-1922). arXiv:2305.10310. Section 2.1.
- <a id="ref-jaques-schanck-2019"></a>Jaques and Schanck. *Quantum Cryptanalysis in the RAM Model: Claw-Finding Attacks on SIKE.* CRYPTO 2019, pp. 32-61. [doi:10.1007/978-3-030-26948-7_2](https://doi.org/10.1007/978-3-030-26948-7_2). ePrint 2019/103. Section 2.1.
- <a id="ref-kaplan-2016-period"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Breaking Symmetric Cryptosystems Using Quantum Period Finding.* CRYPTO 2016, pp. 207-237. [doi:10.1007/978-3-662-53008-5_8](https://doi.org/10.1007/978-3-662-53008-5_8). arXiv:1602.05973. Sections 7, 7.6 and 12.1.
- <a id="ref-kaplan-2016-linear"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Quantum Differential and Linear Cryptanalysis.* IACR Transactions on Symmetric Cryptology 2016(1), pp. 71-94. [doi:10.46586/tosc.v2016.i1.71-94](https://doi.org/10.46586/tosc.v2016.i1.71-94). Sections 2.1 and 7.
- <a id="ref-kasper-schwabe-2009"></a>Käsper and Schwabe. *Faster and Timing-Attack Resistant AES-GCM.* CHES 2009, pp. 1-17. [doi:10.1007/978-3-642-04138-9_1](https://doi.org/10.1007/978-3-642-04138-9_1). Section 11.1.
- <a id="ref-khovratovich-2012"></a>Khovratovich, Rechberger and Savelieva. *Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family.* Fast Software Encryption 2012, pp. 244-263. [doi:10.1007/978-3-642-34047-5_15](https://doi.org/10.1007/978-3-642-34047-5_15). Section 6.
- <a id="ref-knuth-1998"></a>Knuth. *The Art of Computer Programming, Volume 3: Sorting and Searching.* Second edition, Addison-Wesley 1998. Algorithm 5.2.2M (merge exchange). Section 10.
- <a id="ref-kuwakado-morii-2012"></a>Kuwakado and Morii. *Security on the quantum-type Even-Mansour cipher.* International Symposium on Information Theory and its Applications, ISITA 2012, pp. 312-316. Sections 7 and 7.6.
- <a id="ref-leander-may-2017"></a>Leander and May. *Grover Meets Simon – Quantumly Attacking the FX-construction.* ASIACRYPT 2017, pp. 161-178. [doi:10.1007/978-3-319-70697-9_6](https://doi.org/10.1007/978-3-319-70697-9_6). Sections 7 and 7.6.
- <a id="ref-lecomte-2026"></a>Lecomte, Maillard, Moran, Renault and Smith. *Soft Analytical Side-Channel Attacks on SHA-2 and HMAC.* IACR Transactions on Cryptographic Hardware and Embedded Systems 2026(3), pp. 1205-1227. [doi:10.46586/tches.v2026.i3.1205-1227](https://doi.org/10.46586/tches.v2026.i3.1205-1227). ePrint 2026/2071. Section 6.
- <a id="ref-len-2021"></a>Len, Grubbs and Ristenpart. *Partitioning Oracle Attacks.* 30th USENIX Security Symposium, 2021, pp. 195-212. [usenix.org/conference/usenixsecurity21/presentation/len](https://www.usenix.org/conference/usenixsecurity21/presentation/len). Section 12.1.
- <a id="ref-leurent-peyrin-wang-2013"></a>Leurent, Peyrin and Wang. *New Generic Attacks against Hash-Based MACs.* ASIACRYPT 2013, pp. 1-20. [doi:10.1007/978-3-642-42045-0_1](https://doi.org/10.1007/978-3-642-42045-0_1). ePrint 2014/406. Section 6.
- <a id="ref-li-liu-wang-2024"></a>Li, Liu and Wang. *New Records in Collision Attacks on SHA-2.* EUROCRYPT 2024, pp. 158-186. [doi:10.1007/978-3-031-58716-0_6](https://doi.org/10.1007/978-3-031-58716-0_6). ePrint 2024/349. Section 6.
- <a id="ref-li-2024-31"></a>Li, Liu, Wang, Dong and Sun. *The First Practical Collision for 31-Step SHA-256.* ASIACRYPT 2024. [doi:10.1007/978-981-96-0941-3_8](https://doi.org/10.1007/978-981-96-0941-3_8). Section 6.
- <a id="ref-maurer-2004"></a>Maurer, Renner and Holenstein. *Indifferentiability, Impossibility Results on Reductions, and Applications to the Random Oracle Methodology.* TCC 2004, pp. 21-39. [doi:10.1007/978-3-540-24638-1_2](https://doi.org/10.1007/978-3-540-24638-1_2). ePrint 2003/161. Section 3.2.
- <a id="ref-mcgrew-viega-2004"></a>McGrew and Viega. *The Security and Performance of the Galois/Counter Mode (GCM) of Operation.* INDOCRYPT 2004, pp. 343-355. [doi:10.1007/978-3-540-30556-9_27](https://doi.org/10.1007/978-3-540-30556-9_27). Section 12.1.
- <a id="ref-osvik-2006"></a>Osvik, Shamir and Tromer. *Cache Attacks and Countermeasures: The Case of AES.* CT-RSA 2006, pp. 1-20. [doi:10.1007/11605805_1](https://doi.org/10.1007/11605805_1). Section 11.2.
- <a id="ref-peyrin-sasaki-wang-2012"></a>Peyrin, Sasaki and Wang. *Generic Related-Key Attacks for HMAC.* ASIACRYPT 2012, pp. 580-597. [doi:10.1007/978-3-642-34961-4_35](https://doi.org/10.1007/978-3-642-34961-4_35). ePrint 2012/684. Section 6.
- <a id="ref-preneel-van-oorschot-1995"></a>Preneel and van Oorschot. *MDx-MAC and Building Fast MACs from Hash Functions.* CRYPTO '95, pp. 1-14. [doi:10.1007/3-540-44750-4_1](https://doi.org/10.1007/3-540-44750-4_1). Sections 5.4 and 6.
- <a id="ref-ristenpart-2011"></a>Ristenpart, Shacham and Shrimpton. *Careful with Composition: Limitations of the Indifferentiability Framework.* EUROCRYPT 2011, pp. 487-506. [doi:10.1007/978-3-642-20465-4_27](https://doi.org/10.1007/978-3-642-20465-4_27). ePrint 2011/339. Section 3.2.
- <a id="ref-rogaway-2004"></a>Rogaway. *Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC.* ASIACRYPT 2004, pp. 16-31. [doi:10.1007/978-3-540-30539-2_2](https://doi.org/10.1007/978-3-540-30539-2_2). The XEX construction. Section 9.
- <a id="ref-shor-1997"></a>Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Section 2.
- <a id="ref-simon-1997"></a>Simon. *On the Power of Quantum Computation.* SIAM Journal on Computing 26(5), 1997, pp. 1474-1483. [doi:10.1137/S0097539796298637](https://doi.org/10.1137/S0097539796298637). Sections 2, 7 and 7.6.
- <a id="ref-song-yun-2017"></a>Song and Yun. *Quantum Security of NMAC and Related Constructions.* CRYPTO 2017, pp. 283-309. [doi:10.1007/978-3-319-63715-0_10](https://doi.org/10.1007/978-3-319-63715-0_10). Section 6.
- <a id="ref-wernsdorf-2002"></a>Wernsdorf. *The Round Functions of RIJNDAEL Generate the Alternating Group.* Fast Software Encryption 2002, pp. 143-148. [doi:10.1007/3-540-45661-9_11](https://doi.org/10.1007/3-540-45661-9_11). Section 11.2.

### 15.2 Standards and specifications

- <a id="ref-fips-180-4"></a>FIPS PUB 180-4. *Secure Hash Standard (SHS).* National Institute of Standards and Technology, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). SHA-256. Sections 1, 5.6 and 6.
- <a id="ref-fips-197"></a>FIPS PUB 197. *Advanced Encryption Standard (AES).* National Institute of Standards and Technology, 2001; updated 2023, [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Sections 1, 11.1, 11.2 and 11.5.
- <a id="ref-ieee-1619"></a>IEEE Std 1619-2007. *IEEE Standard for Cryptographic Protection of Data on Block-Oriented Storage Devices.* [doi:10.1109/IEEESTD.2008.4493450](https://doi.org/10.1109/IEEESTD.2008.4493450). The XTS mode. Sections 7.7 and 9.
- <a id="ref-nist-pqc"></a>NIST. *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process.* 2016. The security categories. Sections 4, 5.2 and 11.2.
- <a id="ref-sp-800-38a"></a>NIST SP 800-38A. Dworkin. *Recommendation for Block Cipher Modes of Operation: Methods and Techniques.* 2001. [doi:10.6028/NIST.SP.800-38A](https://doi.org/10.6028/NIST.SP.800-38A). The AES test vectors. Section 11.1.
- <a id="ref-sp-800-38d"></a>NIST SP 800-38D. Dworkin. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC.* 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). AES-256-GCM. Sections 12.1 and 14.
- <a id="ref-rfc-2104"></a>RFC 2104. Krawczyk, Bellare and Canetti. *HMAC: Keyed-Hashing for Message Authentication.* 1997. Sections 1, 5.3 and 5.6.
- <a id="ref-rfc-4231"></a>RFC 4231. Nystrom. *Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512.* 2005. Sections 5.5, 5.6 and 6.
- <a id="ref-rfc-5869"></a>RFC 5869. Krawczyk and Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* 2010. Section 12.1.
- <a id="ref-rfc-9106"></a>RFC 9106. Biryukov, Dinu, Khovratovich and Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.* 2021. Section 10.
- <a id="ref-unicode"></a>The Unicode Standard, Version 18.0.0, with Unicode Standard Annex #15, *Unicode Normalization Forms.* The Unicode Consortium. Section 10.

### 15.3 Statements without a named source

- <a id="ref-welch"></a>**Welch's t-test** (section 9). The statistic is that of Welch, *The Generalization of 'Student's' Problem when Several Different Population Variances are Involved*, Biometrika 34(1-2), 1947, pp. 28-35, [doi:10.1093/biomet/34.1-2.28](https://doi.org/10.1093/biomet/34.1-2.28). The timing test ([test/ct_timing.cpp](test/ct_timing.cpp)) follows the method of dudect: Reparaz, Balasch and Verbauwhede, *Dude, is my code constant time?*, DATE 2017, pp. 1697-1702, [doi:10.23919/DATE.2017.7927267](https://doi.org/10.23919/DATE.2017.7927267). Both are known here by their bibliographic records. The limit of $|t| = 10$ is the one set in the test program.
- **The reduction** (section 3.1). The bound and its derivation are an argument of this document and not a result of a paper. Its steps are of three common kinds: a keyed function replaced by a random function or a random permutation, a replacement of one key at a time, and two worlds that run alike until an event of small probability.
- **The bound with ideal primitives** (section 3.2). The bound and its derivation are an argument of this document and not a result of a paper. Its steps are of the third kind of section 3.1, with the primitives drawn value by value as they are used, and the counts of the evaluations that meet a key or a block, and of the equal values of AES between files with one salt, are made for this document. That HMAC on a Merkle-Damgård hash function whose compression function is ideal, with a block of $d$ bits, an output of $n\le d$ bits and keys of one fixed length below $d-1$ bits, is indifferentiable from a keyed random function, with a term below $13c^2/2^{n}$ for $c\le 2^{n-2}$ evaluations of the compression function in all, and with a simulator that makes at most one evaluation of the random function for each evaluation of the compression function by the attacker, is Theorem 4.4 of [Dodis, Ristenpart, Steinberger and Tessaro](#ref-dodis-2012) (section 4.4); for SHA-256, $d = 512$ and $n = 256$, and the keys of this format have 256 bits. The term reaches 1 at $c = 2^{128}/\sqrt{13}$, about $2^{126}$. With that simulator, $q_h$ of section 3.2 is at most the number of evaluations of the compression function by the attacker; the running time of the simulator does not matter, since the bound of section 3.2 counts evaluations and not time. The theorem and its constant are those of the full version of the paper, ePrint 2013/382. That a bound proven with the random function then holds for the construction is the composition theorem of indifferentiability, Theorem 1 of [Maurer, Renner and Holenstein](#ref-maurer-2004), stated there for an advantage that is negligible in a security parameter. [Ristenpart, Shacham and Shrimpton](#ref-ristenpart-2011) prove it with concrete terms for games in which the attacker keeps its state from the start to the end, games of one stage as that of section 3.2 is. For games of more than one stage they show that it fails: a scheme for the audit of stored files is secure with a random oracle and broken with the usual hash constructions that are indifferentiable from one. The paper of Ristenpart et al. is known here from its abstract and from the account of Dodis et al. The second count of an evaluation of AES-256, with secret tweaks, is made for this document as well: it conditions on everything that the attacker sees in the last world, in which the tweak key and the AES key of a salt are uniform and independent, and splits on whether the attacker has evaluated the random function under the tweak key. The bound from HMAC-SHA-256 as a PRF takes its first step from section 3.1, its second from a PRF for many keys at messages that differ, and its last two from this section. That the advantage against HMAC as a PRF for many keys is at most $(m+2+n)$ times the advantage against its compression function $h$ as a PRF, plus $q_f(q_f-1)/2^{c+1}$, plus the advantage against $h$ keyed by its message block as a PRF and the advantage against it as a PRF under related keys, is Theorem 10 of [Backendal, Bellare, Günther and Scarlata](#ref-backendal-2023): for $q_f$ messages of at most $L$ bits to HMAC, with $m = 1+\lceil L/b\rceil$ and $m\,q_f < 2^b$, keys of at most $n$ blocks, a block of $b$ bits and a state of $c$ bits. For SHA-256 and the keys of this format, $b = 512$, $c = 256$ and $n = 1$. The related keys are a key padded with zeros and XORed with one of the two pads of HMAC. Every advantage of the theorem is for many keys at once, in a game in which one input may be put under every key: the attacker of $h$ as a PRF has as many keys as the larger of the numbers of keys and of messages to HMAC, and the other two as many keys as HMAC has. The theorem and the definitions of its game are those of the full version of the paper of 7 June 2023, ePrint 2023/861; its proof is not checked here. No result known here bounds the three advantages against the compression function.
- **The bound for many key files** (section 3.3). The bound and its derivation are an argument of this document and not a result of a paper. Its steps are those of section 3.2, with steps 1 to 3 taken together, the checks of the files submitted made at the end of the run, and their events bounded in the last of their worlds. The count of the keys at which a foreign file can be accepted; the factor $\nu$, from the union bound $\binom{q}{t}/(2^{128}-1)^{t-1}$ on $t$ files with one salt and from $\mathrm{E}[M] = \sum_{t\ge 1}\Pr[M\ge t]$; and the bound $\binom{q_K+q_{mac}}{t}\,2^{-256(t-1)}$ on $t$ evaluations at one message with one value, which is the union bound over the sets of $t$ evaluations, are made for this document. $34!$ is below $2^{128}-1$ and $35!$ above it, $100!$ is above $2^{524.7}$, and $9902+2\nu$ is at most 9970.07, below $2^{13.3}$, for $\nu\le 34.04$.
- **The checks of sections 3.1 to 3.3** ([tools/bound_figures.py](tools/bound_figures.py), [tools/toy_format.py](tools/toy_format.py)). The first script computes the figures of sections 3.1 to 3.3, and those of section 12.1 that come from the bounds: among them the values of the factor $\beta$ of section 3.2, the numbers of files at which the terms of section 3.2 reach 1, the values of $\nu$ and the constants of the count for a foreign file. It also sets the two union bounds of section 3.3 beside the exact distribution of the largest number of equal draws, for up to 1023 values and 128 draws: in all 1187 cases the probability of $t$ equal draws is at most $\binom{q}{t}N^{-(t-1)}$ for $N$ values, and the expected largest number at most $\nu$. The second runs the format of section 3.2 with small numbers in the place of 256 and 128, keys and values of 8 or 12 bits, blocks of 3 or 8 bits and three or seven salts, and draws the randomness of a run from a seed, so that two worlds of a derivation run on the same randomness. It runs the worlds of steps 1 to 3 of section 3.3, and those of step 4, side by side and checks that they run alike in every run without an event of their lists, which a world 3 with one function for every salt does not. It also sets three attacks beside the terms of the bound: a key search at a salt of several key files, which stays below $q_h/2^k$ for keys of $k$ bits; a foreign file built against the attacker's evaluations, which passes with a probability below the count $(c+w+2+2m')/2^k$; and two files of one key file with one salt and one IV, which are one file and reach about half of $\sigma(\sigma-1)/\big((2^s-1)(2^b-1)\big)$ for salts of $s$ bits and blocks of $b$. For the two counts of an evaluation of AES-256 that meets a block it runs three attackers in the last world: one that is told the input of a block, which reaches the count with known tweaks, $q_e/2^k$; one that is not told it and does not evaluate the random function, which reaches the count with secret tweaks, $2\sigma q_e/(2^b\,2^k)$; and one that also guesses tweak keys, which has both keys of one salt among its guesses as often as the count $q\,q_{tw}q_e/2^{2k}$ says and meets a block of such a salt far less often. Both scripts need Python 3 and nothing else. What they show at small sizes is evidence for the derivations, not a proof of them.
- **The equal-mask correlations of AES-256** (section 7.3). The figure of $2^{-128}$ for the expected square of the correlation of a fixed approximation is that of a random permutation of 128 bits; that AES-256 under one key behaves so for the approximations with equal masks is an assumption, not a result of a paper. That the probability of equal values of $F$ is $2^{-128}$ times one plus the sum of the squares of the correlations is Parseval's equation for the distribution of $F(y)$.
- **Equal values within a file** (sections 3.1 and 7.5). The probability $2^{-127}$ is a count over the random permutations of 128 bits: equal inputs with probability $2^{-128}$, and different inputs with $\pi(y_i)\oplus\pi(y_j) = y_i\oplus y_j$ with probability $1/(2^{128}-1)$. The advantages of the count are the distance between two Poisson distributions whose means are the expected numbers of equal pairs, $n^2/2^{128}$ and $n^2/2^{129}$. Both are computed for this document and are not results of a paper. [tools/equal_values.py](tools/equal_values.py) checks them with a random permutation in the place of AES-256: a count over all permutations of blocks of 2 and 3 bits gives the probability $2/N$ for blocks of $N$ values and a distance from uniform strings of at most $n(n-1)/N$, a simulation with blocks of 16 bits gives the advantages of the count, and the table of section 7.5 is computed for the 128-bit block.
- **The 390 known blocks** (sections 7.1 and 12) follow from the fraction $1 - 1/e$ of the values that a random function takes: $(1-1/e)^{b} < 2^{-256}$ needs $b\approx 387$.
- **AES-256-GCM beside this format** (section 12.1). What a repeated IV gives, the probability of about $n/2^{128}$ for a changed file of $n$ blocks, the limits of a file and of a key, and the output FAIL are statements of [SP 800-38D](#ref-sp-800-38d); the cost and the size of a file for $k$ keys and the number of submitted files are those of [Len, Grubbs and Ristenpart](#ref-len-2021); the queries of Simon's algorithm are those of [Kaplan et al.](#ref-kaplan-2016-period). The rest is computed for this document and is not a result of a paper:
    - *A repeated IV.* Among $q$ files there are $q(q-1)/2$ pairs, each with equal IVs with probability $2^{-96}$: about $q^2/2^{97}$.
    - *The count of equal blocks under one key.* The pads of one key are values of a permutation at different inputs, so no two are equal; among $\sigma$ uniform blocks the number of equal pairs is close to a Poisson variable with the mean $\sigma^2/2^{129}$, which is zero with probability $e^{-\sigma^2/2^{129}}$. For the files of this format the means are those of section 7.5, added over the files.
    - *A changed file.* A try that changes no file of the key has the pad $E_K(\mathrm{IV}\,\|\,1)$ of its tag unknown and uniform and is accepted with probability $2^{-128}$; the probability of about $n/2^{128}$ is that of a try that changes a file.
    - *A file that two keys accept.* That it gives a collision of SHA-256 follows from the form of HMAC ([RFC 2104](#ref-rfc-2104)) with keys of 32 bytes, as section 12.1 sets out. The $2^{128}$ is the birthday bound of an output of 256 bits; section 6 has the published attacks on reduced SHA-256.
    - *One replacement of AES.* An argument of the kind of section 3.1 for a format with one AES key replaces AES-256 under that key once, whatever the number of files. The bounds of [McGrew and Viega](#ref-mcgrew-viega-2004) and of [Iwata, Ohashi and Minematsu](#ref-iwata-2012) are not quoted here.
    - *AES-256-GCM with a key for every file.* The rows that change and the rows that stay follow from the rows of the tables, with the keys of a file derived as section 1 derives them.
- **Many keys of AES-256-GCM** (section 12.1). The terms, the hypothesis $p\le 2^{n-2}$ and the attacks are those of [Bellare and Tackmann](#ref-bellare-tackmann-2016), section 1 and Theorem 6.2, and of [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018), Theorem 3.1 with the discussion after it, and section 6, with a key of $k = 256$ bits, a block of $n = 128$ bits and $c = 1.5$ for GHASH, as they give it. They are taken from the full version of Bellare and Tackmann of 18 November 2017 (ePrint 2016/564), to which its authors refer for a proof that is incomplete in the proceedings, that of key recovery for their scheme with randomized nonces; and from the full version of Hoang, Tessaro and Thiruvengadam on ePrint 2018/993 dated 2 August 2021, whose authors thank Degabriele, Govinden, Günther and Paterson for glitches in an earlier version of their proofs. Its Theorem 3.1 has the hypothesis, the terms in $p$ and the attacks of the full version of 15 October 2018 and of the paper of CCS 2018, and other terms in $q$ and in the hash; section 12.1 has those of 2021. Theorem 5.2 of Bellare and Tackmann states the attack for keys that two blocks determine, which excludes a key of 256 bits with a block of 128; the attack of their section 1 compares whole ciphertexts. The levels at which the terms reach 1, what the random IVs of section 12.1 give, and the attacks known here on AES-256-GCM with random IVs are statements of this document.
