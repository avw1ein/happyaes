# The scheme and its attackers {#ch:attackers}

[]{#sec:an-lead}HappyAES writes and reads one file format, HappyAES 1.0.0: one AES-256 layer on a 128-bit block in CBC mode, with a secret tweak for every block (the XEX construction), a random salt and IV for every file, and keys, tweaks and tag from HMAC-SHA-256 under a 256-bit key $K$; a phrase gives $K$ through Argon2. This document says what the format gives an attacker, what each attack on it costs, and why the hash function of the format is SHA-256 (@sec:an-5). Everything refers to the code in `src/`: the cipher is `src/happyaes_cipher.cpp`, the derivation of the keys `src/keys.cpp`, the container `src/container.cpp` and SHA-256 with HMAC `src/sha256.cpp`. Items marked **(tested)** are checked by a test of the suite (@sec:an-14). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of @sec:an-2. **An attack is costed in three things, work, data and memory, and only the first of them is a number of operations** (@sec:an-2-1). @Sec:an-3-1 reduces the confidentiality and the integrity of a file to two assumptions, one on HMAC-SHA-256 and one on AES-256, and to the birthday bound of the 128-bit block within one file. @Sec:an-3-2 bounds them in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher: there they hold up to about $2^{256}$ evaluations of the two, with no factor of the number of files, against an attacker without a quantum computer, where an evaluation of AES-256 counts in full only beside a search for the tweak keys; @sec:an-3-3 shows about the same for many key files, with no factor of their number: $2^{255.4}$ for $2^{64}$ files in all. Claims about the cost of an attack are heuristic arguments about a construction that nobody else has reviewed.


## The scheme {#sec:an-1}

$K$ is 256 bits: the four keys of 16 hexadecimal digits of a key file, or 32 bytes of the output of Argon2 for a phrase (@sec:an-10). With $\mathrm{H}_X$ for HMAC-SHA-256 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$ and the 16-byte salt from the header of the file, the keys of a file are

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

32 bytes. Salt and IV are drawn from the system random generator inside the sealing routine (`seal`) on every encryption. No interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero salt or IV. The padding adds 1 to 16 bytes (@sec:an-9), so a message of $b$ bytes gives a file of $40 + 16(\lfloor b/16\rfloor + 1) + 32$ bytes, and the smallest file has 88.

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

## Attacker models {#sec:an-2}

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if such an oracle existed.

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole test in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$. Two further terms are used: an **instance** is one permutation $E_i$, AES under the key of a file between the two XORs of one tweak; the **deployed scheme** is the file format, with the tweak and a fresh salt and IV for every encryption.

### What an attack costs: work, data and memory {#sec:an-2-1}

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this book gives all three for every attack (the table of @sec:an-12 has them side by side).

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of AES or of SHA-256 that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the structural attacks, texts of one instance or of one AES key. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | **nothing**: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table of a cipher | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess of $K$ is tested on the tag of one file: 9 compressions of SHA-256 for the smallest file (@sec:an-5-6) and a few hundred bytes of memory. For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For this scheme it is $2^{256}$ guesses, or $2^{128}$ Grover iterations (@sec:an-4).

**Every other attack in this book is limited by data.** Differential and linear cryptanalysis, slide attacks, period finding and the collision attacks on HMAC compare many texts of one instance, of one AES key or of one MAC key. The format gives an instance one block, an AES key one file and a MAC key one tag ([@sec:an-3; @sec:an-6; @sec:an-7]). In the deployed scheme the data of these attacks is not costly. **It does not exist, and no amount of work makes it.**

**Data comes at the speed of the key holder's machine.** A year has $2^{24.9}$ seconds. The program encrypts 266 MB/s with the threads that compute the tweaks ahead, on a machine with five cores or more (@sec:an-14), which is about $16.6$ million blocks of 16 bytes a second, or about $2^{48.9}$ blocks in a year:

| What is made | Rate | Whose machine |
|---|---|---|
| guesses of $K$ | 9 SHA-256 compressions each | the attacker's, and he may have any number of them |
| blocks of a file | about $2^{48.9}$ a year on one machine | the key holder's, and it is the only one |
| $2^{64}$ blocks of one file, 256 EiB, the birthday bound of a 128-bit block, from where on a count of equal values tells a file from random data (@sec:an-7-5) | about $2^{15.1}$ years of one machine, some 35 000 years | the key holder's |
| $2^{128}$ blocks of one file, $2^{132}$ bytes, what a linear distinguisher on AES-256 with one mask needs (@sec:an-7-3) | about $2^{79.1}$ years of one machine | the key holder's |

The attacker multiplies the first row by the machines he has, and nobody multiplies the others. A file is read into memory as a whole (@sec:an-9), so a file of one key holder holds what that machine's RAM holds, many orders of magnitude below $2^{64}$ blocks.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on what must be equal. Every text is held until the count is done, so the memory of such an attack is its data. A collision search among $2^{64}$ blocks holds 256 EiB; among $2^{128}$ tags of 32 bytes, $2^{133}$ bytes.

**Where data has decided.**

- *A block of 64 bits.* In the usual modes equal blocks appear after about $2^{32}$ blocks under one key, 32 GiB, whatever the length of the key. That much data can be had, and there it is the data that sets the limit of the cipher (the Sweet32 attack, [Bhargavan and Leurent](#ref-bhargavan-leurent-2016)). The block of AES has 128 bits, and the same limit lies at $2^{64}$ blocks (@sec:an-7-5).
- *AES-256.* The biclique attack takes $2^{254.4}$ computations, less than a factor of four below the key search, and $2^{40}$ chosen texts under one key, where the search needs a few known blocks ([Bogdanov, Khovratovich and Rechberger](#ref-bogdanov-2011); @sec:an-11-2). The related-key attack takes $2^{99.5}$ time and as many texts under four keys in a known relation ([Biryukov and Khovratovich](#ref-biryukov-khovratovich-2009); @sec:an-11-5): there the data is what decides, because no key holder encrypts under keys that an attacker relates. In this format no input or output of AES is ever visible and the AES keys are independent outputs of a PRF, so none of these attacks has its data ([@sec:an-7-1; @sec:an-11-3]).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another.
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers, and to about $n$ for the period-finding attacks (@sec:an-7-6). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals and conclude that cheap QRAM that scales is unlikely with the proposals that exist, though not proven impossible; [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation. Both are known here from their abstracts.
- *In this book.* No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one file and no memory to speak of.

**How this book counts.** Every attack is listed with its work, its data and its memory. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. A data figure says which attacks the format excludes, and what would be left to an attacker if a tweak were ever used twice (@sec:an-7-4). The data figures are those of the cheapest attacks known here. They are not lower bounds.
