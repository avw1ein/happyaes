# Summary of the analysis {#ch:summary}

## Summary of the attacks: work, data and memory {#sec:an-12}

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

### Beside AES-256-GCM: work, data and memory {#sec:an-12-1}

AES-256-GCM ([SP 800-38D](#ref-sp-800-38d)) is the standard construction that @part:program and @ch:threat-model name for whoever needs a reviewed one. This section puts the attacks on it beside those on this format, each with its work, its data and its memory: first where this format asks more of an attacker, then where the two stand level, then where AES-256-GCM gives more, and last the bounds for many keys. What is said of GCM is checked against the text of SP 800-38D, of [Len, Grubbs and Ristenpart](#ref-len-2021), of sections 5.2 and 5.3 of [Kaplan et al.](#ref-kaplan-2016-period), and of the theorems of [Bellare and Tackmann](#ref-bellare-tackmann-2016) and of [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018) that are named; what is derived for this section is in @sec:an-15-3.

**AES-256-GCM as a file format.** One key $K$ of 256 bits encrypts every file, as one key file does here. With $E_K$ for AES-256 under $K$, a file has:

- an IV of 96 bits, drawn at random and written in the file;
- the blocks $c_i = m_i\oplus E_K(\mathrm{IV}\,\|\,i+2)$, with the number as 32 bits: counter mode, without padding;
- a tag of 128 bits, $E_K(\mathrm{IV}\,\|\,1)\oplus\mathrm{GHASH}_H(c)$, where GHASH is a polynomial in the hash subkey $H = E_K(0^{128})$ whose coefficients are the blocks of the ciphertext and a block with its length.

The standard limits a file to $2^{39}-256$ bits, $2^{32}-2$ blocks, just under 64 GiB (its section 5.2.1.1), and a key with random IVs to $2^{32}$ files, so that an IV comes twice with a probability of at most $2^{-32}$ (its sections 8 and 8.3). Three differences decide the rows below:

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| Keys | one AES key for all files | an AES key, a tweak key and a MAC key for every file, from $K$ and the salt (@sec:an-1) |
| Inputs of AES | the IV and the number of the block: known to everyone | $y_i$: uniform and secret (@sec:an-3) |
| Tag | 128 bits: a polynomial in $H$, which comes from the AES key and serves every file | 256 bits: HMAC-SHA-256 under the MAC key of the file |

**Where this format asks more of an attacker.**

| Attack | On | Work | Data | Memory |
|---|---|---|---|---|
| An IV or a salt drawn twice | AES-256-GCM | negligible: the XOR of the two ciphertexts is the XOR of the two plaintexts, and the two files are likely to give $H$, with which a valid tag is computed for any ciphertext under that IV (SP 800-38D, appendix A) | **two files of one key with the same 96-bit IV: a probability of $2^{-33}$ for $2^{32}$ files, an even chance near $2^{48}$ files** | negligible |
| | HappyAES | $2^{256}$; $2^{128}$ Grover iterations: AES-256 under one key (@sec:an-7-4) | two files of one key file with the same 128-bit salt: a probability of $2^{-65}$ for $2^{32}$ files, an even chance near $2^{64}$ files | negligible |
| Count of equal blocks: it tells files from random data and gives no key | AES-256-GCM | a sort | **about $2^{64}$ known blocks under one key, in all its files together** | the blocks, 256 EiB |
| | HappyAES | a sort | a few times $2^{64}$ known blocks in one file; the blocks of two files do not add up (@sec:an-7-5) | the values, 256 EiB and more |
| A forged file, made by changing a file | AES-256-GCM | about $2^{128}/n$ tries with a file of $n$ blocks, $2^{96}$ with the longest: a try is accepted with a probability of about $n/2^{128}$, and an accepted try leaks information about $H$ and raises the probability of the next (SP 800-38D, appendix B) | one file of the key; every try is judged by the key holder's program | negligible |
| | HappyAES | $2^{256}$ tries, whatever the length of the file; an accepted try shows nothing of a key (@sec:an-6) | every try is judged by the key holder's program | none |
| One file that $k$ keys accept | AES-256-GCM | about $k^2$ operations: for $2^{16}$ keys under thirty minutes on a desktop computer ([Len, Grubbs and Ristenpart](#ref-len-2021)) | none: the file is computed from the $k$ keys | about $k$ blocks, 1 MiB for $2^{16}$ keys |
| | HappyAES | for two keys a collision of SHA-256: about $2^{128}$ by the birthday bound of an output of 256 bits | none | not worked out here |
| Superposition queries (Q2) | AES-256-GCM | Simon's algorithm | **$O(n)$ queries, $n = 128$, with an empty message and associated data in superposition, each under a random IV of its own**; they give $H$ and with it forgeries ([Kaplan et al.](#ref-kaplan-2016-period)) | the qubits of the circuit |
| | HappyAES | no attack of this kind is known here ([@sec:an-7-6; @sec:an-7-7]) | a query meets a fresh salt and so fresh keys; the tag is HMAC-SHA-256 under the MAC key of one file, and telling HMAC from a random function takes about $2^{85}$ quantum queries under one key (@sec:an-6) | — |

- **An IV or a salt drawn twice.** Both formats draw the value at random, and neither can rule out a repeat. The rows differ in its probability, by the 32 bits that a salt is longer than an IV, and in what a repeat gives. In AES-256-GCM it gives the XOR of two plaintexts and, likely, the key of the tags. Here it leaves the blocks concerned to AES-256 under one key and two tags to HMAC-SHA-256 under one key: no plaintext and no key at less than $2^{256}$ work.
- **Blocks add up under one key, and not across keys.** Under one AES key no two pads $E_K(\mathrm{IV}\,\|\,i)$ are equal, and among $\sigma$ uniform blocks about $\sigma^2/2^{129}$ equal pairs are expected, so the count has an advantage of about $\sigma^2/2^{129}$ for $\sigma$ known blocks in all files of the key, and of 0.39 at $2^{64}$ blocks; SP 800-38D names $2^{64}$ blocks as a reasonable limit for a key (its appendix B). Here the count is made file by file (@sec:an-7-5). For $q$ files of $n$ blocks each the advantages are about $(qn)^2/2^{129}$ and $q\,n^2/2^{129}$: for $2^{32}$ files of 16 MiB, $2^{20}$ blocks each, $2^{-25}$ and $2^{-57}$.
- **One file for many keys.** The tag of GCM is linear in the blocks of the ciphertext, so a ciphertext with the same valid tag under $k$ keys is the solution of $k$ linear equations. Its use is against a key that comes from a list, such as a phrase, when the key holder shows whether a submitted file was accepted: one submitted file tests $k$ entries of the list, and a key among $m\cdot k$ is found in roughly $m + \log k$ submitted files ([Len, Grubbs and Ristenpart](#ref-len-2021)). In this format a file that two keys $K\ne K'$ accept gives a collision of SHA-256. The two MAC keys are $\mathrm{H}_K$ and $\mathrm{H}_{K'}$ at one message, and the two tags are HMAC-SHA-256 under the two MAC keys at one message. HMAC puts a key of 32 bytes, XORed with a fixed pad, at the head of the first block of its inner hash and of its outer hash (`src/sha256.cpp`). If the MAC keys are equal, the outer hashes under $K$ and $K'$ have different first blocks and the same value; if they differ, the outer hashes of the tag do. Short of such a collision a submitted file tests one key, and one phrase: two phrases that give one $K$ with the salt of the file are a collision of the 256-bit output of Argon2. This is no help to an attacker who has a file of the key holder: with it a guess is tested without the key holder, in both formats (@sec:an-4).
- **Known pairs of AES.** Every known block of plaintext of a GCM file is a known pair of AES-256, the input $\mathrm{IV}\,\|\,i$ and the output $m\oplus c$, and all files of a key give pairs under that key. A file of this format gives none (@sec:an-7-1). No published attack on AES-256 turns known pairs at inputs that the attacker does not choose into less work than the key search (@sec:an-11-2), so this difference changes what an attacker has and no figure of the tables. In both formats AES runs in the forward direction only.
- **Superposition queries** are the model Q2, which no stored file offers (@sec:an-2).

**Where the two stand level.**

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| Key search: work | $2^{256}$ guesses; $2^{128}$ Grover iterations | the same (@sec:an-4) |
| Key search: data and memory | one file with a few known blocks; the round keys | one file; a few hundred bytes |
| One file with known plaintext, told from random data | an advantage of about $n^2/2^{129}$ for $n$ blocks, because no two pads are equal: $2^{-65}$ for the longest file, $2^{32}$ blocks | an advantage of about $n^2/2^{129}$, because equal values come at twice the rate of uniform strings: $2^{-65}$ for a file of $2^{32}$ blocks (@sec:an-7-5) |
| A file with a wrong tag | the output is FAIL and no plaintext (SP 800-38D, section 7.2) | error 13 before anything is decrypted (@sec:an-9) |
| A key from a phrase | the phrase and the function that makes a key of it set the level; both are outside the mode | the phrase and Argon2 set the level (@sec:an-10) |

**Where AES-256-GCM gives more.**

| | AES-256-GCM | HappyAES 1.0.0 |
|---|---|---|
| What the argument assumes | one thing: AES-256 under one key cannot be told from a random permutation at inputs that the attacker knows | two things, both standard: HMAC-SHA-256 as a PRF, which is what the expansion of HKDF assumes ([RFC 5869](#ref-rfc-5869)) and what the proofs of @sec:an-6 derive from its compression function; and AES-256 at random inputs that nobody chooses, which follows from the assumption of AES-256-GCM and asks less of AES (@sec:an-3-1). What this format adds is HMAC-SHA-256: an attack on it as a PRF is an attack on the confidentiality of this format and not on that of AES-256-GCM |
| Work at which the terms of the primitives in the bound reach 1, for $2^{32}$ files, if the key search is the best attack on each primitive | about $2^{256}$: AES is replaced once, under its one key | about $2^{222}$: a replacement for every file (@sec:an-3-1). That is what the method of the proof gives, and no attack at that level is known. The factor of the number of files counts a search for one of many keys at once, and in this format a guess of a key is tested on one file at a time, so the count of @sec:an-4 has $2^{256}$. @Sec:an-3-2 proves $2^{256}$ with no factor of the number of files, in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, against an attacker without a quantum computer. With AES-256 alone as an ideal cipher it proves a bound without that factor from HMAC-SHA-256 as a PRF for many keys at once, an assumption beyond the two of the row above, which [Backendal, Bellare, Günther and Scarlata](#ref-backendal-2023) reduce, with no factor of the number of keys, to assumptions on the compression function of SHA-256 for many keys at once; no bound on those is known here. If the key search is the best attack on HMAC-SHA-256 under many keys as well, the bound from HMAC-SHA-256 as a PRF reaches 1 at about $2^{254.4}$. @Sec:an-3-3 proves the $2^{256}$ for $2^{32}$ files of any number of key files |
| Review | a recommendation of NIST, with requirements for implementations that are validated (SP 800-38D, section 9), and proofs in the literature ([McGrew and Viega](#ref-mcgrew-viega-2004); [Iwata, Ohashi and Minematsu](#ref-iwata-2012)), known here by their bibliographic records | nobody else has checked the argument (@sec:an-13) |

The tables hold figures of attacks only. This format encrypts 140 MB/s on one core and 266 MB/s with the threads that compute the tweaks ahead (@sec:an-14); no speed of AES-256-GCM is measured here.

**AES-256-GCM with a key for every file.** A format can derive the AES key of a file from $K$ and a random salt, as this format derives its keys, and run GCM under that key. That is not the mode of SP 800-38D alone, and what follows is derived here from the rows above. Four of them change:

- the blocks of two files do not add up;
- an IV comes twice under one key only in two files with the same salt;
- a superposition query meets a fresh $H$;
- an argument of the kind of @sec:an-3-1 has a replacement for every file, and so the factor of the number of files, and it rests on the function that derives the keys as a PRF, as this format rests on HMAC-SHA-256. Of the bounds for many keys with an ideal cipher (below), that of Bellare and Tackmann keeps the factor, and that of Hoang, Tessaro and Thiruvengadam has in its place the number of keys that share a nonce, plus 128, up to $2^{126}$ evaluations of AES; how the function that derives the keys enters them is not worked out here.

The others stay as they are: what an IV used twice under one key gives, the tag of 128 bits with its probability of $n/2^{128}$ for a try, one file for many keys, and the known pairs of AES.

**Many keys, in a model with an ideal cipher.** The rows above are for one key. [Bellare and Tackmann](#ref-bellare-tackmann-2016) and [Hoang, Tessaro and Thiruvengadam](#ref-hoang-2018) bound GCM for $u$ users with a uniform key each, against an attacker who makes $p$ evaluations of the block cipher, which they take for an ideal cipher; GCM has nothing in the place of HMAC-SHA-256. @Sec:an-3-3 bounds this format for $u$ key files, with $q_e$ evaluations of AES-256 as an ideal cipher and $q_h$ of HMAC-SHA-256 as a keyed random function. For AES-256, with a key of 256 bits and a block of 128:

| | AES-256-GCM: Bellare and Tackmann, Theorem 6.2 | AES-256-GCM: Hoang, Tessaro and Thiruvengadam, Theorem 3.1 | HappyAES 1.0.0: @sec:an-3-3 |
|---|---|---|---|
| Taken for ideal | AES-256 | AES-256 | AES-256 and HMAC-SHA-256 |
| Nonces | chosen by the attacker, each once for a user | chosen by the attacker, with at most $d$ users encrypting under one nonce | a salt and an IV that `seal` draws for every file |
| The terms of the evaluations | $u\,p/2^{256}$ | $(d+128)\,p/2^{256}$, and $2pq/2^{384}$ for $q$ messages encrypted and checked | $\big(\nu(q_K+q_{mac})+\beta q_e\big)/2^{256}$, with $\nu$ at most $u$ and about 1.5 for $2^{64}$ files in all, and $\beta$ at most $1+\sigma(\sigma+7)/\big(2\,(2^{128}-1)\big)$ |
| Proven for | any $p$ | $p\le 2^{126}$, a hypothesis of the theorem | any $q_h$ and $q_e$ |
| Where those terms reach 1 | at $2^{256}/u$ evaluations: $2^{224}$ for $2^{32}$ users | not within $p\le 2^{126}$: there they are at most about $(d+128)/2^{130}$ | at about $2^{256}/\nu$ evaluations, for any number of key files: $2^{255.4}$ for $2^{64}$ files in all, at least $2^{250.9}$ below $2^{128}$ |
| An attack that reaches the terms | every user encrypts one message under one nonce, and one evaluation tests a guess against all $u$ keys: about $2^{256}/u$ evaluations find one key (their @sec:an-1) | the same attack on the $d$ users of one nonce reaches $d\,p/2^{256}$ (their @sec:an-3-2); they name none for $128\,p/2^{256}$, which comes from their bound of 128 on the number of blocks with one value | the key search of @sec:an-4, on one key file at a time; none known here gains $\nu$, since a guess at a salt of several key files needs a test for each of them (@sec:an-3-3) |
| The terms of the blocks | for every user, about the square of the blocks that it encrypts and checks, over $2^{129}$ | $\big(\sigma(2B+195) + 192\,qB\big)/2^{128}$, for $\sigma$ blocks in all, at most $B$ encrypted under one key and $q$ messages encrypted and checked; an attack reaches about $\sigma B/2^{131}$ (their @sec:an-3-2) | $\sigma(n-1)/2^{128}$: every file has keys of its own, so in the place of $B$ stand the $n$ blocks of a file |

- **For one key the level is the same.** With $u = 1$ the term of Bellare and Tackmann is $p/2^{256}$, and @sec:an-3-2 has $(q_K+q_{mac}+\beta q_e)/2^{256}$, with $\beta$ at most about 1: both reach 1 at about $2^{256}$, the level of the key search.
- **For many keys the proofs differ more than the formats.** The factor $u$ of Bellare and Tackmann is reached by an attack where the users encrypt under one nonce, which their attacker can arrange; the random IVs of the file format of this section do not give it. Hoang, Tessaro and Thiruvengadam have in its place $d$, the number of users of one nonce, which is small where the attacker does not choose the nonces (their @sec:an-6), and their theorem holds up to $2^{126}$ evaluations. @Sec:an-3-3 has neither limit, in a model that takes HMAC-SHA-256 for a keyed random function as well. In the place of $u$ or $d$ it has $\nu$, the counterpart of $d$ for salts that `seal` draws: a bound on the expected largest number of key files that make files with one salt, about 1.5 for $2^{64}$ files in all and at most 34.04 below $2^{128}$, which no attack known here gains (@sec:an-3-3). Against AES-256-GCM with random IVs and many keys, the attacks known here gain over the key search no more than the number of keys that share an IV.
- **The blocks.** Hoang, Tessaro and Thiruvengadam show that the term of the blocks falls as a key encrypts fewer blocks, and that an attack reaches it: in their words, "re-keying only improves multi-user security". This format makes the keys of every file anew, so its $B$ is one file.

**Taken together.**

- **The level is the same.** The cheapest attack on both is the search for the key: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file.
- **Below that level both are limited by data, and this format puts the data further away.** A repeated salt has a probability of $2^{-65}$ where a repeated IV has $2^{-33}$, for $2^{32}$ files, and it gives AES-256 under one key where a repeated IV gives the XOR of two plaintexts and forgeries. The $2^{64}$ blocks of the count have to be in one file, where under one GCM key the files add up. A forged file takes $2^{256}$ tries, where a changed GCM file of $n$ blocks takes about $2^{128}/n$. A file is accepted under one key, short of a collision of SHA-256.
- **The price is review, a second assumption and, from the assumptions, a proof of a lower level.** AES-256-GCM rests on AES-256 alone, and it is a standard whose proofs are published. This format rests on AES-256, of which it asks less than AES-256-GCM does, and on HMAC-SHA-256 as a PRF. Both are standard assumptions, and the argument is that of this book. The bound of @sec:an-3-1 proves about $2^{222}$ for $2^{32}$ files, where the count of @sec:an-4, and every attack known here, has $2^{256}$. @Sec:an-3-2 proves the $2^{256}$ in a model that takes both primitives for ideal ones.
- **Many keys.** @Sec:an-3-3 proves about $2^{256}/\nu$, $2^{255.4}$ for $2^{64}$ files in all, with no factor of the number of key files, in a model that takes both primitives for ideal ones. The bounds for many keys of AES-256-GCM take AES-256 alone for an ideal cipher; they have a factor of the number of keys, which an attack reaches when the users share a nonce, or they hold up to $2^{126}$ evaluations.

## What is not covered {#sec:an-13}

- **No review, and proofs from two assumptions or from a model only.** @Sec:an-3-1 reduces the confidentiality and the integrity of a file, with a key file, to the PRF assumption and the assumption on AES-256, with a term of about $n^2/2^{128}$ for a file of $n$ blocks. It does not say what an attack on either assumption costs: those figures are cost models and heuristic arguments. It loses a factor of the number of keys, so it proves a lower level than the count of @sec:an-4 gives (@sec:an-3-1). @Sec:an-3-2 proves the level of that count in a model that takes HMAC-SHA-256 for a keyed random function and AES-256 for an ideal cipher, which the functions themselves are not, against an attacker without a quantum computer, and @sec:an-3-3 proves about the same in that model for many key files, $2^{255.4}$ for $2^{64}$ files in all, with no factor of their number. Nobody else has checked these derivations. A phrase and superposition queries are outside all three, and more than one key file is outside [@sec:an-3-1; @sec:an-3-2]. A standard construction such as AES-256-GCM gives a reviewed level; @sec:an-12-1 puts the two side by side.
- **The PRF assumption.** The scheme rests on HMAC-SHA-256 under a 32-byte key being a pseudorandom function. @Sec:an-6 lists what is known against it.
- **AES-256.** The scheme rests on AES-256 under a uniform key being a permutation that cannot be told from a random one by its values at random inputs. @Sec:an-11 says what is published about AES-256, cited from memory; this book adds no cryptanalysis of AES-256 to it.
- **A file of about $2^{64}$ blocks or more, or many large files.** With a few times $2^{64}$ known blocks of one file, 256 EiB and more, a count of equal values tells the file from random data, and so it does with a few times $2^{96}$ known files of 1 MiB; the bounds of [@sec:an-3-1; @sec:an-3-2; @sec:an-3-3] say nothing there (@sec:an-7-5). A file is read into memory as a whole, so no file comes near it, and no realistic use comes near so many files.
- **Other implementations.** The format enforces a fresh salt and IV; a fault in another implementation of the format that reused them would leave the blocks to AES-256 without the tweak (@sec:an-7-3).
- **Superposition queries.** The Q2 security of the scheme rests on never reusing an instance, not on a proven property of AES (@sec:an-7-7).
- **Side channels of the hardware.** The constant-time tests cover branches, memory addresses and timing differences that they can resolve, with the compilers and on the machines that run them. They do not cover power or electromagnetic measurements (@sec:an-6) or effects below the noise.
- **A host that reads memory.** Root, a debugger with the rights for it and hibernation can read what the program holds (@sec:an-9).
- **The phrase.** In phrase mode the limit is the entropy of the phrase and the person who chooses it (@sec:an-10). The quantum cost of a reversible Argon2 is not costed here.
- **Quantum memory.** Where an attack would need a quantum memory addressed by a quantum state, its cost is not stated (@sec:an-2-1).
- **More than about $2^{64}$ files under one key file.** Beyond that a repeated salt is to be expected (@sec:an-7-4), and the bound of @sec:an-3-1 says nothing. [@Sec:an-3-2; @sec:an-3-3] have no term of the salts, and their bounds reach 1 there only at the birthday bound of the blocks: about $2^{96}$ files of 1 MiB. No realistic use comes near it.

## Where the figures come from {#sec:an-14}

**Derived.** The levels $2^{256}$ and $2^{128}$, $2^{384}$ and $2^{192}$ for the AES key alone, the data figures $2^{64}$ and $2^{128}$ blocks, $2^{128}$ tags, the probabilities of a repeated salt and of equal tags, the rate $2^{-127}$ of equal values within a file and the advantages of their count, the numbers in the bounds of [@sec:an-3-1; @sec:an-3-2; @sec:an-3-3], the values of the factor $\nu$ of @sec:an-3-3 and the numbers of files at which the terms reach 1, and the 9 compressions of a guess follow from the sizes of the format and the code, by the arguments of the sections named. The figures for the attacks on HMAC and on AES are those of the papers cited, with $l = n = 256$ for HMAC-SHA-256, and so is the limit of about $2^{126}$ evaluations of the compression function on the model of @sec:an-3-2. The figures on equal values within a file are checked by `tools/equal_values.py`. The figures of [@sec:an-3-1; to @sec:an-3-3] are checked by `tools/bound_figures.py`, and the derivations of [@sec:an-3-2; @sec:an-3-3] are run at toy sizes by `tools/toy_format.py` (@sec:an-15-3). The figures of @sec:an-12-1 for AES-256-GCM are those of [SP 800-38D](#ref-sp-800-38d) and of the papers named there; the probability of a repeated IV, the advantages of the count of equal blocks under one key, the collision behind a file that two keys accept, the rows for a key for every file and the levels at which the terms of the bounds for many keys reach 1 are derived for that section (@sec:an-15-3).

**Counted from the code.** The compressions of SHA-256 and the AES calls of a file follow from `src/keys.cpp`, `src/happyaes_cipher.cpp`, `src/container.cpp` and `src/sha256.cpp`. A file of $n$ blocks takes, to encrypt or to decrypt, $n$ AES-256 encryptions or decryptions with one key expansion, and

$$15 + 2\lceil n/2\rceil + \lceil (49 + 16n)/64\rceil$$

compressions of SHA-256: 10 for the keys, 2 for the key pads of the tweak key, 2 for each pair of blocks, and for the tag 2 for its key pads, one for the outer hash and $\lceil (49 + 16n)/64\rceil$ for header and ciphertext. That is 19 for the smallest file and 29 for the 10 blocks of `test/format-1.0.0/hello.bin`.

**Tested.** The statements marked **(tested)** are checked by the tests of the suite, built and run locally with `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` on Linux x86-64, with the preset `arm64` for Linux arm64, cross-built and run under QEMU user mode or built on an arm64 machine, and with the preset `s390x` for the byte order of the format on a big-endian CPU (`tools/check_local.sh` runs all of them). The workflow `build.yml` runs them natively on GitHub's Linux, macOS and Windows runners for x86-64 and arm64 on every push of code to a branch, and the release workflow runs them again on the release binaries: static Linux binaries on `ubuntu-24.04` and `ubuntu-24.04-arm`, the universal macOS binary on `macos-26` (and its files on `macos-15-intel`), Windows binaries built with MSVC on `windows-2025-vs2026` and `windows-11-arm`. A test fails when its statement does not hold. @part:verification describes the tests.

| Check | Test |
|---|---|
| SHA-256 against FIPS 180-4 (the empty message, "abc", two blocks, one million times "a"); HMAC-SHA-256 against RFC 4231, test cases 2 and 6 | `primitives` |
| AES-256, both implementations, against FIPS 197 (C.3) and SP 800-38A (F.1.5); the S-box circuits on all 256 bytes; the portable code against the instructions of the CPU on random keys and blocks; decryption inverts encryption | `primitives` |
| The keys of the format, one block through AES, the tweaks of blocks 0 and 1 and of blocks 258 and 259, and three blocks in CBC, with fixed key bytes and salt, against stored answers | `primitives`; the answers come from an implementation that shares no code with the program (Python's `hmac` and `hashlib` and the AES of the `cryptography` library), which is not in the repository |
| A phrase gives the keys of a key file whose bytes are the output of Argon2 | `primitives` |
| BLAKE2b, Argon2i and Argon2id against RFC 9106 and the reference implementation; CRC-32 | `primitives` |
| Equal blocks, tweaks, key bits, diffusion (@sec:an-8); a fresh salt, IV and first block for every container | `primitives` |
| Containers cut short, with a changed byte, another magic, another key, KDF bytes that encryption does not write | `primitives`, `e2e`: error 13 |
| The files of `test/format-1.0.0/`: binary with the key file, e-mail form with an ASCII phrase, with a phrase outside ASCII, and with a phrase through Argon2id | `e2e`: they decrypt |
| The residue scan (@sec:an-9) | `e2e` |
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

The timing test (`ct_timing`, @sec:an-9) on GitHub's runners comes from the workflow `constant-time.yml` for program 1.2.0 (commit 50c3734), at scale 10: the largest $|t|$ of a class other than the control is 3.31 (`macos-26`, four blocks in CBC), and at most 2.52 on `macos-15-intel`, `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2025-vs2026` and `windows-11-arm`, against the limit of 10; the early-exit compare of the control gives $|t|$ from 367 to 76575. @Sec:te-7 has the figure of each runner.
