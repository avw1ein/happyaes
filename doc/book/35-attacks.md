# Attacks {#ch:attacks}

## Attacks on HMAC-SHA-256 {#sec:an-6}

A guess of $K$ is tested on the tag (@sec:an-4), and every key and every tweak of a file is an output of HMAC-SHA-256. This section says what the scheme gives an attacker of HMAC-SHA-256 to work with, which attacks on it are published, and what each of them needs. The generic results are those of the papers named, for HMAC with a hash function whose chaining state has $l$ bits and whose output has $n$ bits; for SHA-256, $l = n = 256$.

**What an attacker has.** HMAC-SHA-256 runs under three keys, each of 32 bytes, less than the block of 64 bytes of SHA-256, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | four for a file: the AES key, the tweak key, the MAC key and the mask of the length byte | $\lceil n/2\rceil$ for a file of $n$ blocks | one for a file |
| Input | a label and the salt: 34 or 36 bytes | a label and a block-pair index: 28 bytes | header and ciphertext: 56 bytes or more |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the label is fixed and the index is the number of a pair of blocks | nobody: at offset 8 it holds the random salt and IV, 256 bits, and then ciphertext |
| Output | never visible: three outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: the tweaks stay on both sides of AES (@sec:an-7-1) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt enters the tweak key | one, because the salt enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and IV are drawn inside the sealing routine, and every ciphertext block is $x_i\oplus F(y_i)$ at a point $y_i$ that he does not know (@sec:an-3).

**Generic attacks.** These hold for HMAC with any hash function of the same construction.

| Attack | Work | Data | Memory | Gives |
|---|---|---|---|---|
| Key search (@sec:an-4) | $2^{256}$ guesses; $2^{128}$ Grover iterations | one file | a few hundred bytes | the key |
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
- **Under $K$ and the tweak key.** All of these attacks work from tags. Under $K$ and under the tweak key no output is visible, so they have nothing to work from (@sec:an-7-1).
- **Related keys.** The keys have 32 bytes and the block of SHA-256 has 64, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{128}$ iterations (@sec:an-4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. The MAC key is an output of HMAC under $K$, so finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents (@sec:an-3).

**SHA-256 itself.** [SHA-256](#ref-fips-180-4) has 64 steps. The published attacks on the hash function reach:

| Attack | Steps of 64 | Work, data and memory |
|---|---|---|
| Collision | 31 in practice ([Li, Liu, Wang, Dong and Sun](#ref-li-2024-31), ASIACRYPT 2024; before it [Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024, with $2^{49.8}$ time and $2^{48}$ memory) | no key and no oracle: a collision of the unkeyed function |
| Semi-free-start collision, with an initial value of the attacker's choice | 39 in practice ([Li, Liu and Wang](#ref-li-liu-wang-2024)) | the same |
| Collision with a quantum computer | 38 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) | the same |
| Preimage | 45, at $2^{255.5}$; 52 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) | the same |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)), and a collision of reduced SHA-256 needs no key. No attack on HMAC-SHA-256 with the full hash function that costs less than the generic ones is known here.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (@sec:an-10).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The SHA-256 of this program (`src/sha256.cpp`) is checked against [RFC 4231](#ref-rfc-4231) and for branches and memory addresses that depend on a secret (@sec:an-9). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-256 that reaches the content of a file is the key search of @sec:an-4: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file and a few hundred bytes of memory. Everything published below that figure is a forgery or a distinguisher. **It needs tagged messages of about $2^{128}$ SHA-256 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

## Attacks on the single AES-256 layer and the tweak {#sec:an-7}

The published quantum results that this section uses, known here from their abstracts unless stated otherwise:

- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-linear), *Quantum differential and linear cryptanalysis*, ToSC 2016(1): differential and linear distinguishers get at most a quadratic speed-up in Q2 (about $p^{-1/2}$ queries for a differential of probability $p$); in Q1 the data cannot be amplified, so only the offline key guessing gets a Grover speed-up.
- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-period), *Breaking symmetric cryptosystems using quantum period finding*, CRYPTO 2016: [Simon's algorithm](#ref-simon-1997) in Q2 breaks CBC-MAC, PMAC, GMAC, GCM and OCB with $O(n)$ queries. The Even-Mansour break by the same method is [Kuwakado and Morii 2012](#ref-kuwakado-morii-2012), cited from memory.
- [Leander and May](#ref-leander-may-2017), *Grover meets Simon*, ASIACRYPT 2017: in Q2, whitening keys add essentially nothing, because an FX construction is broken in about the time Grover takes on the inner cipher alone.
- [Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki, Schrottenloher](#ref-bonnetain-2019-offline), *Quantum attacks without superposition queries: the offline Simon's algorithm*, ASIACRYPT 2019: Even-Mansour and FX fall in Q1 with about $2^{n/3}$ classical queries to one instance and comparable quantum time.
- [Anand, Targhi, Tabia, Unruh](#ref-anand-2016), *Post-quantum security of the CBC, CFB, OFB, CTR and XTS modes*, PQCrypto 2016: CBC needs a quantum-secure PRP, with counterexamples otherwise; XTS is not IND-qCPA from a standard-secure PRF.

### What a file shows of AES {#sec:an-7-1}

The tweak is secret and stands on both sides of AES, so **no input and no output of AES is ever visible**. Known plaintext gives, for every block,

$$x\oplus E_k(x) = m_i\oplus c_{i-1}\oplus c_i \qquad\text{for an unknown } x = y_i .$$

That is all. The consequences, each with its three costs:

- **The AES key cannot be searched on its own.** To test a guess of $k$ against one block, the attacker has to find an $x$ with $x\oplus E_k(x)$ equal to the known value, a search over about $2^{128}$ values of $x$ for every guess. One block does not even decide: for a wrong key such an $x$ exists with probability about $1 - 1/e$, as for any random function, so about 390 known blocks are needed before $2^{256}$ wrong keys are all excluded. **Work**: about $2^{256}$ guesses of $k$ times $2^{128}$ for each, $2^{384}$, far above the search for $K$; for Grover a search over the 384 bits of $k$ and $x$ together, $2^{192}$ iterations. **Data**: about 390 known blocks of one file. **Memory**: negligible. In the model of @sec:an-3-2 this count is a term of the bound: without evaluations of HMAC-SHA-256 under a tweak key, $q_e$ evaluations of AES-256 meet one of $\sigma$ blocks with probability at most $\sigma q_e/2^{383}$.
- **The tweaks stay hidden.** To learn $T_i$ the attacker would need $y_i$, which means inverting $y\mapsto E_k(y)\oplus y$ without $k$. So no output of HMAC-SHA-256 under $K$ or under the tweak key ever reaches him: he sees only what AES makes of them. Compare two simpler constructions: HMAC output XORed onto the data would give a byte of HMAC output for every known byte of plaintext, and a linear map in place of AES would let $c_i\oplus x_i = (E\oplus\mathrm{id})\,y_i$ be solved for $y_i$ and so for $T_i$. Under the PRF assumption this adds nothing; it matters only if HMAC-SHA-256 has a property that needs known outputs to be used, and none is known (@sec:an-6).
- **No known pair of $E_k$.** Every known plaintext block is a known pair of $E_i$, an instance that encrypts nothing else. The attacks on AES-256 of @sec:an-11-2 need pairs of $E_k$ itself, and a file has none.

### Why the tweak closes the door to structural attacks {#sec:an-7-2}

Differential cryptanalysis, slide attacks and the other structural attacks compare texts under the **same** permutation with a known input difference. Here block $i$ is encrypted by $E_i$ and block $j$ by $E_j$; relative to $E_k$ their inputs differ by $\Delta u\oplus T_i\oplus T_j$ and their outputs by $\Delta c\oplus T_i\oplus T_j$, where $T_i\oplus T_j$ is an unknown PRF output. The attacker therefore knows neither the input nor the output difference of AES for any two blocks, in this file or in any other file, because the salt enters the tweak key and the AES key. There is no pair to analyse. An attack that needs an input of AES to come twice cannot ask for one: within a file two blocks have the same input by chance, at the rate of random 128-bit values, and what that shows is in @sec:an-7-5. This holds in Q2 as well: a superposition query to the encryption carries a fresh salt and IV, so even such a query reaches a family $\{E_i\}$ under a fresh AES key that is never queried again.

Linear cryptanalysis is the one exception: an approximation with the same mask on both sides passes through the tweak (@sec:an-7-3), and all of these approximations together are the count of equal values of @sec:an-7-5.

This depends on the salt and the IV being fresh for every encryption, which `src/container.cpp` enforces: both are drawn inside `seal` from the system random generator, no interface accepts them from a caller, and an all-zero value or a failure of the generator stops the program with error 14. The tweak alone would not prevent a repeat across files, since a constant XOR is transparent to differences; the randomisation does.

| Attack on AES through the tweak | Work | Data | Memory |
|---|---|---|---|
| Differential, slide, integral, biclique | — | pairs or structures of texts of one instance with known differences; the format gives one text per instance and no known difference | — |
| Equal-mask linear distinguisher with one mask (@sec:an-7-3) | a count over the data | about $2^{128}$ known blocks under one AES key, that is in one file: $2^{132}$ bytes | a few counters: the data is counted as it comes |
| All equal masks together: the count of equal values of $m_i\oplus c_{i-1}\oplus c_i$ (@sec:an-7-5) | a sort of the values | a few times $2^{64}$ known blocks under one AES key, that is in one file: 256 EiB and more | the values: the data, kept |

### The cipher layer {#sec:an-7-3}

**The leak is the equal-mask correlations of AES-256.** For a mask $\alpha$, $\alpha\cdot F(y_i)$ is biased by the correlation $c_\alpha$ of $\alpha\cdot y\oplus\alpha\cdot E_k(y)$ (@sec:an-3). If AES-256 under the key of a file behaves as a random permutation, the expected square of such a correlation is about $2^{-128}$, so a typical $|c_\alpha|$ is about $2^{-64}$. To see one correlation $c$ takes about $c^{-2}$ samples: **$2^{128}$ known blocks under one AES key, and the AES key of a file encrypts that one file.** The design of AES puts every linear trail over four rounds below a correlation of $2^{-75}$ (@sec:an-11-2), so no single trail through the fourteen rounds comes near $2^{-64}$.

**All masks together take a few times $2^{64}$ blocks.** Two blocks of a file have equal values of $F$ with probability

$$\Pr\big[F(y_i) = F(y_j)\big] = \frac{1}{2^{128}}\Big(1 + \sum_{\alpha\ne 0} c_\alpha^2\Big).$$

For a random permutation the $2^{128}-1$ squares add up to 1 on average, so the probability is $2^{-127}$, twice that of two uniform strings. A count of the equal values measures that sum, and it tells a file from random data with **a few times $2^{64}$ known blocks of one file** (@sec:an-7-5). With either count the result is a distinguisher on one file, and no key.

**Without the tweak, AES-256 remains.** Should the tweak ever fail, through a repeated salt (@sec:an-7-4) or through a fault in an implementation that drops it, the blocks concerned are protected by AES-256 as it is normally used:

| | Work | Data | Memory |
|---|---|---|---|
| AES-256 in CBC without the tweak: key search | $2^{256}$; $2^{128}$ Grover iterations | a known block | the round keys |
| the same with the biclique attack | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |

Behind the tweak, $2^{256}$ is a work figure without a data figure to raise it, the same work as the search for $K$. The format therefore does not allow the tweak or the randomisation to be switched off, and the tests check that two encryptions share neither salt, IV nor first block **(tested)**.

### A tweak used twice {#sec:an-7-4}

A tweak is used twice only when two files have the same AES key and the same tweak key, which needs two files made with one key file and the same random salt of 128 bits. Among $N$ files of one key file that happens with probability about $N^2/2^{129}$: about $2^{-65}$ for $2^{32}$ files, and an even chance near $2^{64}$ files. In phrase mode the salt enters Argon2 as well, and two files share a $K$ only with the same phrase and the same salt.

If it happened, the two files would share every key and every tweak, and their IVs would differ. Blocks at equal positions would then be two texts of one instance $E_i$, with an input difference $\Delta u$ that the attacker knows with known plaintext and an output difference $\Delta c$ that he sees: a known pair of differences of AES-256 under one key. Those blocks are protected by AES-256 under one key, as in its standard use, **about $2^{256}$ work classically and $2^{128}$ Grover iterations**, with the two files as data and negligible memory. The two files also share the MAC key, so two tags under one key exist. Equal plaintext blocks at equal positions with equal chain values would show as equal ciphertext blocks. In the model of @sec:an-3-2 a salt drawn twice costs a term of $\sigma(\sigma-1)/(2^{128}-1)^2$, for equal inputs or outputs of AES between the files of one salt, $2^{-128}$ for $2^{64}$ blocks in all, and no more.

### Equal AES inputs within one file {#sec:an-7-5}

Within one file all blocks go through one AES key. Two blocks have equal inputs of AES, $y_i = y_j$, at the rate of random 128-bit values, $2^{-128}$ for a pair: **an even chance needs about $2^{64}$ blocks, 256 EiB, in one file**, and a file is read into RAM as a whole.

**What equal inputs show.** With $y_i = y_j$ the values $F(y_i)$ and $F(y_j)$ are equal, and $F(y_i) = m_i\oplus c_{i-1}\oplus c_i$ is what known plaintext shows of a block (@sec:an-7-1). Equal inputs therefore show as equal values of $m_i\oplus c_{i-1}\oplus c_i$. Two different inputs give equal values as well, when $E_k(y_i)\oplus E_k(y_j) = y_i\oplus y_j$, which for a random permutation in the place of $E_k$ has the probability $1/(2^{128}-1)$. Together two blocks have equal values with probability $2^{-127}$, twice the $2^{-128}$ of two uniform strings, and one half of the equal pairs comes from equal inputs.

**A file told from random data.** Among the $n$ blocks of a file about $n^2/2^{128}$ pairs with equal values are expected, and among $n$ uniform strings $n^2/2^{129}$. A count of the equal pairs tells the one from the other:

| Blocks of one file | Size | Equal pairs expected in a file | In uniform strings | Advantage of the count |
|---|---|---|---|---|
| $2^{64}$ | 256 EiB | 1 | 0.5 | 0.24 |
| $2^{65}$ | 512 EiB | 4 | 2 | 0.44 |
| $2^{66}$ | 1 ZiB | 16 | 8 | 0.76 |
| $2^{67}$ | 2 ZiB | 64 | 32 | 0.98 |

**Work**: a sort of the values. **Data**: a few times $2^{64}$ known blocks of one file. **Memory**: those values, 256 EiB and more. Well below $2^{64}$ blocks the advantage is about $n^2/2^{129}$: $2^{-65}$ for a file of $2^{32}$ blocks, 64 GiB. The bound of @sec:an-3-1 has the term $n(n-1)/2^{128}$ for the blocks of a file, twice that advantage. Over many files the counts add up, each within its file: $q$ files of $n$ blocks give about $q\,n^2/2^{128}$ equal pairs where uniform strings give $q\,n^2/2^{129}$, so $2^{96}$ known files of 1 MiB are told from random data as one file of $2^{64}$ blocks is, and the term of the blocks in the bounds of @sec:an-3 adds up over the files as well. The count is the equal-mask linear distinguisher of @sec:an-7-3 with all masks at once.

**What the count gives.**

- *The file.* An attacker who knows the plaintext tells the file from random data. The count gives no key.
- *The tweaks.* An equal pair has equal inputs with probability $1/2$, and then $T_i\oplus T_j = x_i\oplus x_j$: the XOR of two tweaks, which are halves of outputs of HMAC-SHA-256. Under the PRF assumption it shows nothing of another tweak or of a key, and neither tweak is used again.
- *The plaintext.* Equal values mean $m_i\oplus m_j = c_{i-1}\oplus c_i\oplus c_{j-1}\oplus c_j$. The right-hand side is visible for every pair of blocks, and it is the XOR of the two plaintext blocks with probability $2^{-127}$, where a value that says nothing is right with $2^{-128}$. Which pairs have equal values shows only to an attacker who knows both blocks. A block that stands at about $2^{64}$ places of a file, among about $2^{64}$ known blocks, is the case of the Sweet32 attack ([Bhargavan and Leurent](#ref-bhargavan-leurent-2016)): of the values that the pairs propose for it, the right one comes at twice the rate of any other, twice on average among these $2^{128}$ pairs where any other value comes once. In plain CBC a pair with $c_i = c_j$ shows itself and gives $m_i\oplus m_j = c_{i-1}\oplus c_{j-1}$ for certain.

**Equal ciphertext blocks.** Here $c_i = c_j$ comes at the rate of uniform blocks, about $2^{-128}$ for a pair, and it says $E_k(y_i)\oplus E_k(y_j) = T_i\oplus T_j$, an equation in unknown tweaks. It shows nothing of the plaintext.

### Simon-type attacks on the tweak {#sec:an-7-6}

For a fixed block index $i$, $E_i(x) = E_k(x\oplus T_i)\oplus T_i$ is an FX construction around AES-256 with the same whitening on both sides. Each known period-finding attack needs a shape and a number of queries to one instance:

- **Even-Mansour** ([Kuwakado and Morii 2012](#ref-kuwakado-morii-2012); offline version in Q1 by [Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): $E(x) = P(x\oplus k_1)\oplus k_2$ with $P$ public. Here AES is keyed. Not applicable.
- **FX, Grover meets Simon** ([Leander and May 2017](#ref-leander-may-2017)), Q2: for the right guess of the 256-bit AES key $k$, the function $x\mapsto E_i(x)\oplus E_k(x)$ has the period $T_i$, so a Grover search over $k$ with [Simon](#ref-simon-1997) inside would find $k$ in about $2^{128}$ iterations, each with about 128 superposition queries to the one instance $E_i$, and then $T_i$. **Work**: about $2^{128}$ Grover iterations. **Data**: superposition queries to one instance, about $2^{135}$ in all. **Memory**: the qubits of the circuit. That data does not exist for files: an instance encrypts one classical block, files are made by the owner's machine only, and a superposition query to the encryption would carry a fresh salt and so a fresh AES key and fresh tweaks. One query reaches a function that is never queried again, and Simon needs $O(n)$ queries to one function.
- **Offline Simon in Q1** ([Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): trades about $2^{n/3}$ classical queries to one FX instance, $2^{43}$ for $n = 128$, for a Grover search over the inner key with Simon reusing the stored queries. **Data**: $2^{43}$ texts of one instance. The format gives one.
- **Independent tweaks, not a geometric sequence.** XTS derives its tweaks as $\Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, so consecutive tweaks are related by a public linear map. Here every $T_i$ is a PRF output, so no linear relation between $T_i$ and $T_j$ exists for Simon to exploit across indices (@sec:an-9).
- **Period finding on the mode.** [Kaplan et al.](#ref-kaplan-2016-period) break CBC-MAC and GCM by constructing a function of the message that is periodic in a key-dependent value. CBC encryption with a fresh random IV per query is not such a function, and here each query also has a fresh salt.

None of the Simon-type attacks obtains a function with a hidden period from the deployed scheme. This is an argument about shapes and about data, not a proof of qPRP security of AES.

### The mode under superposition queries {#sec:an-7-7}

[Anand et al.](#ref-anand-2016) show that CBC and [XTS](#ref-ieee-1619) are not IND-qCPA secure from a standard-secure PRP alone, but CBC is from a quantum-secure PRP. The deployed scheme differs from their CBC in three ways, none of which is a proof:

1. Each block is encrypted by its own permutation $E_i$ (XEX inside CBC), so the chaining never feeds two blocks through the same permutation.
2. The salt is fresh per encryption, so every query, superposition or not, meets a fresh AES key and a fresh family $\{E_i\}$. The IND-qCPA counterexamples and the Simon attacks all query one fixed keyed function many times.
3. The IV is random.

What the Q2 security of the deployed scheme then rests on is that $E_i$ behaves as a strong pseudorandom permutation under a *single* superposition query, a smaller requirement than the quantum-secure PRP of [Anand et al.](#ref-anand-2016), and not shown for AES. The scheme's quantum security beyond Grover rests on never reusing an instance, which the file format enforces. Standard AES-GCM and CBC-based schemes are likewise not secure against superposition queries; the sensible assumption for both is that no such oracle exists.

## Equal plaintext blocks {#sec:an-8}

**Why the tweak makes chaining a second line.** With $m_i = m_j$ at different positions, the inputs of AES are $m_i\oplus c_{i-1}\oplus T_i$ and $m_j\oplus c_{j-1}\oplus T_j$, already unrelated by the tweak alone. Chaining is kept because it costs one XOR per block and makes $c_i$ depend on the whole prefix of the message, which the tweak alone does not provide.

**Tested.** The unit tests in `test/test_primitives.cpp`:

- encrypt the blocks $A, B, A$ and require blocks 0 and 2 of the ciphertext to differ in at least 34 of 128 bits;
- feed the same input to AES at block 0 and at blocks 1 and 2, and require unrelated outputs;
- require the two tweaks of a pair to differ in at least 34 of 128 bits, and the tweak pairs of indices that differ in any one of the 8 bytes of the index to differ in at least 80 of 256 bits;
- require a changed bit of the AES key or of the tweak key to change the ciphertext;
- require one changed bit or byte at the input of a block to change between 34 and 94 of the 128 output bits, in both directions;
- seal the same plaintext twice and require the two containers to share neither salt, IV nor first block.
