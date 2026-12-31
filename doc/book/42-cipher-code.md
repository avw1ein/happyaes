# The cipher and the files in the code {#ch:cipher-code}

## The cipher in detail {#sec:st-5}

The format has four parts: the keys of one container, one block through AES-256, CBC with a tweak around it, and the padding.

### Key derivation {#sec:st-5-1}

`derive_keys` in `src/keys.cpp`. K is the 32 bytes of the key file, or 32 bytes of Argon2 output for a phrase; from K on the two cases are the same. Every key is HMAC-SHA-256 under K of a label of its own and the salt, so the keys are outputs of one PRF at different inputs, and every key depends on every bit of K and on the salt:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, 2^logm KiB, t, p)<br/>output 32 bytes"]
    in -- key file --> kf["4 keys, 32 bytes, from the file"]
    sc --> K["K, 32 bytes"]
    kf --> K
    K --> ak["aeskey = HMAC(K, 'HappyAES 1.0.0 aes' + salt), 32 bytes"]
    K --> tk["tweakkey = HMAC(K, 'HappyAES 1.0.0 tweak' + salt), 32 bytes"]
    K --> ck["mackey = HMAC(K, 'HappyAES 1.0.0 mac' + salt), 32 bytes"]
    K --> lm["lenmask = first byte of HMAC(K, 'HappyAES 1.0.0 pad' + salt)"]
```

The label is the format name, a space and a word, without a terminating zero, followed by the 16 bytes of the salt. One `Hmac256` keyed with K computes the four outputs. The AES key is the whole of its HMAC output, 32 bytes, the key of AES-256. The phrase arrives here in its canonical form (@sec:st-7-1), with 20 to 1000 characters; its bytes are the Argon2 password (@sec:st-7-2). Two files never share a key, because each has a salt of its own. K, the HMAC output that is not kept and the Argon2 output are wiped before `derive_keys` returns.

### One block {#sec:st-5-2}

The block is 16 bytes, and one block goes through one AES-256 (FIPS 197, fourteen rounds) under the AES key of the file: `HappyAesCipher::encrypt_block` and `decrypt_block` call `Aes256::block`. `Aes256` works on four 16-byte words at a time (`layer`). With the portable code `block` copies the one word into the first of four, runs `layer` with the other three words zero and copies the result back; with the AES instructions it runs the one word alone (`aes_hw_encrypt1`, `aes_hw_decrypt1`). CBC encryption is sequential, so it runs one word at a time; decryption runs four (@sec:st-5-3).

```mermaid
flowchart TD
    b["16-byte AES input"] --> k0["AddRoundKey, round key 0"]
    k0 --> loop
    subgraph loop ["for round r = 1 to 14"]
        s["SubBytes (S-box circuit or AES instruction)"] --> sh["ShiftRows"]
        sh --> m{"r less than 14?"}
        m -- yes --> mc["MixColumns"]
        mc --> ark["AddRoundKey, round key r"]
        m -- no --> ark
    end
    loop --> out["16-byte AES output"]
```

`Aes256` has two implementations that give the same bytes:

- The portable code is bitsliced over 64 lanes, one for each byte of the four words: the state is eight 64-bit planes, one for each bit of a byte, and every step of a round works on all 64 bytes at once. The S-box and its inverse are circuits of AND, XOR and XNOR gates, 113 and 121 gates, those of Boyar and Peralta, written out in `src/aes_sbox_ct.h` gate for gate from the published listings. ShiftRows is a rotation within the 16 bits of a row, MixColumns a rotation of the plane by 16 bits. The key expansion (FIPS 197 section 5.2 for a key of eight words: 15 round keys, every eighth word through RotWord, SubWord and a round constant, the word four after it through SubWord) sends its bytes through the same S-box circuit, and the round key bits are stored as masks over the four words. Nothing reads memory at a key- or data-dependent address or branches on key or data, and there is no table.
- The code for the AES instructions of the CPU is in `src/aes_x86.cpp` (AES-NI, x86-64) and `src/aes_arm.cpp` (the ARMv8 Cryptography Extensions, arm64), behind `src/aes_hw.h`. It takes the round keys of FIPS 197 for encryption and those of the equivalent inverse cipher for decryption (`aes_hw_inverse_keys`).

`Aes256::setkey` chooses: the instructions where `Aes256::hardware_available()` says that the build has that code (the CMake option `HAPPYAES_HW_AES`, @sec:st-9) and that the CPU has the instructions (`cpu_has_aes` of the platform layer, @sec:st-11-2), the portable code otherwise. The choice is made when the program runs, and only the round keys of the code that runs are kept. `setkey(key, hardware)` lets a test make the choice.

The AES key is never used without the tweak: the input of AES is the plaintext block XOR the previous ciphertext block XOR the secret tweak, and its output is XORed with the tweak again before it is written (@sec:st-5-3). So no input or output of AES is ever visible in a file.

### CBC with tweak {#sec:st-5-3}

For block *i*: `C_i = AES_k(P_i XOR C_{i-1} XOR T_i) XOR T_i`, with `C_{-1}` the random IV. Decryption reverses the steps: `P_i = AES_k^-1(C_i XOR T_i) XOR T_i XOR C_{i-1}`.

The tweak `T_i` is 16 bytes and differs for every block index. `tweak_pair(j)` is HMAC-SHA-256 under the tweak key of the label `HappyAES 1.0.0 block` and *j* as 8 bytes, most significant first; its 32 bytes are `T_{2j}` (the first 16) and `T_{2j+1}` (the last 16). The tweak key depends on every bit of K and on the salt, so every block of every file is encrypted by its own instance of the cipher: its own tweak under keys that no other file has.

The tweaks depend on the tweak key and the index of the block, not on the data, so they can be computed before the blocks that use them; the chain of encryption cannot, because every block needs the one before. `cbc_encrypt` and `cbc_decrypt` take the number of threads that compute tweaks ahead, which `seal` and `unseal` get from `tweak_workers(usable_cpus(), blocks)`:

- A chunk is 512 pairs: the tweaks of 1024 blocks, 16 KiB of data. A file of fewer than 16 chunks (256 KiB) gets no threads, and neither does a process that may use one CPU; otherwise one CPU stays for the chain and the others compute tweaks, at most four: `min(4, CPUs - 1)`.
- Without threads the caller computes two pairs at a time, the tweaks of four blocks, and wipes them when the last block is done.
- With threads, the cipher makes a ring of `2 * threads + 2` slots of a chunk each in locked memory (`locked_alloc`) and starts the threads (`start_thread`). Each chunk is claimed once, by a thread or by the chain, through an atomic counter. A thread fills the slot of chunk *k* only when the chain has used chunk *k* minus the number of slots, and then marks it ready. The chain takes the chunks in order: one that nobody has claimed it computes itself, so it waits only for a chunk that a thread is computing, never for a thread that has not started. The ring therefore cannot stall, whatever number of threads the system gives, none included. A thread that waits pauses the CPU 64 times and then gives up its time slice, so a machine with fewer CPUs than threads goes on. After the last chunk the threads are joined and the ring is wiped (`locked_free`).
- The bytes of a file are the same for every number of threads; `test_primitives` checks 0 to 7 threads against a plain CBC written in the test, block by block with `tweak_pair` and `encrypt_block`.

Decryption needs only the ciphertext block before a block, so it sends four blocks at a time through one `layer`.

```mermaid
flowchart LR
    P["P_i"] --> x1(("XOR"))
    C0["C_(i-1), or the IV"] --> x1
    T1["T_i"] --> x1
    x1 --> A["AES-256 with aeskey"]
    A --> x2(("XOR"))
    T2["T_i"] --> x2
    x2 --> C["C_i"]
```

### Padding {#sec:st-5-4}

`pad16` appends random bytes so the length becomes a multiple of 16, with at least one byte of padding (1 to 16 bytes). The last byte holds the number of data bytes in the last block (0 to 15) in its low four bits and four random bits above them, XORed with `lenmask`.

`unpad16` is only called after authentication has succeeded; it takes the low four bits of the last byte XOR `lenmask` as the length of the last block and wipes the bytes it removes. Both work in place on the caller's buffer.

## File formats {#sec:st-6}

### Binary container {#sec:st-6-1}

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>H A 01 00"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> C["salt<br/>16 bytes"] --> D["IV<br/>16 bytes"] --> E["ciphertext<br/>n x 16 bytes, n at least 1"] --> F["HMAC tag<br/>32 bytes"]
```

| Part | Size | Notes |
|---|---|---|
| Magic | 4 bytes | `H`, `A`, the major version of the format (1), minor*16+patch (0x00) |
| KDF parameters | 4 bytes | `logm`, `t`, `p`, variant |
| Salt | 16 bytes | random, drawn in `seal` |
| IV | 16 bytes | random, drawn in `seal` |
| Header in all | 40 bytes | `HDR_LEN` |
| Ciphertext | a multiple of 16, at least 16 | CBC output; the padding is 1 to 16 bytes |
| Tag | 32 bytes | HMAC-SHA-256 under the MAC key over header and ciphertext |
| Smallest container | 88 bytes | header, one block, tag |

`unseal` refuses with error 13 another magic and a size that does not fit (no room for header, one block and tag, or a body that is no multiple of 16).

The KDF parameters of a container are checked before use, also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13, before Argon2 runs. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it. `kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB. `seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `HAPPYAES_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); @sec:st-4-1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF` (21, 1, 4, 0): no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word. `argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash.

### E-mail (armored) format {#sec:st-6-2}

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`; three bytes become four characters), starts a new line after every 60 encoded characters, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line, each with an empty line before and after it:

```
*BEGIN HappyAES 1.0.0 message, valid char: N
...
*END HappyAES 1.0.0 message, CRC: C
```

C is the register of a CRC-32 over the bytes including the end marker (IEEE 802.3, reflected polynomial 0xEDB88320, initial value all ones, without the final inversion), written as a signed 32-bit number. The newline is LF, so equal containers give equal text. `low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), finds the BEGIN line, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage, the surrounding mail text), finds the END line, checks the CRC-32 and removes the end marker. A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found. No BEGIN line of this format (the BEGIN line of another format included) is error 8; no END line of this format after the body, or a body shorter than N, is error 11; a CRC that differs is error 12. The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`.

### Key file {#sec:st-6-3}

Four keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, spaces and tabs before a key are allowed, and what follows the fourth key is not read. `readkeyfile` passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor on another system, with a UTF-8 byte order mark or as UTF-16 with a byte order mark, gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase, and the digits are decoded by `hex_digit` without a branch or a table index on them. A file that cannot be read is error 1; anything else that is not four such keys is error 5, which names the file and never its contents.

The four keys are the 32 bytes of K, the key of the HMAC-SHA-256 that derives every key of a container (@sec:st-5-1), so all 256 bits count.

## Phrase input {#sec:st-7}

```mermaid
stateDiagram-v2
    [*] --> Prompt
    Prompt --> Eof : end of input
    Eof --> [*] : exit 10
    Prompt --> Refused : no canonical form
    Refused --> Prompt : terminal
    Refused --> [*] : piped input, exit 10
    Prompt --> Confirm : valid, encrypting on a terminal
    Prompt --> Accepted : valid, otherwise
    Confirm --> Prompt : phrases differ
    Confirm --> Accepted : phrases equal
    Accepted --> [*] : canonical form returned
```

`getphrase` asks with `Enter key phrase (20 to 1000 characters): ` and, when encrypting on a terminal, a second time with `Repeat key phrase: `. Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP restores it too and flushes the typed input, and after SIGCONT the echo goes off again. If the echo cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10. (On Windows the console mode switches the echo off; a Windows console delivers the line as UTF-16, which `utf16_to_utf8` turns into UTF-8 in constant time, and a line that starts with Ctrl+Z is the end of the input; @sec:st-11-2.) The phrase is read by `read_secret_line` of the platform layer with `read(2)`, one byte at a time (on Windows with `ReadFile`, or with `ReadConsoleW` from a console), into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (@sec:st-7-1). Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### The canonical form of a phrase {#sec:st-7-1}

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in `src/text.cpp` turns the line it is given into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and `test_primitives` computes from the tables that a code point of the canonical form needs no more than that when it is typed in its parts. A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in `src/unicode_tables.h`, which `tools/gen_unicode.cpp` makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-256 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in `src/text.cpp` does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of Knuth (*The Art of Computer Programming*, volume 3, algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`, and `sel64` for 64-bit values), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived.

### From the phrase to the keys {#sec:st-7-2}

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in `src/kdf.cpp`), and the salt is the 16-byte salt of the container. The output is 32 bytes: K, from which every key follows as it does with a key file (@sec:st-5-1).

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `HAPPYAES_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `HAPPYAES_ARGON2ID=1` |

Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and takes more passes to hold the same ground against time-memory trade-offs (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass, and is about four times faster. On the machine of the measurements a phrase adds about 7.6 s to a run with Argon2i and about 1.8 s with Argon2id (@sec:te-7).

The choice is made when encrypting (@sec:st-4-1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, @sec:st-6-1). Before the table is allocated `argon2` checks that the machine has the memory (error 7). The table is a `memfd_secret` mapping where the kernel (5.14 and later) and the lock limit allow it, and otherwise an ordinary private mapping that is locked in RAM when `RLIMIT_MEMLOCK` allows it; with `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` a table that cannot be locked is error 15 (@sec:st-12).

## Error handling {#sec:st-8}

All failures end in `errorexit(code)`, which prints a message to stderr and throws `ExitError{code}`; `main` catches it, and `bad_alloc` (reported as error 7), and passes the code to `exit_process`. There is no `exit` call on an error path, because `exit` would skip the destructors that wipe the keys, the cipher state and the data buffer. Nothing else uses exceptions, and nothing may catch `ExitError` except `main` and the tests. The global `errarg` carries the file name or argument for the message. Key-file errors name only the file. Number 16 is not used.

| Code | Raised by | Meaning |
|---|---|---|
| 0 | | success |
| 1 | `readfile`, `readkeyfile` | cannot read (open failure, directory, read error) |
| 2 | `writefile` | cannot write (also refuses a symbolic link as output, on Windows any reparse point, and on Linux a FIFO that belongs to another user; the output is a temporary file (mode 0600 on Linux) that replaces the target only when it is complete and flushed to the disk, and is removed on every failure and when a signal ends the program while it writes; on Linux it has no name until it is complete, and on Windows it carries the mark that deletes it, so the system frees it when the process is ended) |
| 3 | `run`, `parse_args` | fewer than four or more than six arguments; no arguments at all prints the usage text |
| 4 | `parse_args`, `wmain` | an invalid option, or an invalid value of `act=`; on Windows an argument that is not valid UTF-16 |
| 5 | `readkeyfile` | faulty key file |
| 6 | `run` | the output is the same file as the input or as the key file |
| 7 | `argon2`, `main` | out of memory: the machine has less than 2 GiB available for the KDF, or an allocation failed |
| 8 | `low2high` | no BEGIN line of this format |
| 9 | `parse_args` | a duplicate argument; `argon2i` with `argon2id`; `phrase` with `key=` |
| 10 | `parse_args`, `getphrase` | a missing argument; `argon2i` or `argon2id` when encrypting with a key file; a phrase that is refused when the input is not a terminal; the end of the input at the prompt (Ctrl+D, or Ctrl+Z in a Windows console); a terminal or console whose echo cannot be switched off |
| 11 | `low2high` | no END line of this format, or a body shorter than the count of the BEGIN line |
| 12 | `low2high` | CRC mismatch |
| 13 | `unseal` | authentication failed: wrong key, damaged data, a file that is not of format 1.0.0, or KDF bytes that encryption does not write |
| 14 | `randbytes`, `seal` | the system random generator failed or returned an all-zero salt or IV |
| 15 | `argon2` | the 2 GiB could not be locked in RAM and `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` is given (`KeyInput::require_lock`) |
