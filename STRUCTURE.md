# HappyAES 1.2.7: software structure and flow

This document describes how the program is built and how data moves through it. For the cryptographic reasoning see [ANALYSIS.md](ANALYSIS.md); for usage see [README.md](README.md); for diagrams of one block passing through the cipher see [VISUALIZATION.md](VISUALIZATION.md); for the tests, the local check list and what the tests cannot show see [TESTING.md](TESTING.md); for the threat model and how to report a problem see [SECURITY.md](SECURITY.md); for what each release contains see [CHANGELOG.md](CHANGELOG.md).

## 1. Overview

HappyAES is a single-process command line tool written in C++11 for Linux, macOS and Windows on x86-64 and on arm64, with no third-party dependencies. Everything that needs the operating system is in one platform layer (sections 2 and 11). It reads one input file completely into memory, transforms it, and writes one output file; for a file of 256 KiB or more, up to four threads compute the tweaks of the cipher ahead of it (section 5.3). There is no daemon, network access, or persistent state.

The program reads and writes one file format, HappyAES 1.0.0, named after the release that introduced it: one layer of AES-256 on a block of 128 bits, in CBC with a secret 128-bit XEX tweak for every block, a random salt and IV, HMAC-SHA-256 for the key derivation, the tweaks and the tag, and Argon2 for a phrase. The key K of a file is 256 bits: four lines of a key file, or 32 bytes of Argon2 output.

```
happyaes act=e|d|em|dm in=FILE out=FILE key=KEYFILE | phrase [argon2i|argon2id] [requirelock]
```

| `act=` | Meaning | Steps |
|---|---|---|
| `e` | Encrypt, binary output | read, `seal`, write |
| `d` | Decrypt, binary input | read, `unseal`, write |
| `em` | Encrypt, e-mail text output | read, `seal`, `high2low`, write |
| `dm` | Decrypt, e-mail text input | read, `low2high`, `unseal`, write |

The code is split into small units, each with one job. Source files are in [src/](src/); the build is described in [CMakeLists.txt](CMakeLists.txt) and [CMakePresets.json](CMakePresets.json).

| Unit | Files | Responsibility |
|---|---|---|
| Entry point | [main.cpp](src/main.cpp) | Argument parsing, the choice of the phrase KDF, orchestration, `bad_alloc` handling |
| Platform | [platform.h](src/platform.h), [platform_posix.cpp](src/platform_posix.cpp) (Linux, macOS), [platform_win32.cpp](src/platform_win32.cpp) (Windows) | Everything that needs the operating system and nothing else does: file calls, the system random generator, the same-file test, available memory, whether the CPU has the AES and the SHA-256 instructions (`cpu_has_aes`, `cpu_has_sha256`), the number of CPUs the process may use (`usable_cpus`), threads with a stack of their own (`start_thread`, `join_thread`), the environment variables (`argon2i_requested`, `argon2id_requested`, `lock_required`), process hardening, memory and stack locking, the back end of the wiping allocators, the secret mapping of the Argon2 table, messages, the phrase prompt without echo. No other file of the program includes an OS header |
| Common | [common.h](src/common.h), [common.cpp](src/common.cpp) | `Buf` and `SecretBuf` with their wiping allocators, the lengths of the container, the KDF parameter sets (`ARGON2I_KDF`, `ARGON2ID_KDF`, `DEFAULT_KDF`, `KEYFILE_KDF`), error messages and `ExitError`, `readfile`, `readsecretfile` and `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, size arithmetic that cannot wrap around |
| Versions | [version.h](src/version.h) | Program version (`PACKAGE_VERSION`); name and magic of the file format (`FORMAT_NAME`, `MAGIC`) |
| Keys | [keys.h](src/keys.h), [keys.cpp](src/keys.cpp) | Key file parser, phrase prompt, KDF parameter checks (`kdf_ok`, `kdf_written`), key derivation (`derive_keys`), the branch-free hexadecimal digit (`hex_digit`) |
| Container | [container.h](src/container.h), [container.cpp](src/container.cpp) | `seal` and `unseal`: the container, the tag, the order of operations |
| Cipher | [happyaes_cipher.h](src/happyaes_cipher.h), [happyaes_cipher.cpp](src/happyaes_cipher.cpp) | `HappyAesCipher`: one AES-256 block, the tweaks, CBC, and the threads that compute the tweaks of a large file ahead (`tweak_workers`); the padding (`pad16`, `unpad16`) |
| AES | [aes.h](src/aes.h), [aes.cpp](src/aes.cpp), [aes_sbox_ct.h](src/aes_sbox_ct.h); [aes_hw.h](src/aes_hw.h), [aes_x86.cpp](src/aes_x86.cpp), [aes_arm.cpp](src/aes_arm.cpp) | AES-256, encryption and decryption. Two implementations that give the same bytes: a portable one, bitsliced and constant-time, with the S-box and its inverse as circuits; and one with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), used where the build and the CPU have them |
| Hashes | [sha256.h](src/sha256.h), [blake2b.h](src/blake2b.h) (+ `.cpp`); [sha256_hw.h](src/sha256_hw.h), [sha256_x86.cpp](src/sha256_x86.cpp), [sha256_arm.cpp](src/sha256_arm.cpp) | SHA-256 with HMAC-SHA-256, in two implementations that give the same bytes: a portable one, and one with the SHA instructions of the CPU (the SHA extensions on x86-64, the ARMv8 Cryptography Extensions on arm64), used where the build and the CPU have them; BLAKE2b (RFC 7693) with Argon2's variable-length hash $H'$ |
| KDF | [kdf.h](src/kdf.h), [kdf.cpp](src/kdf.cpp) | Argon2i and Argon2id (RFC 9106) and the memory check that precedes them |
| Armor | [armor.h](src/armor.h), [armor.cpp](src/armor.cpp), [crc32.h](src/crc32.h), [crc32.cpp](src/crc32.cpp) | Binary to text conversion for e-mail, with CRC-32 |
| Text | [text.h](src/text.h), [text.cpp](src/text.cpp), [unicode_tables.h](src/unicode_tables.h) | The canonical form of a phrase (UTF-8 check, Unicode normalisation, removal of invisible characters, at most 1000 characters), computed in constant time; decoding of a key file or e-mail text that comes from another system. The tables are generated by [tools/gen_unicode.cpp](tools/gen_unicode.cpp) |
| Tests | [test_primitives.cpp](test/test_primitives.cpp), [test_e2e.cpp](test/test_e2e.cpp), [unicode_conformance.cpp](test/unicode_conformance.cpp), [text_reference.cpp](test/text_reference.cpp), [residue_core.cpp](test/residue_core.cpp), [ct_valgrind.cpp](test/ct_valgrind.cpp), [ct_timing.cpp](test/ct_timing.cpp), [ct_branches.sh](tools/ct_branches.sh) | Unit tests of the primitives and of the format, end-to-end tests of the binary, the Unicode conformance check, the plain normaliser that the one of the program is compared with, the memory residue scan, and the constant-time checks (Valgrind with secrets marked uninitialised, a statistical timing test, a branch report of the disassembly) |

Every cryptographic algorithm is implemented here from its standard; no cryptographic library is linked. The same holds for the Unicode normalisation of a phrase. The normative document for each one, and what it is checked against (by `test_primitives` unless stated otherwise):

| Algorithm | Standard | Implementation | Tested against |
|---|---|---|---|
| AES-256 | FIPS 197 | [aes.cpp](src/aes.cpp); the S-box and its inverse as the circuits of Boyar and Peralta (113 and 121 gates), written out gate for gate in [aes_sbox_ct.h](src/aes_sbox_ct.h); the AES instructions in [aes_x86.cpp](src/aes_x86.cpp) and [aes_arm.cpp](src/aes_arm.cpp) | FIPS 197 appendix C.3 and SP 800-38A F.1.5, both directions, both implementations; both circuits on all 256 bytes against the S-box computed from its definition; the portable code against the AES instructions on random keys and blocks |
| SHA-256 | FIPS 180-4 | [sha256.cpp](src/sha256.cpp); the SHA instructions in [sha256_x86.cpp](src/sha256_x86.cpp) and [sha256_arm.cpp](src/sha256_arm.cpp) | The FIPS 180-4 examples (empty message, `"abc"`, the two-block message, one million `a`), both implementations; the two against each other on 300 random messages of up to 1000 bytes, given whole and in random pieces |
| HMAC-SHA-256 | RFC 2104 (FIPS 198-1) | [sha256.cpp](src/sha256.cpp) | RFC 4231 test cases 2 and 6, with both implementations of SHA-256 |
| BLAKE2b | RFC 7693 | [blake2b.cpp](src/blake2b.cpp) | RFC 7693 vectors |
| Argon2i, Argon2id, $H'$ | RFC 9106 (version 0x13) | [kdf.cpp](src/kdf.cpp), [blake2b.cpp](src/blake2b.cpp) | RFC 9106 vectors and the reference implementation's vectors |
| CRC-32 | IEEE 802.3, as in zlib | [crc32.cpp](src/crc32.cpp) | Standard check value of `"123456789"` |
| Normalisation (NFKC) | Unicode Standard Annex #15, Unicode 18.0.0 | [text.cpp](src/text.cpp); tables generated from the Unicode Character Database into [unicode_tables.h](src/unicode_tables.h) | The complete `NormalizationTest.txt` of that version (target `check_unicode`); a fixed subset in `test_primitives`; in both, the plain normaliser of the tests ([text_reference.cpp](test/text_reference.cpp)) |
| The format itself | this document, sections 5 and 6 | [keys.cpp](src/keys.cpp), [happyaes_cipher.cpp](src/happyaes_cipher.cpp), [container.cpp](src/container.cpp) | Known answers of the keys, one block, the tweaks and three blocks in CBC, computed by an independent implementation (Python's `hmac` and `hashlib` with the AES of its `cryptography` library) |

## 2. Layers and module dependencies

The program is layered. Higher layers call lower ones; nothing calls upward. `common` is used by almost everything and is omitted from some arrows below for readability.

In words: `main` drives everything. It asks `keys` for key input, `container` for sealing or unsealing, `armor` for text conversion, `common` for file I/O and the platform layer for the environment variables. `container` combines `keys` (key derivation) with `happyaes_cipher` and `sha256` (the tag). `happyaes_cipher` uses `aes` for the block, `sha256` (HMAC) for the tweaks and the platform layer for the threads that compute the tweaks of a large file ahead; `container` asks the platform layer how many CPUs the process may use (`usable_cpus`). `aes` has its S-box circuits in `aes_sbox_ct.h`, calls the code for the AES instructions of the CPU (`aes_x86.cpp` or `aes_arm.cpp`, declared in `aes_hw.h`) where the build has it, and asks the platform layer (`cpu_has_aes`) whether the CPU has them; `sha256` does the same with the code for the SHA instructions (`sha256_x86.cpp` or `sha256_arm.cpp`, declared in `sha256_hw.h`) and `cpu_has_sha256`. `keys` uses `sha256` (HMAC) to derive the keys and `kdf` (Argon2i and Argon2id) for phrases, and `kdf` uses `blake2b`. `keys` and `armor` use `text` for what comes from outside as text: the phrase, the key file and the e-mail message. The platform layer is below everything else: `common`, `keys`, `kdf`, `aes`, `sha256`, `happyaes_cipher`, `container` and `main` call it, and it calls nothing of the program but `wipe`.

```mermaid
flowchart TD
    main["main.cpp<br/>CLI and orchestration"]
    armor["armor<br/>high2low / low2high"]
    crc["crc32<br/>Crc32"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, kdf_ok, kdf_written"]
    cipher["happyaes_cipher<br/>HappyAesCipher, pad16, unpad16"]
    aes["aes<br/>Aes256"]
    aeshw["aes_x86, aes_arm<br/>the AES instructions of the CPU"]
    kdf["kdf<br/>argon2 (i, id)"]
    blake2b["blake2b<br/>Blake2b, blake2b_long"]
    sha256["sha256<br/>Sha256, Hmac256"]
    shahw["sha256_x86, sha256_arm<br/>the SHA instructions of the CPU"]
    text["text<br/>canonical_phrase, decode_text"]
    common["common<br/>Buf, SecretBuf, file I/O,<br/>randbytes, errorexit, ct_equal"]
    platform["platform<br/>files, random numbers, memory, hardening,<br/>cpu_has_aes, cpu_has_sha256, threads,<br/>environment variables"]

    main --> armor
    main --> container
    main --> keys
    main --> common
    main --> platform
    armor --> crc
    armor --> text
    keys --> text
    container --> keys
    container --> cipher
    container --> sha256
    keys --> kdf
    keys --> sha256
    cipher --> aes
    cipher --> sha256
    cipher --> platform
    container --> platform
    aes --> aeshw
    aes --> platform
    sha256 --> shahw
    sha256 --> platform
    kdf --> blake2b
    kdf --> platform
    container --> common
    cipher --> common
    keys --> common
    keys --> platform
    text --> common
    common --> platform
```

## 3. Class and data model

Most units are free functions; the stateful parts are small classes and structs.

In words: `HappyAesCipher` is the cipher of the format. At construction it expands the AES key (one `Aes256`) and keys an `Hmac256` object with the tweak key; that object computes the tweaks of two blocks at a time, and several threads may use it at once (section 5.3). An `Aes256` keeps the round keys of the code that runs and no others: as bit masks over four words for the portable code, or as the round keys of FIPS 197 and of the equivalent inverse cipher for the AES instructions of the CPU. `Aes256` works on four 16-byte words at once (`layer`); the cipher encrypts with its one-word path `block`, because CBC encryption is sequential, and decrypts four blocks at a time with `layer`. `Sha256`, like `Aes256`, has a portable implementation and one for the instructions of the CPU, chosen when the program runs (`hardware_available`); `Sha256(hardware)` and `Hmac256(key, klen, hardware)` let a test make the choice. `KeyInput` carries what the user supplied (a phrase, or the four keys of a key file, 32 bytes); `KeyMaterial` is what is left after derivation: the AES key, the tweak key, the MAC key and the mask of the length byte. `KdfParams` are the Argon2 parameters and the variant (Argon2id or Argon2i), stored in the file header. `PhraseScan` is what the constant-time pass over a phrase found (section 7.1).

```mermaid
classDiagram
    class HappyAesCipher {
        -Aes256 aes_
        -Hmac256 tweakmac_
        +HappyAesCipher(aeskey, tweakkey)
        +encrypt_block(b) void
        +decrypt_block(b) void
        +tweak_pair(j, out) void
        +tweak_pairs(first, count, out) void
        +cbc_encrypt(p, n, iv, workers) void
        +cbc_decrypt(p, n, iv, workers) void
    }
    class Aes256 {
        -uint64 ks_[11][8]
        -uint8 rk_[11][16]
        -uint8 dk_[11][16]
        -bool hardware_
        +setkey(key) void
        +setkey(key, hardware) void
        +layer(b64, encrypt) void
        +block(block, encrypt) void
        +hardware_available() bool$
    }
    class Sha256 {
        +uint32 h[8]
        +uint8 buf[64]
        +uint64 total
        -bool hardware_
        +Sha256(hardware)
        +update(p, n) void
        +final(out) void
        +hardware_available() bool$
    }
    class Hmac256 {
        +Sha256 inner
        +Sha256 outer
        +Hmac256(key, klen)
        +Hmac256(key, klen, hardware)
        +mac(msg, n, out) void
    }
    class Blake2b {
        +uint64 h[8]
        +uint8 buf[128]
        +size_t outlen
        +update(p, n) void
        +final(out) void
    }
    class Crc32 {
        -uint32 reg_
        +update(b) void
        +value() uint32
    }
    class KeyInput {
        +bool usephrase
        +bool require_lock
        +bool any_kdf
        +SecretBuf phrase
        +uint8 key[4][8]
    }
    class KeyMaterial {
        +uint8 aeskey[32]
        +uint8 tweakkey[32]
        +uint8 mackey[32]
        +uint8 lenmask
    }
    class KdfParams {
        +uint32 logm
        +uint32 t
        +uint32 p
        +uint32 variant
    }

    HappyAesCipher *-- Aes256
    HappyAesCipher *-- Hmac256
    Hmac256 *-- "2" Sha256
    KeyInput ..> KeyMaterial : derive_keys
    KdfParams ..> KeyMaterial : derive_keys
    KeyMaterial ..> HappyAesCipher : aeskey, tweakkey
```

The constants of the format are in [common.h](src/common.h) and [version.h](src/version.h):

| Constant | Value | Meaning |
|---|---|---|
| `FORMAT_NAME` | `"HappyAES 1.0.0"` | hashed into every key through the labels, written in the e-mail tag lines, named in the message of error 13 |
| `MAGIC` | `H A 01 00` | the first four bytes of a container |
| `KEY_LEN` (`NL` = 4 keys of 8 bytes) | 32 | the key K |
| `SALT_LEN`, `BLOCK_LEN`, `IV_LEN` | 16, 16, 16 | salt, block, IV |
| `HDR_LEN` | 40 | magic, the four KDF bytes, salt, IV |
| `TAG_LEN` | 32 | HMAC-SHA-256 tag |
| `PHRASE_MIN`, `PHRASE_MAX`, `PHRASE_LINE_MAX` | 20, 1000, 16000 | code points of a phrase, bytes of the line it comes from |
| `ARGON2I_KDF` = `DEFAULT_KDF` | `logm` 21, `t` 6, `p` 4, variant 1 | what a phrase goes through when nothing asks |
| `ARGON2ID_KDF` = `KEYFILE_KDF` | `logm` 21, `t` 1, `p` 4, variant 0 | the word `argon2id`; and the four KDF bytes of a container made with a key file |
| `MAX_KDF_BYTES` | 2^31 | the largest Argon2 table, 2 GiB |

Free functions by unit:

| Unit | Functions |
|---|---|
| common | `Buf` and `SecretBuf` with `SecureAllocator` and `LockedAllocator`, `readfile`, `readsecretfile`, `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, `checked_add`, `checked_mul`, `report_error`, `errorexit` and `ExitError`; global `errarg` names the file or argument the next error message refers to |
| platform (`platform_posix.cpp`, `platform_win32.cpp`) | `secure_zero`, `os_random`, `open_input`, `read_input`, `open_output`, `commit_output`, `remove_output`, `write_output`, `close_file`, `same_file`, `readable_by_others`, `available_memory`, `cpu_has_aes`, `cpu_has_sha256`, `usable_cpus`, `harden_process`, `exit_process`, `lock_memory`, `secret_map`, `lock_stack`, `scrub_stack`, `start_thread`, `join_thread`, `pause_cpu`, `yield_thread`, `secure_alloc`, `locked_alloc` (and their `free`), `write_message`, `utf8_args` (Windows), `stdin_is_terminal`, `read_secret_line`, and one function for each environment variable: `lock_required`, `argon2i_requested`, `argon2id_requested`. The scan build adds the hook `residue_scan_at_exit` (section 9) |
| keys | `readkeyfile`, `getphrase(confirm)`, `kdf_ok`, `kdf_written`, `derive_keys`, `hex_digit` |
| container | `seal`, `unseal` |
| happyaes_cipher | `tweak_workers`, `pad16`, `unpad16` |
| aes | `aes_sbox`, `aes_inv_sbox` (the circuits of `aes_sbox_ct.h`); `aes_hw_encrypt`, `aes_hw_decrypt`, `aes_hw_encrypt1`, `aes_hw_decrypt1`, `aes_hw_inverse_keys` (`aes_hw.h`, in `aes_x86.cpp` and `aes_arm.cpp`) |
| sha256 | `sha256_hw_blocks` (`sha256_hw.h`, in `sha256_x86.cpp` and `sha256_arm.cpp`) |
| kdf | `argon2` (`argon2id` is the same with the variant fixed) |
| blake2b | `blake2b_long` |
| armor | `high2low`, `low2high` |
| text | `decode_text`, `canonical_phrase`; for the tests `phrase_scan`, `normalize`, `ct_sort` |

## 4. Program flow

### 4.1 Top level

`main` (`wmain` on Windows, which first turns the UTF-16 arguments into UTF-8 with `utf8_args`) first calls `harden_process`, which switches on the data-independent timing mode of the CPU on arm64 where it has one, sets the core-file limit to zero and clears the dumpable flag (on Windows: an access list on the process, mitigation policies and no crash dialog; section 12), so a crash leaves no core file and other processes of the same user cannot attach a debugger or read the process memory, and then `lock_stack`, which locks a window of stack in RAM. When everything has returned it calls `scrub_stack`, which wipes the same window, so that temporaries and spilled registers the compiler left behind are gone too, and then `exit_process`, which ends the process with `_exit` (`TerminateProcess` on Windows): the vector registers can still hold plaintext (glibc copies through them), and exit-time code, such as the dynamic linker resolving a lazily bound symbol, would save them on the stack after the wipe. In between, `run` does everything else inside one `try` block (section 8); it is `noinline`, so that its frame lies below the frame of `main` and inside the window that `scrub_stack` wipes.

`run` prints the usage text and returns 3 when there are no arguments. Otherwise `parse_args` takes the four arguments that every run needs (`act=`, `in=`, `out=`, and `key=` or `phrase`) and at most one word of each of the two optional kinds (the phrase KDF, `argon2i` or `argon2id`; `requirelock`), in any order, so four to six in all. Fewer than four or more than six is error 3, an unknown option or an invalid value of `act=` error 4, a duplicate error 9 and a missing argument error 10. `argon2i` together with `argon2id` is error 9, and so is `phrase` together with `key=`, where the key file would not be used; `argon2i` or `argon2id` when encrypting with a key file is error 10. All of this is decided before a phrase is asked. `run` then decides which KDF an encryption writes (below), asks for the phrase, rejects an output that is the same file as the input or as the key file (`same_file`: by name, and by device and inode, so links and other spellings count too), reads the key file, warns on stderr when its mode lets other users read it (`readable_by_others`; the run goes on and the exit code is unchanged), reads the input and runs the selected pipeline. Output is written last and only if everything before it succeeded.

```mermaid
flowchart TD
    start(["start"]) --> noargs{"no arguments?"}
    noargs -- yes --> usage["print usage, exit 3"]
    noargs -- no --> parse["parse_args<br/>exit 3, 4, 9 or 10 on error"]
    parse --> choose["KDF to write"]
    choose --> usephrase{"phrase option?"}
    usephrase -- yes --> getphrase["getphrase(confirm = encrypting)<br/>exit 10 if refused on a pipe"]
    usephrase -- no --> same
    getphrase --> same{"out is the same file<br/>as in or as the key file?"}
    same -- yes --> e6["exit 6"]
    same -- no --> haskey{"key= given?"}
    haskey -- yes --> readkey["readkeyfile, exit 1 or 5<br/>warning if others can read it"]
    haskey -- no --> read
    readkey --> read["readfile(in), exit 1 on error"]
    read --> enc{"encrypting?"}
    enc -- yes --> seal["seal<br/>exit 7, 14 or 15"]
    seal --> emE{"e-mail style?"}
    emE -- yes --> h2l["high2low"]
    emE -- no --> write
    h2l --> write
    enc -- no --> emD{"e-mail style?"}
    emD -- yes --> l2h["low2high<br/>exit 8, 11 or 12 on error"]
    emD -- no --> unseal
    l2h --> unseal["unseal<br/>exit 13 on any failure"]
    unseal --> write["writefile(out), exit 2 on error"]
    write --> done(["exit 0"])
```

What an encryption with a phrase writes is decided in `run` before anything is asked or read. The first line that applies counts: a word goes before a variable, and a variable counts only when its value is exactly `1`.

| | In this order |
|---|---|
| Phrase KDF | the word `argon2i`: `ARGON2I_KDF`; the word `argon2id`: `ARGON2ID_KDF`; `HAPPYAES_ARGON2I=1` (`argon2i_requested` of the platform layer): `ARGON2I_KDF`; `HAPPYAES_ARGON2ID=1` (`argon2id_requested`): `ARGON2ID_KDF`; otherwise `DEFAULT_KDF`, which is Argon2i |
| Key file | no KDF runs: the variables are ignored, a word is error 10, and the four KDF bytes of the container are `KEYFILE_KDF` |
| Locking | `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` (`lock_required`) sets `KeyInput::require_lock`, for encryption and decryption alike |

Decryption follows the file and needs no KDF word; one that is given is checked for duplicates and contradictions like any other and then ignored, and so are the variables. The KDF variant and its parameters come from header bytes 4 to 7, which must be one of the two sets that encryption writes (section 6.1).

Out-of-memory (`std::bad_alloc`) anywhere between reading and writing is caught in `main` and reported as error 7. In phrase mode `argon2` checks beforehand, with `available_memory()` of the platform layer, that the machine has the memory that the KDF parameters ask for (2 GiB, and 64 MiB for the rest of the process) and exits with error 7 itself, because Linux would otherwise grant the allocation and kill the process later (on Windows the commit of the table fails instead, which is error 7 as well).

### 4.2 Encryption sequence

In words: `seal` is given the KDF parameters. It draws a random 16-byte salt and a random 16-byte IV, derives the key material (for a phrase through Argon2, for a key file directly from its 32 bytes; then HMAC-SHA-256, section 5.1), builds the cipher, pads the plaintext to a multiple of 16 bytes, encrypts in CBC mode with a tweak for every block, puts the header in front and appends an HMAC-SHA-256 tag over everything before it (encrypt-then-MAC). The buffer is reserved once for the whole container, so the plaintext is never copied.

The salt and the IV are drawn inside `seal` and nowhere else; no interface lets a caller supply them, and `seal` exits with error 14 if the random source fails or returns an all-zero salt or IV. This is an invariant of the design, not a convenience: the security argument needs every block to be encrypted by an instance of the cipher that is never used again, and the fresh salt is what separates the keys of one file from those of every other file (see [ANALYSIS.md](ANALYSIS.md), the section on the salt and the keys of a file).

```mermaid
sequenceDiagram
    participant M as main
    participant C as container (seal)
    participant R as common (randbytes)
    participant K as keys (derive_keys)
    participant O as HappyAesCipher
    participant H as Hmac256

    M->>C: seal(data, keys, kdf)
    C->>R: randbytes(salt, 16)
    C->>R: randbytes(iv, 16)
    Note over C: exit 14 if salt or IV is all zero
    C->>K: derive_keys(keys, salt, kdf)
    K-->>C: KeyMaterial (aeskey, tweakkey, mackey, lenmask)
    C->>C: reserve room for header, padding and tag
    C->>O: construct(aeskey, tweakkey)
    Note over O: one AES key schedule, one keyed HMAC state
    C->>O: pad16(data, lenmask) then cbc_encrypt(data, iv), both in place
    loop each pair of blocks j
        O->>O: tweak_pair(j): the tweaks of blocks 2j and 2j+1
        O->>O: per block: XOR chain and tweak, AES-256, XOR tweak
    end
    C->>C: insert header (magic, kdf params, salt, iv) in front
    C->>H: mac(header and ciphertext) with mackey
    H-->>C: 32-byte tag
    C->>C: append tag
    C-->>M: data holds the container
```

### 4.3 Decryption sequence

In words: `unseal` first checks the magic, then the size against the header, one block and the tag, and the KDF parameters against the two sets that encryption writes, because those bytes are not yet authenticated. It derives the keys, recomputes the HMAC over the whole file except the tag and compares it in constant time. Only if the tag matches does it decrypt. Every failure gives the same error 13, so the program says nothing about which check failed.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container (unseal)
    participant K as keys (derive_keys)
    participant H as Hmac256
    participant O as HappyAesCipher

    M->>U: unseal(data, keys)
    U->>U: magic must be H A 01 00
    U->>U: check size (header, at least one block, a multiple of 16, tag)
    U->>U: kdf_written(params from header)
    alt any check fails
        U-->>M: exit 13
    end
    U->>K: derive_keys(keys, salt, kdf)
    K-->>U: KeyMaterial
    U->>H: mac(data without tag) with mackey
    H-->>U: expected tag
    U->>U: ct_equal with the stored tag
    alt tag differs
        U-->>M: exit 13
    end
    U->>O: construct(aeskey, tweakkey)
    U->>O: cbc_decrypt(ciphertext part of data, iv), in place
    U->>U: slide plaintext over the header, wipe stale tail and tag
    U->>U: unpad16(data, lenmask), wiping the padding
    U-->>M: data holds the plaintext
```

## 5. The cipher in detail

The format has four parts: the keys of one container, one block through AES-256, CBC with a tweak around it, and the padding.

### 5.1 Key derivation

`derive_keys` in [keys.cpp](src/keys.cpp). K is the 32 bytes of the key file, or 32 bytes of Argon2 output for a phrase; from K on the two cases are the same. Every key is HMAC-SHA-256 under K of a label of its own and the salt, so the keys are outputs of one PRF at different inputs, and every key depends on every bit of K and on the salt:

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

The label is the format name, a space and a word, without a terminating zero, followed by the 16 bytes of the salt. One `Hmac256` keyed with K computes the four outputs. The AES key is the whole of its HMAC output, 32 bytes, the key of AES-256. The phrase arrives here in its canonical form (section 7.1), with 20 to 1000 characters; its bytes are the Argon2 password (section 7.2). Two files never share a key, because each has a salt of its own. K, the HMAC output that is not kept and the Argon2 output are wiped before `derive_keys` returns.

### 5.2 One block

The block is 16 bytes, and one block goes through one AES-256 (FIPS 197, fourteen rounds) under the AES key of the file: `HappyAesCipher::encrypt_block` and `decrypt_block` call `Aes256::block`. `Aes256` works on four 16-byte words at a time (`layer`). With the portable code `block` copies the one word into the first of four, runs `layer` with the other three words zero and copies the result back; with the AES instructions it runs the one word alone (`aes_hw_encrypt1`, `aes_hw_decrypt1`). CBC encryption is sequential, so it runs one word at a time; decryption runs four (section 5.3).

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

- The portable code is bitsliced over 64 lanes, one for each byte of the four words: the state is eight 64-bit planes, one for each bit of a byte, and every step of a round works on all 64 bytes at once. The S-box and its inverse are circuits of AND, XOR and XNOR gates, 113 and 121 gates, those of Boyar and Peralta, written out in [aes_sbox_ct.h](src/aes_sbox_ct.h) gate for gate from the published listings. ShiftRows is a rotation within the 16 bits of a row, MixColumns a rotation of the plane by 16 bits. The key expansion (FIPS 197 section 5.2 for a key of eight words: 15 round keys, every eighth word through RotWord, SubWord and a round constant, the word four after it through SubWord) sends its bytes through the same S-box circuit, and the round key bits are stored as masks over the four words. Nothing reads memory at a key- or data-dependent address or branches on key or data, and there is no table.
- The code for the AES instructions of the CPU is in [aes_x86.cpp](src/aes_x86.cpp) (AES-NI, x86-64) and [aes_arm.cpp](src/aes_arm.cpp) (the ARMv8 Cryptography Extensions, arm64), behind [aes_hw.h](src/aes_hw.h). It takes the round keys of FIPS 197 for encryption and those of the equivalent inverse cipher for decryption (`aes_hw_inverse_keys`).

`Aes256::setkey` chooses: the instructions where `Aes256::hardware_available()` says that the build has that code (the CMake option `HAPPYAES_HW_AES`, section 9) and that the CPU has the instructions (`cpu_has_aes` of the platform layer, section 11.2), the portable code otherwise. The choice is made when the program runs, and only the round keys of the code that runs are kept. `setkey(key, hardware)` lets a test make the choice.

The AES key is never used without the tweak: the input of AES is the plaintext block XOR the previous ciphertext block XOR the secret tweak, and its output is XORed with the tweak again before it is written (section 5.3). So no input or output of AES is ever visible in a file.

### 5.3 CBC with tweak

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

### 5.4 Padding

`pad16` appends random bytes so the length becomes a multiple of 16, with at least one byte of padding (1 to 16 bytes). The last byte holds the number of data bytes in the last block (0 to 15) in its low four bits and four random bits above them, XORed with `lenmask`.

`unpad16` is only called after authentication has succeeded; it takes the low four bits of the last byte XOR `lenmask` as the length of the last block and wipes the bytes it removes. Both work in place on the caller's buffer.

## 6. File formats

### 6.1 Binary container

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

The KDF parameters of a container are checked before use, also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13, before Argon2 runs. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it. `kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB. `seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `HAPPYAES_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); section 4.1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF` (21, 1, 4, 0): no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word. `argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash.

### 6.2 E-mail (armored) format

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`; three bytes become four characters), starts a new line after every 60 encoded characters, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line, each with an empty line before and after it:

```
*BEGIN HappyAES 1.0.0 message, valid char: N
...
*END HappyAES 1.0.0 message, CRC: C
```

C is the register of a CRC-32 over the bytes including the end marker (IEEE 802.3, reflected polynomial 0xEDB88320, initial value all ones, without the final inversion), written as a signed 32-bit number. The newline is LF, so equal containers give equal text. `low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), finds the BEGIN line, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage, the surrounding mail text), finds the END line, checks the CRC-32 and removes the end marker. A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found. No BEGIN line of this format (the BEGIN line of another format included) is error 8; no END line of this format after the body, or a body shorter than N, is error 11; a CRC that differs is error 12. The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`.

### 6.3 Key file

Four keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, spaces and tabs before a key are allowed, and what follows the fourth key is not read. `readkeyfile` passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor on another system, with a UTF-8 byte order mark or as UTF-16 with a byte order mark, gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase, and the digits are decoded by `hex_digit` without a branch or a table index on them. A file that cannot be read is error 1; anything else that is not four such keys is error 5, which names the file and never its contents.

The four keys are the 32 bytes of K, the key of the HMAC-SHA-256 that derives every key of a container (section 5.1), so all 256 bits count.

## 7. Phrase input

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

`getphrase` asks with `Enter key phrase (20 to 1000 characters): ` and, when encrypting on a terminal, a second time with `Repeat key phrase: `. Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP restores it too and flushes the typed input, and after SIGCONT the echo goes off again. If the echo cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10. (On Windows the console mode switches the echo off; a Windows console delivers the line as UTF-16, which `utf16_to_utf8` turns into UTF-8 in constant time, and a line that starts with Ctrl+Z is the end of the input; section 11.2.) The phrase is read by `read_secret_line` of the platform layer with `read(2)`, one byte at a time (on Windows with `ReadFile`, or with `ReadConsoleW` from a console), into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (section 7.1). Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### 7.1 The canonical form of a phrase

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in [text.cpp](src/text.cpp) turns the line it is given into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and `test_primitives` computes from the tables that a code point of the canonical form needs no more than that when it is typed in its parts. A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in [unicode_tables.h](src/unicode_tables.h), which [tools/gen_unicode.cpp](tools/gen_unicode.cpp) makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-256 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in [text.cpp](src/text.cpp) does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of Knuth (*The Art of Computer Programming*, volume 3, algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`, and `sel64` for 64-bit values), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived.

### 7.2 From the phrase to the keys

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in [kdf.cpp](src/kdf.cpp)), and the salt is the 16-byte salt of the container. The output is 32 bytes: K, from which every key follows as it does with a key file (section 5.1).

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `HAPPYAES_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `HAPPYAES_ARGON2ID=1` |

Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and takes more passes to hold the same ground against time-memory trade-offs (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass, and is about four times faster. On the machine of the measurements a phrase adds about 7.6 s to a run with Argon2i and about 1.8 s with Argon2id ([TESTING.md](TESTING.md), section 7).

The choice is made when encrypting (section 4.1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, section 6.1). Before the table is allocated `argon2` checks that the machine has the memory (error 7). The table is a `memfd_secret` mapping where the kernel (5.14 and later) and the lock limit allow it, and otherwise an ordinary private mapping that is locked in RAM when `RLIMIT_MEMLOCK` allows it; with `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` a table that cannot be locked is error 15 (section 12).

## 8. Error handling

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

## 9. Build and test structure

This section describes how the build is put together. What the tests prove, the local check list, the rules for writing a test and what the tests cannot show are in [TESTING.md](TESTING.md).

[CMakeLists.txt](CMakeLists.txt) is the only build. It refuses any target but Linux, macOS or Windows on x86-64 or arm64 (and s390x for the big-endian test build, `HAPPYAES_BIG_ENDIAN_TEST`), and any compiler but GCC or Clang (Apple clang on macOS), or MSVC on Windows (MinGW-w64 GCC builds the Windows code for the local compile check); it asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`), not `CMAKE_SYSTEM_PROCESSOR`; a universal macOS build (`CMAKE_OSX_ARCHITECTURES` with two entries) targets both. It builds the units except `main.cpp` as the library `happyaes_core`, with the platform file of the system ([platform_posix.cpp](src/platform_posix.cpp) or [platform_win32.cpp](src/platform_win32.cpp)), then `happyaes`, `test_primitives`, `test_e2e`, the scan library `happyaes_core_scan` and the scan binary `happyaes_scan` (the same sources with `HAPPYAES_RESIDUE_SCAN`), the preloaded scanner `residue_scan.so` (Linux), and `ct_valgrind` (Linux) and `ct_timing`, all with C++11 and no compiler extensions. GCC and Clang: `-Wall -Wextra`, and `-O2` with no `-DNDEBUG` in a Release build. MSVC: `/W4 /utf-8`, `/O2 /Ob2` with no `/DNDEBUG`, and the C and C++ runtime linked in (`/MT`); MinGW links them in with `-static`. On Windows the program and the scan binary link `bcrypt` and `advapi32`, and `test_primitives` also `psapi`. On macOS the program is signed after the link (`HAPPYAES_CODESIGN`, section 12).

[CMakePresets.json](CMakePresets.json) has seven presets, each with its directory under `build/` and the generator Ninja, which compiles on every thread of the machine:

| Preset | What |
|---|---|
| `default` | Release |
| `ci` | Release, warnings are errors: the local check before a commit |
| `universal` | `ci` for macOS as one file for arm64 and x86-64 (`CMAKE_OSX_ARCHITECTURES=arm64;x86_64`, deployment target 11.0): the build of the macOS release; `ctest` tests the slice of the Mac it runs on |
| `debug` | Debug, warnings are errors (no `_FORTIFY_SOURCE`) |
| `arm64` | `ci` cross-built for Linux on arm64 with [cmake/aarch64-linux-gnu.cmake](cmake/aarch64-linux-gnu.cmake) (`aarch64-linux-gnu-g++`, emulator `qemu-aarch64 -L /usr/aarch64-linux-gnu`); its test preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`, so that QEMU user mode (through `binfmt_misc`) also finds the arm64 C library for the programs that `test_e2e` starts |
| `s390x` | `ci` cross-built for Linux on s390x, a big-endian CPU, with [cmake/s390x-linux-gnu.cmake](cmake/s390x-linux-gnu.cmake) and `HAPPYAES_BIG_ENDIAN_TEST=ON`, a test build only: the unit tests and the test `interop` against the program of `build/ci` (`HAPPYAES_INTEROP_PEER`), under QEMU user mode with `QEMU_LD_PREFIX=/usr/s390x-linux-gnu` |
| `mingw-x86_64` | `ci` cross-built for Windows on x86-64 with MinGW-w64 GCC ([cmake/x86_64-w64-mingw32.cmake](cmake/x86_64-w64-mingw32.cmake)): it compiles and links the Windows code with warnings as errors; nothing runs (no test preset) |

`cmake --preset ci && cmake --build --preset ci && ctest --preset ci` builds and tests the program; the test presets print every line of a test (`verbose`).

| Option | Default | What |
|---|---|---|
| `HAPPYAES_WERROR` | OFF | warnings are errors (ON in every preset but `default`) |
| `HAPPYAES_BUILD_TESTS` | ON | the tests |
| `HAPPYAES_HARDEN` | ON | the hardening flags of [cmake/harden.cmake](cmake/harden.cmake) and the test `hardening` (section 12) |
| `HAPPYAES_OPT_LEVEL` | 2 | the `-O` level of the Release build; the constant-time checks run it at 0, 2 and 3 |
| `HAPPYAES_TIMING_TESTS` | OFF | the statistical timing test `ct_timing` |
| `HAPPYAES_TIMING_SCALE` | 1 | the sample multiplier of `ct_timing` (10 for a long run) |
| `HAPPYAES_STATIC` | OFF | Linux: `happyaes` and `happyaes_scan` as static PIEs (`-static-pie`); the test programs stay dynamic, and the preloaded scanner is left out. A Windows build links its runtime in already |
| `HAPPYAES_CODESIGN` | ON | macOS: sign the program after the link with the hardened runtime and no entitlements |
| `HAPPYAES_CODESIGN_IDENTITY` | `-` | macOS: the identity of the signature; `-` is ad hoc, a Developer ID name signs for distribution and adds the secure timestamp |
| `HAPPYAES_SANITIZE` | OFF | AddressSanitizer and UndefinedBehaviorSanitizer; no `_FORTIFY_SOURCE`, no residue scan, no address-space limit |
| `HAPPYAES_TSAN` | OFF | GCC or Clang on Linux, not with `HAPPYAES_SANITIZE`: ThreadSanitizer, for the threads that compute tweaks ahead; as with `HAPPYAES_SANITIZE` no `_FORTIFY_SOURCE`, no residue scan, no address-space limit, and no `ct_valgrind` |
| `HAPPYAES_FUZZ` | OFF | Clang on Linux, not in a cross build: the fuzzer `fuzz_parsers` and its control `fuzz_control`, compiled from the sources of the library with libFuzzer and both sanitizers; `HAPPYAES_BUILD_TESTS=OFF` leaves the other tests out |
| `HAPPYAES_HW_AES` | ON | the code for the AES instructions of the CPU |
| `HAPPYAES_HW_SHA` | ON | the code for the SHA-256 instructions of the CPU |
| `HAPPYAES_BIG_ENDIAN_TEST` | OFF | the s390x test build (the preset `s390x`): the portable AES and SHA-256, the program, `test_primitives` and `test_e2e`, and the tests `primitives` and `interop`; [common.h](src/common.h) allows s390x only with it |
| `HAPPYAES_INTEROP_PEER` | empty | with `HAPPYAES_BIG_ENDIAN_TEST`: the build directory of a little-endian build whose program the test `interop` exchanges files with ([cmake/interop_test.cmake](cmake/interop_test.cmake)) |
| `HAPPYAES_REGENERATE_UNICODE` | empty | a directory with the Unicode data files (filled by [tools/fetch_ucd.sh](tools/fetch_ucd.sh)); adds the targets `regenerate_unicode` and `check_unicode` and the test `unicode_check` |
| `HAPPYAES_BOOK` | OFF | the targets `book` and `book_check` of the book ([doc/README.md](doc/README.md)) |

`HAPPYAES_HW_AES` adds [src/aes_x86.cpp](src/aes_x86.cpp) (with `-maes`; MSVC needs no flag) or [src/aes_arm.cpp](src/aes_arm.cpp) (with `-march=armv8-a+aes`, or `+crypto` for a compiler with which the AES intrinsics do not compile under the first; MSVC and Apple clang need no flag; section 11.3) to the library, whichever the compiler's target is (both in a universal macOS build, the `-maes` of `aes_x86.cpp` then for the x86-64 half only), with the flag on that file only, and the definition `HAPPYAES_HW_AES` on `aes.cpp`. `-DHAPPYAES_HW_AES=OFF` builds the portable AES only. `HAPPYAES_HW_SHA` does the same for SHA-256: [src/sha256_x86.cpp](src/sha256_x86.cpp) (with `-msha -mssse3 -msse4.1`; MSVC needs no flag) or [src/sha256_arm.cpp](src/sha256_arm.cpp) (with `-march=armv8-a+sha2`, or `+crypto`; MSVC and Apple clang need no flag), and the definition `HAPPYAES_HW_SHA` on `sha256.cpp`; `-DHAPPYAES_HW_SHA=OFF` builds the portable SHA-256 only. On Linux and macOS the library links the threads of the system (`Threads::Threads`).

`-DHAPPYAES_REGENERATE_UNICODE=dir` adds `regenerate_unicode`, `check_unicode` and the test `unicode_check`, for [src/unicode_tables.h](src/unicode_tables.h) and [tools/gen_unicode.cpp](tools/gen_unicode.cpp): `dir` holds the Unicode data files, which [tools/fetch_ucd.sh](tools/fetch_ucd.sh) downloads and checks against stored SHA-256 sums, and the notice comes from [LICENSE.Unicode](LICENSE.Unicode); the tables belong to the file format, so `regenerate_unicode` is only for a new format. `check_unicode` confirms that the committed tables are exactly what the generator makes of those files and runs [test/unicode_conformance.cpp](test/unicode_conformance.cpp) on the conformance file of that Unicode version. [cmake/generate.cmake](cmake/generate.cmake) runs a tool and writes its output to a file, so no shell redirection is needed.

The target `sbom` (Linux, macOS) runs [tools/gen_sbom.sh](tools/gen_sbom.sh) on the built binary and writes `happyaes.cdx.json` into the build directory: a CycloneDX 1.5 SBOM with the binary's SHA-256, the shared libraries that the binary names (found where its compiler finds them, one component per distribution package with version, purl and file hashes), or the archives of the C and C++ runtime for a static binary, the Unicode data and the AES S-box circuits that are compiled in, the platform (`linux-x86_64` or `linux-aarch64`, or what `SBOM_PLATFORM` says), the name of the file format, the compiler and the source commit. It asks the binary and its compiler, not the machine, so the SBOM of the arm64 cross build describes that build. For a Windows binary (PE), which the release workflow hands to the script in Git Bash, the platform comes from the machine field of the PE header (`windows-x86_64` or `windows-arm64`), the compiler from `SBOM_COMPILER_NAME` and `SBOM_COMPILER_VERSION`, and the one library component is the C and C++ runtime of the compiler, which is linked in. For a macOS binary (Mach-O) the platform comes from its architectures (`macos-universal`, `macos-arm64` or `macos-x86_64`, by `lipo`) and every library it names (`otool -L`) is a component with its version; they live in the shared cache of the system, so there is no file to hash. It is generated rather than committed because it holds the hash of the binary.

`-DHAPPYAES_BOOK=ON` adds two targets for the book: everything that these documents say, as one PDF that stands alone and names no other document, set from a manuscript of its own in [doc/book/](doc/book/), a chapter to a file. `book` builds it into `book/HappyAES.pdf` of the build directory in two stages: pandoc with [filter.lua](doc/book/filter.lua) turns the chapters into one LaTeX file, and LuaLaTeX sets that file with the layout of [book.tex](doc/book/book.tex). It needs pandoc and LuaLaTeX, and for a diagram that changed the Mermaid command line; the workflows build the book for a push and a release, so this is never part of a normal build. `book_check` needs none of them: it lists the sections of the documents whose text changed since it was carried into the book. Both run [doc/book/build.sh](doc/book/build.sh). [doc/README.md](doc/README.md) has the build, the conventions of the manuscript and how the book is kept in step with the documents.

The CTest tests:

| Test | Built when |
|---|---|
| `primitives` | always |
| `hardening` | `HAPPYAES_HARDEN`, not in the s390x test build; on macOS it checks the architectures of `CMAKE_OSX_ARCHITECTURES` and, with `HAPPYAES_CODESIGN`, the signature |
| `e2e` | always but in the s390x test build; with `--scan-exe` unless sanitized, with `--scan-lib` on Linux unless static, sanitized or cross-built, with `--no-address-limit` when sanitized or cross-built (sanitized: `HAPPYAES_SANITIZE` or `HAPPYAES_TSAN`) |
| `interop` | the s390x test build only: it and the build of `HAPPYAES_INTEROP_PEER` make the interop files and each opens all of them |
| `ct_valgrind`, `ct_valgrind_detects_a_leak` (label `constant-time`) | Linux; `valgrind` and `valgrind/memcheck.h` are there, and the build is neither a cross build nor sanitized (`HAPPYAES_SANITIZE`, `HAPPYAES_TSAN`) |
| `ct_branches` (label `constant-time`) | Linux; `bash` is there; `OBJDUMP` is the objdump of the target |
| `ct_timing` (label `constant-time`, `RUN_SERIAL`: nothing else of the build runs beside it) | `HAPPYAES_TIMING_TESTS` |
| `unicode_check` | `HAPPYAES_REGENERATE_UNICODE` |
| `fuzz_parsers`, `fuzz_parsers_detects_a_fault` | `HAPPYAES_FUZZ` |

```mermaid
flowchart LR
    src["src/*.cpp<br/>all but main"] --> core["happyaes_core<br/>library"]
    src --> corescan["happyaes_core_scan<br/>HAPPYAES_RESIDUE_SCAN"]
    main["src/main.cpp"] --> happyaes["happyaes<br/>CLI binary"]
    core --> happyaes
    main --> scan["happyaes_scan"]
    corescan --> scan
    rc["test/residue_core.cpp"] --> scan
    rc --> pre["residue_scan.so"]
    core --> tp["test_primitives"]
    core --> e2e["test_e2e"]
    core --> ctv["ct_valgrind, ct_timing"]
    happyaes --> e2e
    scan --> e2e
    pre --> e2e
    tp --> ctest["ctest"]
    e2e --> ctest
    ctv --> ctest
```

- `test_primitives` checks BLAKE2b, Argon2's $H'$, SHA-256, HMAC-SHA-256, Argon2i and Argon2id, AES-256 and CRC-32 against published vectors (section 1), the KDF bounds and the two sets of KDF bytes that a file may carry, both AES S-box circuits on all 256 bytes against the S-box computed from its definition, that the AES layer is four independent words and decryption inverts encryption, and that the portable AES code and the AES instructions of the CPU give the same bytes, and the portable SHA-256 and the SHA instructions as well, on messages given whole and in pieces (a loud skip where the build or the CPU has none); it logs which AES and SHA-256 code the program uses and how fast one pass of AES over data in memory is. For the format it pins the keys that `derive_keys` makes of a fixed key file and salt, one block, the tweaks of two pairs and three blocks in CBC to answers computed by an independent implementation, and checks that a phrase gives the keys of a key file with its 32 bytes of Argon2 output, `pad16` and `unpad16`, the container with a key file and with a phrase (size, magic, a fresh salt and IV, error 13 with nothing decrypted for a changed byte, another key, another magic, a cut container and KDF bytes that encryption does not write), the cipher with random keys (CBC of 1000 blocks, equal blocks, every key and the tweak per block, diffusion both ways), CBC with 0 to 7 threads that compute tweaks ahead against a plain CBC, for sizes around the ends of a chunk and of the ring, and how many threads `tweak_workers` gives, that a changed bit of the key or of the salt changes every derived key, and that the destructors of `HappyAesCipher` and `KeyMaterial` leave nothing that depends on a key. It also checks that errors are `ExitError` exceptions, `ct_equal`, the key file parser (comments, tabs, a missing final newline, every byte value in a digit place, and every kind of faulty key file), the e-mail text (written with LF only, read with every line ending, as UTF-16, inside a mail message, with counts and CRCs out of range), size arithmetic, `Buf` and `SecretBuf` across the page and 64 KiB thresholds, and, where the limits allow, `scrub_stack`, `lock_stack`, `SecretBuf` locking and unlocking, `lock_memory` past the limit and `secret_map`; `available_memory`; and, last, `harden_process` read back from the kernel. For text from other systems it checks `decode_text`, one key file in other line endings and encodings, a table of normalisation cases, which phrases are refused and for what reason, which spellings give the same canonical phrase, that the normaliser of the program gives what the plain one in [text_reference.cpp](test/text_reference.cpp) gives, every Hangul syllable, the UTF-8 that `utf16_to_utf8` makes of a line of a Windows console against the plain conversion of the tests, the sort of the normaliser on every input of zeros and ones up to 12 elements, the bounds of its layout, the longest phrase and the longest line, and the hash of the Unicode tables.
- `unicode_conformance` (run by `check_unicode`, not part of `ctest` without the option, because it needs a file that is not in the repository) runs the complete `NormalizationTest.txt`: every line must give its NFKC column from each of its five columns, every code point the file does not list must be left alone, and the folding of a phrase must give one result for the five columns of a line, hold no ignorable code point and do nothing when applied twice. Every result is compared with that of the plain normaliser in [text_reference.cpp](test/text_reference.cpp), and so are the canonical forms of 20000 random strings of code points and of 20000 random lines with wrong bytes, cuts and control characters.
- `fuzz_parsers` (with `HAPPYAES_FUZZ`) is a libFuzzer entry whose first byte chooses the code it feeds: the e-mail text and then the container, the container alone, the phrase, a round trip through the e-mail text, or a round trip through a container with a key file. An `ExitError` is an answer; a report of a sanitizer, or other data after a round trip, fails the test.
- `test_e2e` runs the real binary (the operating system comes in through [test_os.h](test/test_os.h) and [test_os_posix.cpp](test/test_os_posix.cpp) or [test_os_win32.cpp](test/test_os_win32.cpp) only): the fixtures (`hello.haes` and [test/format-1.0.0/](test/format-1.0.0/)), round trips in all four modes for sizes around the block, phrase mode (2 GiB), `requirelock` and `HAPPYAES_REQUIRE_LOCK`, the words and variables that choose the phrase KDF, a file whose KDF bytes are not those that encryption writes, the count of the arguments and the usage text, wrong keys, a key that differs in one bit, a wrong phrase, tampering, repeated plaintext blocks, a fresh salt, files of another version, key files and e-mail text with CR LF, CR, a byte order mark and as UTF-16, a phrase piped with a byte order mark, trailing spaces and CR LF or typed another way, refused phrases, data with CR, LF, 0x1A and NUL, file names outside ASCII, the same file under other spellings and through links, the warning about a key file that other users can read, the output through a temporary file (links, a failed run, a run that a signal ends while it writes, a run that is killed when it starts to write) and into a FIFO, a message with a file name outside ASCII, that the sources are ASCII with LF line endings, the phrase typed into a pseudo-terminal (a pseudo-console on Windows, where the end of input is Ctrl+Z), on Windows what PowerShell 5.1, PowerShell 7 and `cmd.exe` hand to the program through a pipe and a redirection, and the memory residue scan. `test_e2e --interop-make` and `--interop-check` (not part of CTest) make files with one build and open the files of all builds ([TESTING.md](TESTING.md), section 6); `test_e2e --nfc-phrase` prints the non-ASCII phrase of the fixtures.

## 10. Design notes for maintainers

- **The code is a copy.** HappyAES copies its platform layer, its allocators, the AES rounds and S-box circuits (the AES-256 key expansion and round count are its own), BLAKE2b, Argon2, CRC-32, the armor, the phrase normaliser with its Unicode tables, the hardening and the test harness from SillyDES 5.3.3, and the Windows platform layer and the workflows from SillyDES 5.3.4; it shares no code with it, as a library or otherwise. A fix to one of those parts in SillyDES does not reach HappyAES by itself: it is copied here by hand, and the other way round.
- **Order of operations is security-relevant.** Encrypt-then-MAC, with the MAC verified before any decryption or unpadding. Header fields are untrusted until the tag is verified, and the KDF bytes decide what the phrase of whoever opens the file goes through, so they must be one of the two sets that encryption writes (`kdf_written`), checked before Argon2 runs. `kdf_ok` is the wider bound of the derivation code, which only the tests reach, with `KeyInput::any_kdf`.
- **Two versions.** [version.h](src/version.h) holds them. `PACKAGE_VERSION` is the program's version and changes with every release; the code uses it only in the usage banner (and the SBOM and the usage-text test read it), and the titles of the documents repeat it by hand. `FORMAT_NAME` with `MAGIC` is the file format, named after the release that introduced it, and keeps that name in every later release that writes it.
- **The file format is frozen.** Format HappyAES 1.0.0 is defined by its magic, its name, which is hashed into the keys through the labels (`"HappyAES 1.0.0 aes"`, `"... tweak"`, `"... mac"`, `"... pad"` and `"... block"`) and written in the e-mail tags, the lengths of salt, IV, block, header and tag, the meaning of the four KDF bytes and the two sets that are accepted, the cipher, the key derivation, the padding, what the MAC covers, the e-mail encoding, and the canonical form of a phrase with its Unicode tables (section 7.1). Changing any of them makes the existing files unreadable. A change to anything in that list is a new format with a name and a magic of its own; the program reads and writes one format, so the release that brings it does not read files of format 1.0.0. The steps are in the appendix of the skill make-release ([.github/skills/make-release/SKILL.md](.github/skills/make-release/SKILL.md)).
- **Format fixtures.** `hello.haes` and the files in [test/format-1.0.0/](test/format-1.0.0/) are files of format 1.0.0 (a key file, the ASCII phrase and the non-ASCII phrase with Argon2i, the ASCII phrase with Argon2id), and `test_e2e` decrypts all of them. Never regenerate them: a release that fails that test has changed the format, whatever its notes say. The known answers of the format in `test_primitives` are the same kind of pin.
- **Text from outside.** A phrase goes through `canonical_phrase` and nowhere else into the KDF; a key file and an e-mail text go through `decode_text`. Data files never do: they are bytes. What the program writes as text has LF line endings. The sources are ASCII with LF line endings ([.gitattributes](.gitattributes) keeps a checkout from changing that, and the fixtures from being converted), which `test_e2e` checks, because the labels in them are hashed into the keys. `setlocale` is never called.
- **Unicode tables.** Never regenerate [unicode_tables.h](src/unicode_tables.h) from another Unicode version under the same format name: some phrases would give other keys. `test_primitives` fails on changed tables. Other tables are for a new format only.
- **Randomisation is mandatory.** Salt and IV are drawn in `seal` only. Do not add a deterministic mode or a caller-supplied salt or IV, and do not use `encrypt_block` without the tweak: the argument is that every block is encrypted by an instance of the cipher of its own, used once (section 4.2 and [ANALYSIS.md](ANALYSIS.md), the sections on the tweak and on the cipher layer). Without the tweak AES-256 remains as it is normally used: a tweak used twice under one AES key leaves those blocks to AES-256 under one key.
- **Memory model.** Whole files are held in memory, in one buffer: `readfile` reads a regular file straight into a buffer of its size with unbuffered `read`, `seal` and `unseal` transform that buffer in place, and `writefile` writes it with unbuffered `write`. No second copy of the plaintext is made, in the heap or in stdio. `Buf` is a `std::vector` with `SecureAllocator`, which wipes every block before it is released, so a buffer that grows, shrinks or is destroyed leaves no copy; blocks of 64 KiB and more get their own mapping, excluded from core dumps. Argon2 allocates 2 GiB in phrase mode, after checking that the machine has it.
- **No global state** other than `errarg` and, in the platform layer, what a signal handler needs while the output is written or the phrase is typed; the AES code has no table. Whether the CPU has the SHA instructions is asked once and kept in a static that C++ initialises once. The threads that compute tweaks share nothing but the ring and the `Hmac256` of their cipher, whose `mac` works on copies of its states and only reads the object.
- **The documents say what is known now.** Every document (README.md, SECURITY.md, this file, TESTING.md, ANALYSIS.md, VISUALIZATION.md), every section of the changelog, every chapter of the book in [doc/book/](doc/book/) and every comment in the code gives the current figures and findings and says nothing about what an earlier text said: no "earlier revisions", "was given as", "is now", "no longer", "corrected", "superseded", "withdrawn", "reassessed", "contrary to" or "than stated", and no section that lists how the conclusions changed. When a figure or a finding changes, replace it in every place that names it, the sections of released versions in [CHANGELOG.md](CHANGELOG.md) included, so that the text reads as if it had always said so. The changelog says what a release contains and what it changes in the program and its files. Where a measurement comes from (which release, which tool, which machine) is a fact and stays, in the section of [ANALYSIS.md](ANALYSIS.md) that says where the figures come from. The cipher, the core and the scheme are never called "weak": a document states the figure or the comparison. The same rule is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md), which GitHub Copilot reads and Claude Code imports through [CLAUDE.md](CLAUDE.md); keep the two in step. The skills of both tools are in `.github/skills/`, and `.claude/skills/` links to them.
- **The book follows the documents.** The book says what these documents say, in an order for reading from start to end, and its text is a manuscript of its own ([doc/book/](doc/book/)). A change to a document is made in the chapter that holds that section as well: every section of a document has a label in the book, `doc/book/build.sh check` (the target `book_check`) lists the sections that changed and the label of each, and `doc/book/build.sh sync` records them as carried over. Then `doc/book/build.sh pdf` (the target `book`) builds the PDF to look at, and the chapters, `sources.tsv` and the figures are committed with the documents; the PDF is not committed. The book names no Markdown document and has no link to a file; its build stops on one. The same is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md) and in [.github/skills/update-book/SKILL.md](.github/skills/update-book/SKILL.md), and for maintainers in [doc/README.md](doc/README.md).
- **Checks run locally first; workflows on Linux, macOS and Windows runners.** The local check list is in [TESTING.md](TESTING.md), section 1, and [tools/check_local.sh](tools/check_local.sh) runs all of it at once, as parallel as the threads and the free memory of the machine allow. There are five workflows, on Linux, macOS and Windows runners of both architectures, with pinned labels (`ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm`; the release builds, and the same builds in `build.yml`, on `ubuntu-22.04` and `ubuntu-22.04-arm`): [build.yml](.github/workflows/build.yml) on a push of a branch that changes more than documents, [constant-time.yml](.github/workflows/constant-time.yml) and [unicode.yml](.github/workflows/unicode.yml) on a push of a branch that changes the files they check, [book.yml](.github/workflows/book.yml) on a push of a branch that changes the documents, the manuscript of the book or the version, and [release.yml](.github/workflows/release.yml) on a pushed tag `vX.Y.Z`; all five also by hand, the release then as a dry run. A push of documents only (`*.md`, `doc/`, `.github/skills/`, `.claude/`, `LICENSE`) starts nothing but `book.yml`, and a tag starts only the release. `build.yml` and `constant-time.yml` leave a record when every job passed, named after the fingerprint of the code ([tools/ci_record.sh](tools/ci_record.sh): every file but the documents, `src/version.h` included); a later run for the same code, as after the merge of a branch that passed, skips its jobs, and the release publishes only code that `build.yml` passed. The repository variable `CI_MACOS` (unset: true) switches the macOS jobs of `build.yml`, `constant-time.yml` and `release.yml`, and the input `macos` of a run started by hand overrides it; a run without macOS leaves the record `build-nomacos` or `constant-time-nomacos`, and a release with macOS needs the record of a run with macOS. The repository variable `CI_BOOK` (unset: true) switches the book: `book.yml` checks that the book is in step with the documents and builds it, and the release builds it from the tagged commit, only when it is not `false`, and a run started by hand follows it too; a release always carries a book, without a new one that of the latest earlier release that has one ([doc/README.md](doc/README.md)). So code, the release commit included, goes to a branch first and to `main` by a merge after it passed. GitHub's macOS runners are slow and scarce, so a run waits longer for them. Windows code runs only on the Windows runners, and locally the preset `mingw-x86_64` compiles and links it; macOS code compiles and runs only on the macOS runners. Pushes and runs are handed to a runner monitor on a small model (the skill runner-driven-development, [.github/skills/runner-driven-development/SKILL.md](.github/skills/runner-driven-development/SKILL.md), and [.github/copilot-instructions.md](.github/copilot-instructions.md); keep the three in step). The repository is public, and only its owner can push, open issues or pull requests, or comment.
- **Constant time.** The portable code of `Aes256` must stay free of key- or data-dependent memory addresses and branches, the key expansion included, which uses the S-box circuit and no table. The same holds for SHA-256, HMAC, BLAKE2b, the key derivation, the cipher, `pad16`, `seal` and Argon2i. Secrets are compared with `ct_equal`, hexadecimal key digits are decoded without branches (`hex_digit` in `keys.cpp`), and `value_barrier` keeps the compiler from turning masks back into branches. The AES S-box circuits in [aes_sbox_ct.h](src/aes_sbox_ct.h) have no generator: they are the published listings gate for gate, and `test_primitives` checks both on all 256 bytes. The code for the AES instructions of the CPU stays in its two files, and the code for the SHA instructions in its two, the only ones compiled with the flags for those instructions (section 11.3). The canonical form of a phrase is computed in constant time as well (section 7.1). In `phrase_scan` and what it calls in [src/text.cpp](src/text.cpp), nothing that comes from the phrase is the condition of an `if`, a `?:`, an `&&` or an `||`, the bound of a loop or an index; there is no `/` and no `%` at all, also where both operands are public, because a compiler may make a division instruction of it (steps are halved with a shift, Hangul is divided by multiplication); a table is read from its first entry to its last; a mask that chooses between two 64-bit values is widened by a shift (`sel64`) and not narrowed to one bit, of which gcc makes a conditional jump; and a count is kept by subtracting a mask, not by adding one bit of it. `ct_valgrind` runs this code with a secret phrase, and `ct_branches` fails on a division instruction in it. [test/text_reference.cpp](test/text_reference.cpp) is the plain normaliser that the tests compare with; it changes only together with a new format. Out of scope by design: Argon2id (its second half pass addresses memory by data), and `unpad16`, which runs after authentication on a length that is public.
- **Secrets are wiped.** `KeyInput`, `KeyMaterial`, `Aes256`, `Sha256` (and so `Hmac256` and `HappyAesCipher`) and `Blake2b` zeroise their key material, round keys and HMAC pad states in their destructors with `wipe` (which is `explicit_bzero`, `memset_s` on macOS and `SecureZeroMemory` on Windows); the key-file parser, the phrase confirmation copy and the Argon2 intermediates (including the 2 GiB table) are wiped before they go out of scope. A destructor uses `wipe` and never a plain store, which the compiler drops for an object whose life ends there. The tweaks (the ring of a large file with `locked_free`), the stack of every thread that computed them (by the thread, before it ends), the bit planes inside `Aes256::layer`, the round keys that `Aes256::setkey` expands before it keeps them in the form of the code that runs, K inside `derive_keys` and the padding removed by `unpad16` are wiped as well (section 12 has the list), and the data buffer wipes itself when `main` is done with it. The one buffer that holds the user's data is therefore the only place where plaintext exists, and only for as long as it is needed. Keep new code holding key material or plaintext inside one of these types, or wipe it explicitly.
- **Secrets are kept out of stdio and `std::string`.** The phrase is a `SecretBuf` (a vector with `LockedAllocator`: private pages, `mlock`ed best effort, excluded from dumps, wiped and unmapped when freed) read byte by byte with `read(2)` (on Windows with `ReadFile`, or `ReadConsoleW` into a locked buffer); the key file is read by `readsecretfile` into a `SecretBuf` as well. A `std::string` keeps short contents inside the object, where no allocator can wipe it, and `getchar` and `fopen` leave copies in library buffers, so none of them may hold a secret. [test/residue_core.cpp](test/residue_core.cpp), run by `test_e2e` through the scan binary `happyaes_scan` (whose `exit_process` calls it) and, in a native dynamic build, preloaded into the real binary, searches the finished process for the phrase, the keys, what is derived from them and the plaintext, and the test fails if any is left.
- **Making a release.** A release is a version tag and a GitHub Release with five binaries (Linux x86-64 and arm64, static PIEs; macOS, one universal file for arm64 and x86-64, ad hoc signed with the hardened runtime; Windows x86-64 and arm64, built with MSVC and their runtime linked in), their SBOMs, the book and `SHA256SUMS`; four binaries and four SBOMs, without the macOS binary, when `CI_MACOS` is `false` at the tag, and the book of the latest earlier release, unchanged, when `CI_BOOK` is `false` at the tag; the notes then say so: on a branch, set `PACKAGE_VERSION`, the titles of the documents and a section of [CHANGELOG.md](CHANGELOG.md), and bring the book in step with the documents (`doc/book/build.sh check`, `sync` and `pdf`); run the whole local check list of [TESTING.md](TESTING.md) section 1 (`tools/check_local.sh`) from a clean tree; push the branch, wait until [build.yml](.github/workflows/build.yml) has passed it (and `constant-time.yml` and `unicode.yml` when it started them), and merge it into `main`, whose run then skips the code that passed; then tag. A dry run of the release workflow is needed only when `release.yml` or a build command of the release changed: `build.yml` has the five release builds with the same commands. The tag runs [release.yml](.github/workflows/release.yml), which checks that `build.yml` passed the code of the tagged commit, builds the Linux binaries with `-DHAPPYAES_STATIC=ON`, the macOS binary with the preset `universal` and the Windows binaries with MSVC natively on their runners, runs the tests on them, opens the files of every binary with every other, makes the SBOMs with [tools/gen_sbom.sh](tools/gen_sbom.sh), attests the build provenance and the SBOM of each binary, builds the book from the tagged commit and attests it (or carries the earlier book, after checking its attestation), and publishes the release. The skill make-release ([.github/skills/make-release/SKILL.md](.github/skills/make-release/SKILL.md)) has the commands and what to do when something fails; keep the two in step. Never move or reuse a published tag.

## 11. Platforms

### 11.1 Decisions that stay

| Topic | Decision |
|---|---|
| Build system | CMake only (3.16; the presets need 3.21). C++11, extensions off, 64-bit only (`static_assert(sizeof(void *) == 8)`), `-O2` and no `-DNDEBUG` |
| Targets | Linux on x86-64 and arm64 with GCC or Clang, macOS 11 or later on arm64 and x86-64 with Apple clang (one universal file for both, as released, or one architecture), and Windows on x86-64 and arm64 with MSVC (MinGW-w64 GCC also builds it). [common.h](src/common.h) stops the compilation for any other system or architecture, and [CMakeLists.txt](CMakeLists.txt) stops the configuration; the one exception is the s390x test build (`HAPPYAES_BIG_ENDIAN_TEST`), which is not a target of a release |
| How arm64 is built | Linux: cross-built on x86-64 with the preset `arm64` and tested under QEMU user mode, or built natively on an arm64 Linux machine with the preset `ci`. Windows: natively on the `windows-11-arm` runner |
| How macOS is built | With Apple clang on the macOS runners (`macos-26` arm64, `macos-15-intel`), the preset `universal` (and `ci` for the sanitizers), where it runs; the local machine has no macOS SDK, so nothing of it is compiled there |
| How Windows is built | With MSVC on the Windows runners (x86-64 and arm64), where it runs; locally the preset `mingw-x86_64` compiles and links the Windows code with MinGW-w64, and nothing of it runs |
| Operating system code | Only in [platform.h](src/platform.h) with [platform_posix.cpp](src/platform_posix.cpp) (Linux, macOS; what differs on macOS is marked `__APPLE__`) or [platform_win32.cpp](src/platform_win32.cpp) (Windows). No other source file includes an OS header or stdio for a secret; every message goes through `write_message` |
| Text | UTF-8 inside the program: phrase, file names, messages. The program never calls `setlocale`, so `tolower`, `strtoull` and `snprintf` behave the same everywhere |
| Data | Bytes. Plaintext and the binary container are never translated: a CR LF text file decrypts to the same CR LF file |
| Text the program writes | The armor, with LF only (equal containers give equal text) |
| Text the program reads | Key file, armor and phrase are accepted with every line ending and in the common encodings (sections 6.3, 6.2 and 7) |
| File names | Never normalised: Linux passes the bytes to the kernel, macOS and Windows hand the name to the system as given |
| Phrase | One canonical form, part of the file format (section 7.1). Anything that changes the bytes of a phrase is a format change |
| File format | 1.0.0, byte-identical on every system and architecture, big-endian s390x included. `test/format-1.0.0/*` and `hello.haes` must decrypt with every build, and the files of each build must open with every other ([TESTING.md](TESTING.md), section 6) |
| AES-256 | One portable implementation, bitsliced and constant-time, on both architectures. Next to it the AES instructions of the CPU, in a build that has the code for them (`HAPPYAES_HW_AES`, ON by default) and on a CPU that has them: AES-NI on x86-64 and the ARMv8 Cryptography Extensions on arm64 (every Apple silicon Mac). Which one runs is decided when the program runs, at every `Aes256::setkey`; both give the same bytes, so a file does not depend on it |
| SHA-256 | The same: one portable implementation, constant-time, and the SHA instructions of the CPU in a build that has the code for them (`HAPPYAES_HW_SHA`, ON by default) and on a CPU that has them: the SHA extensions on x86-64 (Intel from Ice Lake and the Atom cores from Goldmont, AMD from Zen) and the ARMv8 Cryptography Extensions on arm64 (every Apple silicon Mac). The CPU is asked once per run; both give the same bytes |
| Threads | The main thread runs the program. For a file of 256 KiB or more, up to four more threads compute the tweaks of the cipher ahead of the chain: one fewer than the CPUs that the process may use, none on one CPU. The bytes of a file do not depend on them, and if the system gives fewer threads, or none, the main thread computes the rest (section 5.3) |
| Where it is verified | On the local machine first: Linux x86-64 natively, Linux arm64 and s390x under QEMU user mode, the Windows code compiled and linked with MinGW-w64. Then on the runners: Linux, macOS and Windows natively on both architectures, on every push of code (`build.yml`) and for a release ([TESTING.md](TESTING.md)) |
| KDF side channel | Argon2i, what a phrase goes through when nothing asks, addresses its memory independently of the phrase. Argon2id (`argon2id`) takes about a quarter of the time, and its data-dependent addressing is documented ([ANALYSIS.md](ANALYSIS.md), the section on the phrase) |

### 11.2 What the platform layer does per system

| Function | Linux ([platform_posix.cpp](src/platform_posix.cpp)) | macOS ([platform_posix.cpp](src/platform_posix.cpp), `__APPLE__`) | Windows ([platform_win32.cpp](src/platform_win32.cpp)) |
|---|---|---|---|
| `secure_zero` (backs `wipe`) | `explicit_bzero` | `memset_s` | `SecureZeroMemory` |
| `os_random` | `getrandom`, repeated until all bytes are there | `getentropy`, 256 bytes a call, repeated until all bytes are there | `BCryptGenRandom` (the system preferred generator) |
| Files | POSIX, `O_CLOEXEC`; input: a directory is refused, a regular file reports its size; output through a file without a name in the target's directory (`O_TMPFILE`, mode 0600), which `close_file` flushes to the disk (`fsync`; a failure is error 2, but for `EINVAL`, the answer of a file system that cannot flush) and then gives the name `.happyaes.tmp.XXXXXX` (`linkat` through `/proc/self/fd`, or with `AT_EMPTY_PATH`), and which `commit_output` makes the target (`rename`, then `fsync` of the directory, best effort), so that a process that is ended while it writes, by SIGKILL as well, leaves no file; where `O_TMPFILE` or `/proc` is not there, through `mkstemp` of that name and `rename`; a symbolic link is refused (`O_NOFOLLOW`), a target that is no regular file is opened directly only when it is a device (`/dev/null`) or a FIFO that belongs to the caller or to root (looked at with `lstat` before the open, which waits for a reader, and with `fstat` after it); while the temporary file has its name, a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGXFSZ and SIGXCPU removes it and lets the signal take its default action (a signal that is ignored or caught already is left alone) | as on Linux, but there are no files without a name: the output goes through `mkstemp` of the name `.happyaes.tmp.XXXXXX` and `rename` from the start, with the same flush (`F_FULLFSYNC`, or `fsync` where the file system does not have it) and the same signal handler | `CreateFileW`, binary; output through a random name in the target's folder (`CREATE_NEW`) and `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, after `FlushFileBuffers` in `close_file`; from its creation until `close_file` the temporary file carries the mark that deletes it with its last handle (`SetFileInformationByHandle`, `FileDispositionInfo`), so that the system removes it when the process is ended while it writes; a link is refused by looking at the handle (`FILE_FLAG_OPEN_REPARSE_POINT`), a console or pipe is opened directly; a new file inherits the access list of its folder |
| `same_file` | `stat` of both names: `st_dev` and `st_ino` | as on Linux | `GetFileInformationByHandle`: volume serial and file index |
| `readable_by_others` | `stat`: a regular file with the read bit of the group or of others | as on Linux | false: the access control list is not examined |
| `cpu_has_aes` | x86-64: CPUID leaf 1, ECX bit 25 (`__get_cpuid`). arm64: bit 3 (`HWCAP_AES`) of `getauxval(AT_HWCAP)` | x86-64 (Intel Macs): as on Linux. arm64: `sysctl hw.optional.arm.FEAT_AES`; where macOS 11 does not have that name, true (every arm64 CPU that macOS runs on has the instructions) | x86-64: `__cpuid` with MSVC, `__get_cpuid` with MinGW. arm64: `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)` |
| `cpu_has_sha256` | x86-64: CPUID leaf 7, EBX bit 29 (`__cpuid_count`), and leaf 1, ECX bits 9 (SSSE3) and 19 (SSE4.1), which the code uses as well. arm64: bit 6 (`HWCAP_SHA2`) of `getauxval(AT_HWCAP)` | x86-64 (Intel Macs): as on Linux. arm64: `sysctl hw.optional.arm.FEAT_SHA256`; where macOS 11 does not have that name, true | x86-64: `__cpuid` and `__cpuidex` with MSVC, `__get_cpuid` and `__cpuid_count` with MinGW. arm64: `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)`, which stands for the AES, SHA-1 and SHA-256 instructions together |
| `usable_cpus` | the CPUs the process may run on (`sched_getaffinity`), else `sysconf(_SC_NPROCESSORS_ONLN)` | `sysctl hw.activecpu` | the CPUs of the affinity mask of the process in its processor group (`GetProcessAffinityMask`), else `GetSystemInfo` |
| `available_memory` | `MemAvailable` of `/proc/meminfo` (or `_SC_AVPHYS_PAGES`), what `memory.max` leaves above `memory.current` in every cgroup (v2) from the process's own up to the root, and the `RLIMIT_AS` and `RLIMIT_DATA` limits; the smallest of them | the free, inactive and purgeable pages (`host_statistics64`) times the page size (`host_page_size`), and the `RLIMIT_AS` and `RLIMIT_DATA` limits; the smallest of them | the smaller of free physical memory, the free commit limit and the memory limit of the job object the process is in |
| `harden_process` | arm64: DIT on where `HWCAP` bit 24 says the CPU has it; `RLIMIT_CORE` 0; `PR_SET_DUMPABLE` 0 | arm64: DIT on where `sysctl hw.optional.arm.FEAT_DIT` says the CPU has it; `RLIMIT_CORE` 0; `ptrace(PT_DENY_ATTACH)` | a restrictive access list on the own process and its main thread (and on every thread that `start_thread` makes), four mitigation policies, no crash dialog; arm64: DIT on by trying the instruction (section 11.3) |
| `start_thread`, `join_thread` | `pthread_create` on a stack of 256 KiB that the layer maps itself, with a guard page below it, `MADV_DONTDUMP` and `mlock` best effort (glibc keeps the stacks of ended threads for the next ones); the thread switches on DIT (arm64), runs, and wipes its stack below its first frame before it ends; `join_thread` joins it and unmaps the stack | as on Linux, without `MADV_DONTDUMP` | `CreateThread` with 1 MiB reserved, suspended until it has the access list of the main thread; the thread switches on DIT (arm64), locks a window of its stack (`lock_stack`), runs, and wipes the window (`scrub_stack`) before it ends; `join_thread` waits for it and closes the handle |
| `pause_cpu`, `yield_thread` | `pause` (x86-64) or `yield` (arm64); `sched_yield` | as on Linux | `_mm_pause` or `__yield`; `SwitchToThread` |
| `exit_process` | `_exit`; in the scan build `residue_scan_at_exit` first | as on Linux | `TerminateProcess` of the own process; in the scan build `residue_scan_at_exit` first |
| `secure_alloc`, `secure_free` | `malloc` below 64 KiB, an anonymous private mapping with `MADV_DONTDUMP` from 64 KiB on; the whole block wiped before `free` or `munmap` | as on Linux, without `MADV_DONTDUMP` (macOS has none; no core file is written) | `malloc` below 64 KiB, `VirtualAlloc` from 64 KiB on, registered with Windows Error Reporting as excluded from dumps (`WerRegisterExcludedMemoryBlock`); wiped before it is released |
| `locked_alloc`, `locked_free` | whole pages of an anonymous private mapping with `MADV_DONTDUMP`, `mlock` best effort; wiped, unlocked and unmapped | as on Linux, without `MADV_DONTDUMP` | whole pages of `VirtualAlloc`, `VirtualLock` best effort after raising the working set; wiped, unlocked and released |
| `lock_memory` | `mlock` of the pages, undone if it fails | as on Linux | `VirtualLock` of the pages, with the working set raised first |
| `secret_map` | `memfd_secret` (Linux 5.14 and later; system call 447 where the headers lack it) for 1 MiB and more, when `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK` allows the size; every page touched once under a SIGBUS handler, so that a refusal shows there; null otherwise | null: macOS has no such mapping | null: Windows has no such mapping |
| `lock_required`, `argon2i_requested`, `argon2id_requested` | `getenv` of `HAPPYAES_REQUIRE_LOCK`, `HAPPYAES_ARGON2I`, `HAPPYAES_ARGON2ID`; true for exactly `1` | as on Linux | `GetEnvironmentVariableW` of the same names; true for exactly `1` |
| `lock_stack`, `scrub_stack` | an `alloca` window of 256 KiB (a quarter of `RLIMIT_STACK` when that is smaller, halved down to four pages when the lock fails), locked below the frame of `main`, and wiped before the process ends | as on Linux | `_alloca`, the same window; the stack base comes from `VirtualQuery` |
| `read_secret_line` | `termios` without echo (restored by a destructor, and by a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP that also flushes the typed input; echo goes off again after SIGCONT; a signal that is ignored or caught already is left alone), `read(2)` to LF or end of input, of which 16002 bytes at most are kept; nothing is read when the echo cannot be switched off | as on Linux | console: no echo (nothing is read when `SetConsoleMode` refuses), `ReadConsoleW` into a locked, wiped buffer of as many code units as bytes are kept, UTF-16 to UTF-8 by `utf16_to_utf8` (constant time; an unpaired surrogate is refused by `canonical_phrase`), a line that starts with Ctrl+Z is the end of the input; pipe or file: `ReadFile`, bytes as they are, 16002 at most kept |
| Arguments | the bytes of `argv` | as on Linux | `wmain` (MinGW: `-municode`), converted to UTF-8; an unpaired surrogate is error 4 |
| `write_message` | bytes to stdout and stderr | as on Linux | `WriteConsoleW` when the handle is a console, UTF-8 bytes when redirected |

### 11.3 Facts and pitfalls

The code keeps to these facts.

**Every system.** `long` is 64 bits on Linux and macOS and 32 bits on Windows, so text is parsed with `strtoull` and `strtoll` and counts are `uint64_t` with `PRIu64`, and a count of the armor does not depend on the size of `long`. Sizes computed from the size of a file go through `checked_add` and `checked_mul`. A static build (`-DHAPPYAES_STATIC=ON`) links with `-static-pie`: CMake puts `-pie` after the link options, and `-pie` after `-static-pie` makes a dynamic executable, so the flag is passed with the libraries; only `happyaes` and `happyaes_scan` are static (Valgrind and the preloaded residue scan need the dynamic loader, so the test programs stay dynamic and the preload scan is left out of a static build); the `hardening` test checks that a static build has no interpreter and needs no library, and the SBOM lists the static archives that went in.

**The AES instructions.** The code for them is one file for an architecture, [aes_x86.cpp](src/aes_x86.cpp) and [aes_arm.cpp](src/aes_arm.cpp), and the compiler flag for the instructions is set on that file only, so that no other code of the program can come to hold an instruction that a CPU may lack; `aes_x86.cpp` uses SSE2, which every x86-64 CPU has, and nothing else besides. The flags, from [CMakeLists.txt](CMakeLists.txt):

| File | GCC and Clang (Linux, MinGW) | Apple clang (macOS) | MSVC |
|---|---|---|---|
| `aes_x86.cpp` | `-maes` | `-Xarch_x86_64 -maes`: in a universal build the flag goes to the x86-64 half only | none: the intrinsics need no flag |
| `aes_arm.cpp` | `-march=armv8-a+aes`, or `-march=armv8-a+crypto` for a compiler with which the AES intrinsics do not compile under the first. The build finds out by compiling them: GCC before 12 takes `+aes` as a flag and has the AES intrinsics of `arm_neon.h` under `+crypto` | none: the instructions are in its baseline for arm64; the build compiles the intrinsics without a flag and stops if they do not compile | none: the instructions are in its baseline for arm64 |

`aes.cpp` gets the definition `HAPPYAES_HW_AES` and then calls the code only when `cpu_has_aes()` (section 11.2) says that the CPU has the instructions. On a CPU that has the instructions the portable code runs only where a test asks for it, so `-DHAPPYAES_HW_AES=OFF` is the build that runs the whole suite on the portable code, and the unit tests run the portable code next to the instructions in every build ([TESTING.md](TESTING.md), section 1). On arm64, AESE and AESD add the round key before SubBytes and ShiftRows, so `aes_arm.cpp` adds the last round key of the cipher apart.

**The SHA instructions.** The same holds for SHA-256: the code is [sha256_x86.cpp](src/sha256_x86.cpp) and [sha256_arm.cpp](src/sha256_arm.cpp), behind [sha256_hw.h](src/sha256_hw.h), with the flags on those files only:

| File | GCC and Clang (Linux, MinGW) | Apple clang (macOS) | MSVC |
|---|---|---|---|
| `sha256_x86.cpp` | `-msha -mssse3 -msse4.1` | each of them after `-Xarch_x86_64`: in a universal build the flags go to the x86-64 half only | none: the intrinsics need no flag |
| `sha256_arm.cpp` | `-march=armv8-a+sha2`, or `-march=armv8-a+crypto` for a compiler with which the SHA-256 intrinsics do not compile under the first (GCC before 12) | none: the instructions are in its baseline for arm64; the build compiles the intrinsics without a flag and stops if they do not compile | none: the instructions are in its baseline for arm64 |

`sha256.cpp` gets the definition `HAPPYAES_HW_SHA` and then calls the code only when `cpu_has_sha256()` says that the CPU has the instructions; it asks once per run. The x86-64 code also uses SSSE3 (`pshufb`, `palignr`) and SSE4.1 (`pblendw`), which every CPU with the SHA extensions has; `cpu_has_sha256` asks for them too. SHA256RNDS2 keeps the state as the words a, b, e, f in one register and c, d, g, h in the other, so the code converts the state on the way in and out. On arm64 SHA256H and SHA256H2 take the state as a, b, c, d and e, f, g, h. Valgrind (3.26) reports no SHA extensions in CPUID to the program that it runs on x86-64 and stops at the instruction, so `ct_valgrind` checks the portable SHA-256 there.

**Threads.** The threads that compute tweaks ahead are made by the platform layer (`start_thread`), so that each has a stack that is locked best effort, excluded from dumps where the system allows it, and wiped by the thread itself before it ends: Memcheck marks the stack of an ended thread as not addressable, and glibc gives the stack of an ended thread to the next one. The thread sets DIT on arm64 (the bit belongs to the thread), and on Windows it gets the access list of the main thread before it runs. A thread that waits for the chain or for another thread pauses the CPU 64 times and then gives up its time slice. The build with `HAPPYAES_TSAN` runs the tests, the end-to-end test among them, under ThreadSanitizer; on Ubuntu 24.04 ThreadSanitizer needs `vm.mmap_rnd_bits` at 28, which the job `tsan` of `build.yml` sets.

CMake asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`) and not `CMAKE_SYSTEM_PROCESSOR`, which names the machine of the build. A universal macOS build compiles every file for both architectures, so it gets both files of the code for the AES instructions; each is empty for the architecture that is not its own. The Windows arm64 code runs only on its runner.

**x86-64.** `-fcf-protection=full` puts IBT and shadow stack markers in the GNU property note, which the `hardening` test requires. `__get_cpuid` of `<cpuid.h>` asks for leaf 1; the bit is ECX bit 25.

**arm64.**
- Linux: the GNU property note carries the BTI marker only if every input has it, and a CPU with BTI stops a program with the marker at the first indirect branch into code without landing pads. So arm64 never links with `-z force-bti`: a static build with a C library built without BTI (Ubuntu 22.04 and 24.04, the release runners) has no marker. `harden.cmake` links a small probe program as the program is linked and sets `HAPPYAES_BTI` to whether it gets the marker; the `hardening` test requires the marker exactly when `HAPPYAES_BTI` is ON, and `bti` landing pads and `paciasp` in the code always (`-mbranch-protection=standard`). It reads the code with the objdump of the target (`aarch64-linux-gnu-objdump` in a cross build).
- DIT (ARMv8.4) is switched on with `msr dit, #1`, written as the number `0xd503415f` because older assemblers do not know the name; without the feature the instruction is undefined, so on Linux `HWCAP` bit 24 is asked first, and on macOS `sysctl hw.optional.arm.FEAT_DIT`. The bit belongs to the thread: `harden_process` sets it for the main thread and `start_thread` for every other, and the program never clears it. Windows has no feature bit for DIT, does not let a program read the ID register, and its registry copy of that register says "absent" on the runner's virtual machine while the CPU has it; so `enable_dit` in `platform_win32.cpp` tries the instruction (`__emit`, MSVC arm64 only) under SEH and ignores an illegal-instruction exception. `test_primitives` reads the bit back (`_ReadStatusReg`); with `HAPPYAES_EXPECT_DIT=1`, which the jobs on `windows-11-arm` set, a bit that is not set fails.
- Page sizes other than 4 KiB occur on arm64 kernels; the platform layer asks `sysconf(_SC_PAGESIZE)` and rounds every mapping, lock and stack window to it.

**macOS.**
- `RLIMIT_AS` and `RLIMIT_DATA` cannot be lowered below the mapped address space (`EINVAL`), so error 7 under a limit cannot be tested there. `available_memory()` is an estimate, and a loaded Mac can get a false error 7 (a decision: the check stays strict).
- There are no files without a name (`O_TMPFILE`) and no `/proc`: the output carries its temporary name from the start, which `kill -9` leaves behind. There is no seccomp filter, so the test of a kill at the moment the program starts to write is skipped.
- The program is signed after the link (`codesign --force --options runtime`, ad hoc unless `HAPPYAES_CODESIGN_IDENTITY` names one, which adds `--timestamp`) and with no entitlements, so no `get-task-allow`. `otool` and `nm` look at the slice of the host in a universal file unless `-arch all` is given; the `hardening` test passes it.
- Fortify level is 2; PIE and a stack that is not executable are the default of Mach-O. The Linux-only flags (`-fstack-clash-protection`, `-fcf-protection`, `-mbranch-protection`, the `-z` options) are set on Linux only.
- `memset_s` needs `__STDC_WANT_LIB_EXT1__` before the first header; `getentropy` gives at most 256 bytes a call.
- Apple clang has the arm64 AES and SHA-256 instructions in its baseline, so `aes_arm.cpp` and `sha256_arm.cpp` get no flag; `-maes` and `-msha -mssse3 -msse4.1` reach the x86-64 half of a universal build only through `-Xarch_x86_64`. `hw.optional.arm.FEAT_AES`, `hw.optional.arm.FEAT_SHA256` and `hw.optional.arm.FEAT_DIT` exist from macOS 12 on.
- A universal build is the preset `universal` (`arm64;x86_64`, deployment target 11.0); each runner type runs its own slice natively, and the release interop opens the files on both.
- The runners refuse every debugger, so that `PT_DENY_ATTACH` keeps one out cannot be observed there.

**Windows.**
- Link `bcrypt` and `advapi32` (and `psapi` for the tests that read the working set); MSVC and MinGW link the C and C++ runtime statically (`/MT`, `-static`), so no DLL travels with the program.
- Functions that older systems lack (`CreatePseudoConsole`, `SetProcessMitigationPolicy`, `WerRegisterExcludedMemoryBlock`) are looked up at run time; the pointer is made with `memcpy` from the `FARPROC`, which keeps MSVC (C4054) and gcc (`-Wcast-function-type`) quiet.
- `VirtualLock` is limited by the minimum working set: on `ERROR_WORKING_SET_QUOTA` the minimum and maximum are raised by the size plus 256 KiB (`SetProcessWorkingSetSize`, allowed for a user, commits nothing) and the lock is tried again. The arena is `VirtualAlloc(MEM_COMMIT)`: a failed commit is `bad_alloc`, error 7.
- A job object with a process memory limit is how `RLIMIT_AS` is imitated, in the test harness (assigned while the child is suspended) and in `available_memory`.
- The stack base comes from `VirtualQuery` (`AllocationBase`): `GetCurrentThreadStackLimits` is not declared by the MinGW headers. The x64 home space of the callees (32 bytes) lives in the frame of `scrub_stack` and is not wiped, which is why its test allows 80 bytes there.
- The runner's token has SeDebugPrivilege enabled, which bypasses the access list of the process: a check of it must disable the privilege in the checking process first.
- MSVC `/W4` reports conversions (`int` to `char`, `uint32_t` to `uint8_t`) that gcc and clang do not; `sscanf` and `getenv` need `_CRT_SECURE_NO_WARNINGS` in the test code.
- MSYS2's MINGW64 is deprecated: the `windows-mingw` job of `build.yml` uses UCRT64.
- Windows PowerShell 5.1 and `cmd.exe` change a piped phrase before the program sees it ([README](README.md), [TESTING.md](TESTING.md) section 4).

**Big endian.** The program reads and writes the format byte by byte, so it does not depend on the byte order of the CPU. The s390x test build (`HAPPYAES_BIG_ENDIAN_TEST`, the preset `s390x`, cross-built with [cmake/s390x-linux-gnu.cmake](cmake/s390x-linux-gnu.cmake)) shows it: under QEMU the unit tests pass and the files of the s390x and x86-64 builds open with both. It has the portable AES and SHA-256 only, no hardening test, and no end-to-end test (QEMU sets no address-space limit on a child, and the residue scan looks for the little-endian form of some marks).

**The cross build and QEMU.** [cmake/aarch64-linux-gnu.cmake](cmake/aarch64-linux-gnu.cmake) uses the cross compiler of the distribution (Debian and Ubuntu: `g++-aarch64-linux-gnu`, which brings its C library in `/usr/aarch64-linux-gnu`) and sets `qemu-aarch64 -L /usr/aarch64-linux-gnu` as the emulator through which CTest starts the test programs. The programs that `test_e2e` starts in turn (`happyaes`, `happyaes_scan`, the shell of a control) go through the kernel's `binfmt_misc` entry for arm64 (`qemu-user-binfmt`), which finds the C library through `QEMU_LD_PREFIX`, set by the test preset `arm64`. Under QEMU user mode:
- the address-space limit of a child is not enforced, so `test_e2e` runs with `--no-address-limit` and "error 7 with too little memory" is skipped;
- the preloaded residue scanner is shown a shell of the build machine as its control, so it is left out of a cross build, and only the scan binary scans;
- Valgrind does not run, so `ct_valgrind` is not built, and timings mean nothing, so `ct_timing` is not run: on arm64 both need a native arm64 machine, such as the arm64 runners of `constant-time.yml`;
- `memfd_secret` is not available, and `test_primitives` says that `secret_map` is skipped;
- what the CPU reports through `HWCAP` is what QEMU emulates, so the AES and SHA instructions and DIT are those of the emulated CPU, not of a real one.

## 12. Memory, process and build hardening

How the program keeps secrets from leaving the process, and how that is checked. What it does for a user is in the [README](README.md); the threat model is in [SECURITY.md](SECURITY.md).

**Containers.** `Buf` is `std::vector<uint8_t, SecureAllocator>`: it wipes the whole block on release, and blocks of 64 KiB and more get their own mapping (excluded from dumps). `SecretBuf` uses `LockedAllocator`: private pages, locked best effort, excluded from dumps, wiped and unmapped on release; it holds the phrase, the key file text, the Argon2 input and output, and the cells of the normaliser. Neither is a `std::string`, whose short-string buffer lives inside the object and cannot be wiped. The Argon2 table is a `memfd_secret` mapping where the kernel and the lock limit allow it, otherwise a `secure_alloc` mapping that is locked when the limit allows it and then zeroed; it is wiped and unmapped on every way out.

**Errors unwind.** `errorexit` reports and throws `ExitError{code}`; `main` runs everything in one `try` and passes the code to `exit_process` (`bad_alloc` is error 7). Never call `exit` on an error path: it skips the destructors that wipe keys, cipher state and data. Only `main` and the tests catch `ExitError`.

**No stdio for secrets.** The phrase is read straight into a `SecretBuf` and the key file through the same wiped buffer; no library buffer keeps a copy. `decode_text` works in place for the same reason.

**The stack.** `lock_stack` touches and locks a 256 KiB window below `main` (halved down to four pages when the lock limit is small), which covers every local of the program (keys, the AES key schedule of about 1.4 KiB, the tweaks, the HMAC pad states, the hash blocks, the Argon2 blocks), and is never unlocked. `scrub_stack` wipes the same window before `main` returns, because which temporaries and spilled registers a compiler leaves behind cannot be audited from the source. `run` is `noinline`, so its frame and those it calls lie in that window. Then `exit_process` ends the process with `_exit`: the vector registers can still hold plaintext (glibc copies through them) and exit-time code, such as the dynamic linker's resolver for a lazily bound symbol, would save them on the stack after the wipe. A change near `scrub_stack` is followed by the residue test, several times ([TESTING.md](TESTING.md), section 3). A thread that computes tweaks has a stack of its own (section 11.3), which it wipes before it ends: on Linux and macOS from its first frame down to 16 KiB above the end of the stack, a margin for the frames of the wipe itself; on Windows the window of `scrub_stack`.

**The secrets of a container.** What exists for one container, and where it ends:

| Secret | Held in | Wiped by |
|---|---|---|
| K: the 32 bytes of the key file, or of Argon2 for a phrase | `KeyInput::key`; a local of `derive_keys`; the `SecretBuf` that `argon2` returns | `~KeyInput`; `wipe` before `derive_keys` returns; `wipe` and the allocator of the `SecretBuf` |
| The phrase, its line and its cells | `KeyInput::phrase` and the buffers of `read_secret_line`, `getphrase` and `phrase_scan` | their `LockedAllocator` |
| The Argon2 table, its initial hash and its blocks | `Arena`, locals of `argon2` and `compress` | `secure_free` (2 GiB), `wipe` of every intermediate |
| The AES key, the tweak key, the MAC key, the mask of the length byte | `KeyMaterial`; the HMAC output of `derive_keys` that is not kept | `~KeyMaterial`, every member with `wipe`; `wipe` before `derive_keys` returns |
| The round keys: bit masks (portable code), or the round keys of the cipher and of its inverse (AES instructions) | `Aes256` | `~Aes256`, all three arrays, also the ones that are not in use; `setkey` wipes them before it sets a key, and wipes the expanded key it worked from |
| The HMAC states keyed with K, with the tweak key and with the MAC key | `Hmac256`, two `Sha256` each, and the copies that `mac` makes | `~Sha256`; `Sha256::block` wipes its message schedule |
| The tweaks of two pairs of blocks; for a file of 256 KiB or more the tweaks of up to ten chunks of 16 KiB | a local of the cipher; the ring, in locked memory | `wipe` before the function returns; `locked_free` when the file is done |
| What a thread that computed tweaks left on its stack | its stack | the thread, before it ends (section 11.3) |
| The bit planes and temporaries of a pass; the four words of `block` | locals of `Aes256::layer` and `Aes256::block` | `wipe` before the function returns |
| The padding that `unpad16` removes; the stale tail and the tag after decryption | the data buffer | `wipe` in `unpad16` and in `unseal` |

`test_primitives` checks what the destructors of `HappyAesCipher` and `KeyMaterial` leave: two objects made with different keys must be the same bytes afterwards. The residue scan looks for these values in the finished process ([TESTING.md](TESTING.md), section 3).

**Best effort, silent.** Locking limits differ by distribution and by account. Every hardening call may fail and is then ignored; the tests skip below a limit. What cannot be locked (the data buffer, the 2 GiB table without a large limit or `memfd_secret`) can be swapped (`requirelock` or `HAPPYAES_REQUIRE_LOCK=1` makes the table an error, level 15): encrypted swap is the remedy, and hibernation writes all of RAM, locked or not.

**Process hardening.** On Linux `harden_process` sets `RLIMIT_CORE` to 0 and clears the dumpable flag (`PR_SET_DUMPABLE`), so no core file is written and a debugger or another process of the same user cannot attach or read the memory through `/proc`. On macOS it sets `RLIMIT_CORE` to 0 and calls `ptrace(PT_DENY_ATTACH)`, and the program is signed with the hardened runtime and without `get-task-allow`, which refuses a debugger and injected libraries. On Windows it replaces the access lists of the process and of its main thread (and `start_thread` that of every other thread) by one entry that gives the owner only `PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` and `SYNCHRONIZE` (thread: the matching thread rights), plus an OWNER RIGHTS entry that grants `READ_CONTROL` only (so a debugger or dump tool of the same user cannot read it, and the owner cannot rewrite the list), sets the mitigation policies for dynamic code, extension points (AppInit DLLs, global hooks), remote images and child processes, and switches off the crash dialog; secret blocks are registered with Windows Error Reporting as excluded from dumps. The strict handle check is left out on purpose: the program closes each handle once, and no thread touches the handles of another, so the gain is small and a crash is worse than a failed call. On arm64 CPUs that have it, the data-independent timing mode (DIT) is switched on (section 11.3). Root, a process with `CAP_SYS_PTRACE`, an administrator and the debug privilege are not stopped; this is a mitigation, not a boundary. `test_primitives` reads the settings back from the system.

**Build hardening** ([cmake/harden.cmake](cmake/harden.cmake); every GCC and Clang flag is tried first and left out if the compiler does not know it; `HAPPYAES_HARDEN=OFF` turns it off). Linux: `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full` (x86-64: IBT and shadow stack) or `-mbranch-protection=standard` (arm64: PAC, and the BTI marker where every input has it; never `-z force-bti`), `-D_FORTIFY_SOURCE=3` (not in Debug, not with the sanitizers), PIE, `-z relro -z now -z noexecstack`; with `HAPPYAES_STATIC=ON` a static PIE. MSVC: `/GS /sdl /guard:cf /Qspectre`, `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /DEPENDENTLOADFLAG:0x800`, and `/CETCOMPAT` on x86-64. macOS (Apple clang): `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` (not in Debug, not with the sanitizers), PIE and a stack that is not executable by default, and the signature with the hardened runtime (`HAPPYAES_CODESIGN`). MinGW: `-fstack-protector-strong`, `--dynamicbase --nxcompat --high-entropy-va`. The `hardening` test reads the finished binary ([cmake/check_hardening.cmake](cmake/check_hardening.cmake)): an ELF PIE, a stack that is not executable, `GNU_RELRO`, `BIND_NOW`, `__stack_chk_fail`, the IBT and SHSTK markers (x86-64) or `bti` and `paciasp` in the code and the BTI marker exactly when the toolchain gives it (arm64), and for a static build no interpreter and no needed library; a PE image with ASLR, high-entropy ASLR, DEP and, built with MSVC, control flow guard; a Mach-O file whose every architecture is a PIE with `___stack_chk_fail`, with the architectures asked for, and with a valid signature that carries the hardened runtime and no `get-task-allow`. So a flag that is passed but does nothing fails.

**Constant time.** `value_barrier` (an empty `asm` that GCC and Clang cannot see through, a volatile read with MSVC) keeps the compiler from turning masks into branches in `ct_equal` (the MAC compare), the key file's hexadecimal decoding (`hex_digit`, branch-free, tested for every byte value) and the masks of the phrase normaliser. The portable AES code is bitsliced, key expansion included: the S-box and its inverse are circuits, and there is no secret-dependent address or branch. The code for the AES and the SHA instructions of the CPU has no table and no branch on key or data to begin with. SHA-256, HMAC, BLAKE2b, the key derivation, the cipher with its tweaks, `pad16` and `seal` work on secrets without a branch or an address that depends on them. The canonical form of a phrase is made with full scans of the Unicode tables, masks and a sort whose comparisons are fixed (section 7.1), and so is the UTF-8 of a line of a Windows console (`utf16_to_utf8`). Argon2i addresses its memory independently of the phrase; Argon2id is not constant-time, by design, and neither is `unpad16`, which runs after authentication on a public length. Verified with Valgrind, a branch report and a timing test ([TESTING.md](TESTING.md), section 5): measured, not proved.
