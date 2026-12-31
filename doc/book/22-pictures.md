# The scheme in pictures {#ch:pictures}

[]{#sec:vi-lead}HappyAES writes and reads one file format, HappyAES 1.0.0: one AES-256 layer on a block of 16 bytes, in CBC mode with a secret tweak for every block. The format is frozen: a change to it needs a new format name and magic.

This document draws the way from the key file or the phrase to the keys, and what happens to a single 16-byte block on its way from plaintext to ciphertext. It shows *where* every byte comes from and *where* it goes; the reasons why the construction is built this way are in @part:security, and the code that does it is described in @part:implementation. All labels, sizes and offsets are read from `src/happyaes_cipher.cpp`, `src/keys.cpp`, `src/container.cpp`, `src/armor.cpp`, `src/sha256.cpp` and `src/aes.cpp`.

In one line, for block number $i$:

```
c_i  =  T_i ⊕ AES_k( m_i ⊕ c_(i-1) ⊕ T_i )          T_2j ‖ T_2j+1  =  HMAC-SHA-256_Ktw( "HappyAES 1.0.0 block" ‖ j )
```

Everything below unpacks that line.


## Vocabulary and glyphs {#sec:vi-0}

| Term | Meaning in this chapter |
|---|---|
| **block** | 16 bytes = 128 bits, the unit the cipher works on: one AES state |
| **column** | 4 consecutive bytes of a block, one column of its AES state; a block has 4, numbered 0..3; column $c$ is bytes $4c$ to $4c + 3$ |
| **pair** | the blocks $2j$ and $2j + 1$, whose two tweaks are the two halves of one HMAC-SHA-256 output |
| $K$ | the 32 bytes that every key of a file is made from: the four keys of the key file, or 32 bytes of Argon2 output for a phrase |
| $k$ | the AES-256 key of a file, 32 bytes |
| $K_{tw}$, $K_{mac}$ | the tweak key and the MAC key of a file, 32 bytes each |
| $\lambda$ | the mask of the length byte of the padding, 1 byte |
| $T_i$ | the tweak of block $i$, 16 bytes |
| **instance** | AES under $k$ between the two XORs of one tweak: what encrypts exactly one block |

Glyphs used in the byte maps:

```
m   plaintext byte              T   tweak byte      (fixed for this block only)
c   chaining byte               A   AES output byte
    (previous ciphertext,       #   a byte that depends on the one followed
     or IV for block 0)         .   a byte that does not
```

## Where block $i$ sits in the file {#sec:vi-1}

### The container {#sec:vi-1-1}

```
offset  0      4      8        24       40
        ┌──────┬──────┬────────┬────────┬────────┬────────┬───┬──────────┬────────────────┐
        │ H A  │ logm │  salt  │   IV   │  c_0   │  c_1   │ … │ c_(n-1)  │      tag       │
        │01 00 │ t p v│  16 B  │  16 B  │  16 B  │  16 B  │   │   16 B   │      32 B      │
        └──────┴──────┴────────┴────────┴────────┴────────┴───┴──────────┴────────────────┘
                        │          │        ▲
                        │          └────────┘  chain value c_(-1); c_(i-1) for block i
                        └── goes into every key
```

Two header fields reach into the cipher: the **salt** is part of every HMAC message that makes a key of the file, and through the tweak key it is in every tweak; the **IV** is the chain value of block 0. Block $i$ is encrypted after block $i-1$ because it needs $c_{i-1}$. Salt and IV are drawn at random inside the sealing routine for every file; an all-zero salt or IV is error 14.

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `48 41 01 00`: `H`, `A`, 1, 0 |
| 4 | 4 | KDF bytes | the log2 of the Argon2 memory in KiB, the passes `t`, the lanes `p`, the variant `v` (0 is Argon2id, 1 is Argon2i) |
| 8 | 16 | salt | random |
| 24 | 16 | IV | random; the chain value $c_{-1}$ |
| 40 | 16 for each block | $c_0 \dots c_{n-1}$ | the ciphertext blocks, $n \ge 1$ |
| after the last block | 32 | tag | HMAC-SHA-256 under the MAC key over every byte before it |

The header is 40 bytes. A message of $b$ bytes has $\lfloor b/16 \rfloor + 1$ blocks, so the smallest container, for a message of 0 to 15 bytes, is 40 + 16 + 32 = 88 bytes.

The four KDF bytes say what a phrase goes through:

| Keys from | Bytes 4 to 7 | Meaning |
|---|---|---|
| a phrase | `15 06 04 01` | Argon2i, 2^21 KiB = 2 GiB, 6 passes, 4 lanes |
| a phrase, with the word `argon2id` | `15 01 04 00` | Argon2id, 2 GiB, 1 pass, 4 lanes |
| a key file | `15 01 04 00` | no KDF runs; the bytes are covered by the tag like the rest of the header |

Decryption accepts only these two sets; any other KDF bytes are error 13 before Argon2 runs.

### The e-mail form {#sec:vi-1-2}

`act=em` writes the same container as text. The container and one end marker, the byte `FF`, are written three bytes to four characters, with a line break after every 60 characters; the tag lines name the format. This is `test/format-1.0.0/hello-phrase.haes`, a container of 232 bytes (10 blocks):

```
                                                                    an empty line
*BEGIN HappyAES 1.0.0 message, valid char: 311                      N = 311 characters follow
                                                                    an empty line
G44101I6107a23DQt3mPRNHVTBFG59YZMA8Y4IcsujnLtpvitubF7IG9Ugjv        60 characters = 45 bytes on a line
D86pOOcaCivePsJyaIxV09x2jMyMqgHNnBlSKwwSwrMdBv:QmZ0wlk2HVWU2
  …                                                                 three more lines of 60
cFr9Ot65nDw                                                         the last 11: 8 bytes
                                                                    an empty line
*END HappyAES 1.0.0 message, CRC: 1186391377                        a CRC-32 over the 233 bytes, as a signed number
                                                                    an empty line
```

```
three bytes          aaaaaaaa bbbbbbbb cccccccc            most significant bit first
four characters      aaaaaa aabbbb bbbbcc cccccc           each a number 0..63

number                0 … 11           12 … 37     38 … 63
character             0 … 9  :  ;      A … Z       a … z
```

For a container of $n$ bytes the count is $N = \lceil 4(n+1)/3 \rceil$: 311 for the 232 bytes above, 119 for the smallest container. The first characters `G441` are the magic: `48 41 01` written as four numbers of six bits, 18, 4, 4, 1. The CRC catches damage in transmission; the tag is the authentication. Everything from here on is about the binary container.

### From the key file or the phrase to the keys {#sec:vi-1-3}

Both ways in end in the same 32 bytes $K$. A key file holds them as four lines of 16 hexadecimal digits. A phrase is brought into its canonical form and goes through Argon2 with the salt of the header, Argon2i by default and Argon2id with the word `argon2id`, and the 32 bytes of its output are $K$. From $K$ on there is one path: HMAC-SHA-256 under $K$ of a label and the salt gives the AES key, the tweak key, the MAC key and the mask of the length byte, and HMAC-SHA-256 under the tweak key gives the tweaks.

```mermaid
flowchart TD
    kf["key file<br/>4 lines of 16 hex digits"]
    ph["phrase<br/>canonical form,<br/>20 to 1000 code points"]
    salt["salt<br/>16 B, random, in the header"]
    a2["Argon2i<br/>2 GiB, 6 passes, 4 lanes<br/>with the word argon2id:<br/>Argon2id<br/>2 GiB, 1 pass, 4 lanes"]
    K["K<br/>32 B"]
    kf -- "32 bytes" --> K
    ph --> a2
    salt --> a2
    a2 -- "32 bytes" --> K

    subgraph underK["HMAC-SHA-256 under K: 4 calls"]
        direction TB
        m1["HappyAES 1.0.0 aes ‖ salt"]
        m2["HappyAES 1.0.0 tweak ‖ salt"]
        m3["HappyAES 1.0.0 mac ‖ salt"]
        m4["HappyAES 1.0.0 pad ‖ salt"]
    end
    K --> m1
    K --> m2
    K --> m3
    K --> m4
    salt -.-> m1
    salt -.-> m2
    salt -.-> m3
    salt -.-> m4

    m1 -- "32 bytes" --> ak["k<br/>AES-256 key"]
    m2 -- "32 bytes" --> tk["K_tw<br/>tweak key"]
    m3 -- "32 bytes" --> mac["K_mac<br/>MAC key"]
    m4 -- "first byte" --> lm["λ<br/>mask of the length byte"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef src fill:#e5e7eb,stroke:#374151
    class kf,ph,salt src
    class a2,K,m1,m2,m3,m4,ak,tk,mac,lm once
```

The four keys then make the tweaks, the blocks and the tag of the file:

```mermaid
flowchart TD
    ak["k<br/>AES-256 key"]
    tk["K_tw<br/>tweak key"]
    mac["K_mac<br/>MAC key"]
    lm["λ<br/>mask of the length byte"]

    subgraph underT["HMAC-SHA-256 under K_tw"]
        direction TB
        tm["HappyAES 1.0.0 block ‖ j<br/>j = pair index, 8 bytes,<br/>most significant first<br/>one call per pair of blocks"]
    end
    tk --> tm
    tm -- "32 bytes" --> D["T_2j ‖ T_2j+1<br/>tweaks of blocks 2j and 2j+1"]

    msg["message"] --> padn["padding"]
    lm --> padn
    padn --> mode["CBC with tweak<br/>around AES-256"]
    ak --> mode
    D --> mode
    mode --> body["c_0 … c_(n-1)"]
    body --> tag["tag<br/>HMAC under K_mac<br/>of header ‖ c_0 … c_(n-1)"]
    mac --> tag
    body --> cont["container<br/>header ‖ c_0 … c_(n-1) ‖ tag"]
    tag --> cont

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class msg src
    class ak,tk,mac,lm,padn,tag,cont once
    class tm,D,mode,body per
```

Grey is what comes in, blue is done once per file, amber for every block or pair of blocks. The five kinds of HMAC message, byte for byte:

```
under K                                           bytes      what is kept of the 32 bytes of output

 ┌──────────────────────┬──────────┐
 │ "HappyAES 1.0.0 aes" │ salt     │                 34      all 32: k
 │ 18 bytes             │ 16 bytes │
 └──────────────────────┴──────────┘
 ┌────────────────────────┬──────────┐
 │ "HappyAES 1.0.0 tweak" │ salt     │               36      all 32: K_tw
 │ 20 bytes               │ 16 bytes │
 └────────────────────────┴──────────┘
 ┌──────────────────────┬──────────┐
 │ "HappyAES 1.0.0 mac" │ salt     │                 34      all 32: K_mac
 │ 18 bytes             │ 16 bytes │
 └──────────────────────┴──────────┘
 ┌──────────────────────┬──────────┐
 │ "HappyAES 1.0.0 pad" │ salt     │                 34      the first byte: λ
 │ 18 bytes             │ 16 bytes │
 └──────────────────────┴──────────┘

under K_tw

 ┌────────────────────────┬─────────────────────┐
 │ "HappyAES 1.0.0 block" │ pair index j        │    28      all 32: T_2j and T_2j+1
 │ 20 bytes               │ 8 bytes, big-endian │
 └────────────────────────┴─────────────────────┘
```

The labels differ in the word after the name of the format, so the keys are outputs of one function under $K$ at different inputs, and every bit of $K$ and of the salt goes into every one of them. The AES key is not a part of $K$ but a function of all of it. Every message is shorter than 56 bytes, so with the padding of SHA-256 it fills one block of 64 bytes, and every HMAC call here is two compressions once the key pads are absorbed. Why the function is HMAC-SHA-256 is the subject of @sec:an-5; the phrase and Argon2 that of @sec:an-10.

### The padding of the last block {#sec:vi-1-4}

The message is filled up to whole blocks before the first block is encrypted, with 1 to 16 bytes, so the last block holds 0 to 15 bytes of the message. The fill is random. The last byte says how many bytes of the last block are data:

```
the last block before encryption, with cnt bytes of data (0 ≤ cnt ≤ 15)

byte      0 ………………………… cnt-1  cnt …………………………… 14       15
         ┌──────────────────┬────────────────────┬─────────────┐
         │ data             │ random fill        │ length byte │
         │ cnt bytes        │ 15 - cnt bytes     │ 1 byte      │
         └──────────────────┴────────────────────┴─────────────┘
                             ╰ padding: 16 - cnt bytes, 1 to 16 ╯

the length byte    bit     7   6   5   4   3   2   1   0
                         ┌───┬───┬───┬───┬───────────────┐
                         │ r │ r │ r │ r │      cnt      │      r: a random bit;  cnt: 0 to 15 in four bits
                         └───┴───┴───┴───┴───────────────┘
                   ⊕       λ, 8 bits: the first byte of HMAC under K with the label " pad"
```

| Message | Blocks | `cnt` | Padding |
|---|---|---|---|
| 0 bytes | 1 | 0 | 16 bytes: a whole block |
| 1 byte | 1 | 1 | 15 bytes |
| 15 bytes | 1 | 15 | 1 byte: the length byte alone |
| 16 bytes | 2 | 0 | 16 bytes: a whole block |
| 148 bytes (the message in `test/format-1.0.0/hello.bin`) | 10 | 4 | 12 bytes |

On decryption the tag is checked first; then the blocks are decrypted, the last byte is XORed with $\lambda$, its low four bits give `cnt`, and the 16 - `cnt` bytes of padding are wiped and cut off.

## The block: one AES state {#sec:vi-2}

A block is one AES state. FIPS 197 (<https://doi.org/10.6028/NIST.FIPS.197-upd1>) fills the state column by column, so byte $n$ of the block lies in row $n \bmod 4$ and column $\lfloor n/4 \rfloor$:

```
one block as the AES state (numbers are bytes of the block)

              column 0   column 1   column 2   column 3
   row 0          0          4          8         12
   row 1          1          5          9         13
   row 2          2          6         10         14
   row 3          3          7         11         15
```

Every tweak is half of one HMAC-SHA-256 output laid on this grid, byte 0 first, and so is every plaintext, chain and ciphertext block. The steps that act on it:

| Step | Touches | Moves bytes? |
|---|---|---|
| `⊕ c_(i-1)`, `⊕ T_i` (in and out) | every byte, position for position | no |
| AddRoundKey | every byte, position for position | no |
| SubBytes | every byte by itself, through the S-box | no |
| ShiftRows | row $r$ moves $r$ columns to the left | yes, inside its row |
| MixColumns | the 4 bytes of a column together | yes, inside its column |

The XORs of the mode never move a byte; only the rounds of AES do (@sec:vi-6).

## The tweak $T_i$ {#sec:vi-3}

### How 32 bytes make the tweaks of two blocks {#sec:vi-3-1}

One HMAC-SHA-256 call gives the 32 bytes of a pair of tweaks. The message is the label and the pair index $j = \lfloor i/2 \rfloor$.

```
HMAC message for the pair j              (28 bytes)

offset    0                        20                              28
         ┌────────────────────────┬───────────────────────────────┐
         │ "HappyAES 1.0.0 block" │ pair index j                  │
         │ 20 bytes               │ 8 bytes, big-endian           │
         └────────────────────────┴───────────────────────────────┘

output   bytes    0 ……………………………… 15  │  16 ……………………………… 31
                  T_2j                 │  T_2j+1
                  tweak of block 2j    │  tweak of block 2j+1
```

| Block $i$ | Pair $j$ | Bytes of the output |
|---|---|---|
| 0 | 0 | 0 to 15 |
| 1 | 0 | 16 to 31 |
| 2 | 1 | 0 to 15 |
| 3 | 1 | 16 to 31 |
| 258 | 129 | 0 to 15 |
| 259 | 129 | 16 to 31 |

The HMAC key is the tweak key $K_{tw}$, 32 bytes. The salt is not in the message: it is in $K_{tw}$, which is made from $K$ and the salt (@sec:vi-1-3). SHA-256 has a 64-byte block, so $K_{tw}$ is zero-padded, XORed with the two HMAC pad constants and absorbed once when the cipher is set up; each pair starts from a copy of those two states. A 28-byte message plus padding fits one SHA-256 block, and so does the 32-byte inner digest, so one call is exactly two compressions. The cipher computes the pair at every even block and keeps it for the odd block after it.

```mermaid
flowchart LR
    K["K_tw<br/>32 B, zero-padded to 64 B"]
    K --> ip["K_tw ⊕ 0x36 × 64"] --> inner["SHA-256 state <i>inner</i><br/>computed once per file"]
    K --> op["K_tw ⊕ 0x5c × 64"] --> outer["SHA-256 state <i>outer</i><br/>computed once per file"]
    inner -. "copy" .-> a["absorb 28-byte message<br/>1 compression"]
    a --> dg["32-byte inner digest"]
    outer -. "copy" .-> b["absorb inner digest<br/>1 compression"]
    dg --> b
    b --> out["32 bytes<br/>T_2j ‖ T_2j+1"]
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class K,ip,op,inner,outer once
    class a,dg,b,out per
```

Blue is done once per file, amber once per pair of blocks.

### Where the tweak bytes land: the mode {#sec:vi-3-2}

The same 16 bytes are used twice: once mixed into the input together with the plaintext and the chain value, once XORed onto the output of AES. Byte $n$ of $T_i$ always meets byte $n$ of the state; nothing is shifted.

```
            byte  0   1   2   3   4   5   6   7   8  …   15
plaintext         m   m   m   m   m   m   m   m   m  …   m      m_i (padded)
chain value       c   c   c   c   c   c   c   c   c  …   c      c_(i-1), or IV when i = 0
tweak             T   T   T   T   T   T   T   T   T  …   T      T_i
                  ───────────────────────────────────────
AES input         ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕  …   ⊕      m ⊕ c ⊕ T at every byte
                  │   │   │   │   │   │   │   │   │       │
                  ▼   ▼   ▼   ▼   ▼   ▼   ▼   ▼   ▼       ▼
             ╔═══════════════════════════════════════════════╗
             ║            AES-256 under k, 14 rounds         ║   the AES box
             ╚═══════════════════════════════════════════════╝
                  │   │   │   │   │   │   │   │   │       │
AES output        A   A   A   A   A   A   A   A   A  …   A
tweak again       T   T   T   T   T   T   T   T   T  …   T      the same T_i
                  ───────────────────────────────────────
ciphertext        c   c   c   c   c   c   c   c   c  …   c      c_i, also the chain value of block i+1
```

Written out, with the IV in the place of $c_{-1}$:

```
encryption    c_i  =  AES_k( m_i ⊕ c_(i-1) ⊕ T_i ) ⊕ T_i
decryption    m_i  =  AES_k⁻¹( c_i ⊕ T_i ) ⊕ T_i ⊕ c_(i-1)
```

Encryption, blocks 0 and 1, whose tweaks are the two halves of one output:

```mermaid
flowchart TD
    h0["HMAC under K_tw<br/>of the pair index 0"] --> t0["T_0<br/>bytes 0..15"]
    h0 --> t1["T_1<br/>bytes 16..31"]
    iv["IV"] --> x0(("⊕"))
    m0["m_0"] --> x0
    t0 --> x0
    x0 --> g0["AES_k"] --> y0(("⊕"))
    t0 --> y0
    y0 --> c0["c_0"]
    c0 --> x1(("⊕"))
    m1["m_1"] --> x1
    t1 --> x1
    x1 --> g1["AES_k"] --> y1(("⊕"))
    t1 --> y1
    y1 --> c1["c_1"]
    c1 -.-> nx["chain value for block 2"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    classDef per fill:#fef3c7,stroke:#b45309
    class g0,g1 core
    class iv,m0,m1,x0,x1,y0,y1,c0,c1,nx tweak
    class h0,t0,t1 per
```

Decryption of block $i$ needs $c_i$, $c_{i-1}$ and $T_i$, and runs AES backwards:

```mermaid
flowchart LR
    ci["c_i"] --> x(("⊕"))
    da["T_i"] --> x
    x --> gi["AES_k⁻¹"] --> y(("⊕"))
    db["T_i"] --> y
    cp["c_(i-1)<br/>(IV for i = 0)"] --> y
    y --> mi["m_i"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class gi core
    class ci,da,db,cp,x,y,mi tweak
```

Because the mask sits on both sides, the pair $(T_i, T_i)$ turns the one AES permutation of the file into a different permutation for every block index; a block's own $T_i$ never appears anywhere else in the file, and the salt in the tweak key means it never appears in any other file either. No input or output of AES is ever visible: an attacker with known plaintext sees only $x \oplus \mathrm{AES}_k(x)$ for an $x$ that he does not know. What this buys is in [@sec:an-3; @sec:an-7].

### What is fixed per file and what changes per block {#sec:vi-3-3}

```mermaid
flowchart LR
    subgraph file["computed once per file"]
        direction TB
        ak["k<br/>AES-256 key, 32 B"]
        tk["K_tw, 32 B"]
        mk["K_mac, 32 B"]
        lm["λ, 1 B"]
        ak --> ks["key schedule<br/>15 round keys"]
        tk --> H["HMAC pad states<br/>2 compressions"]
    end
    subgraph pair["computed for every pair j"]
        direction TB
        idx["pair index j"] --> Tm["28-byte message"]
        Tm --> T["T_2j ‖ T_2j+1, 32 B<br/>1 HMAC call"]
    end
    subgraph blk["for every block i"]
        direction TB
        half["T_i: half of the pair"]
        prev["c_(i-1)"]
    end
    H --> Tm
    T --> half
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class ak,tk,mk,lm,ks,H once
    class idx,Tm,T,half,prev per
```

| | Fixed for | Changes with |
|---|---|---|
| $K$ | the key file; with a phrase, the file | the salt, with a phrase |
| $k$, $K_{tw}$, $K_{mac}$, $\lambda$ | the file | the salt |
| the round keys of $k$ | the file | the salt |
| $T_{2j}$, $T_{2j+1}$ | the pair of blocks | the pair index and the salt |
| $c_{i-1}$ | the block | everything before the block |

## One block through AES with the tweak {#sec:vi-4}

Colours: blue for the tweak and the chain, red for the rounds of AES, grey for the round keys.

```mermaid
flowchart TD
    m["m_i<br/>plaintext block, 16 B"]
    cp["c_(i-1)<br/>previous ciphertext block<br/>(IV for i = 0)"]
    t1["T_i<br/>tweak, 16 B"]
    X0(("⊕"))

    subgraph AES["AES-256 under k"]
        A0["AddRoundKey RK_0"]
        R1["round 1<br/>SubBytes, ShiftRows,<br/>MixColumns, AddRoundKey RK_1"]
        R2["round 2 … round 13<br/>the same with RK_2 … RK_13"]
        R10["round 14<br/>SubBytes, ShiftRows,<br/>AddRoundKey RK_14<br/>no MixColumns"]
        A0 --> R1 --> R2 --> R10
    end

    X1(("⊕"))
    t2["T_i<br/>the same tweak"]
    ci["c_i<br/>ciphertext block, 16 B"]
    nx["chain value for block i+1"]
    rk["RK_0 … RK_14<br/>from k, once per file"]

    m --> X0
    cp --> X0
    t1 --> X0
    X0 --> A0
    R10 --> X1
    t2 --> X1
    X1 --> ci
    ci -.-> nx
    rk -.-> A0
    rk -.-> R1
    rk -.-> R2
    rk -.-> R10

    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    classDef key fill:#e5e7eb,stroke:#374151
    class A0,R1,R2,R10 aes
    class m,cp,t1,t2,X0,X1,ci,nx tweak
    class rk key
```

Seen as a stack, from top to bottom:

```
           m_i ⊕ c_(i-1)                       known to whoever knows the plaintext
           T_i            ──┐
                            ├── input side      secret, this block only
           RK_0           ──┘                   secret, the whole file
        round 1 … round 14                      14 rounds, round keys RK_1 … RK_14
           T_i            ──── output side      the same secret tweak
           = c_i                                visible
```

The two tweak XORs and the chain XOR are the only steps outside AES. In the code the chain value and the tweak are XORed onto the block in one loop, AES runs, and the tweak is XORed again (`cbc_encrypt` in `src/happyaes_cipher.cpp`).

## Following one plaintext byte {#sec:vi-5}

Start with byte 0 of block $i$ (row 0, column 0) and ask which bytes of the state depend on it as the rounds go by. The tweak and the chain value add a byte at the same place; AddRoundKey does the same. SubBytes keeps a byte in its place; ShiftRows moves it within its row; MixColumns spreads it over its column.

```
                          after       after          after         after          after
                          the input   round 1        round 2       round 2        rounds 3 … 14
                          XORs        SubBytes,      SubBytes,     MixColumns,    and ⊕ T_i
                          and RK_0    ShiftRows,     ShiftRows     AddRoundKey
                                      MixColumns,
                                      AddRoundKey

              column      0 1 2 3     0 1 2 3        0 1 2 3       0 1 2 3        0 1 2 3
   row 0                  # . . .     # . . .        # . . .       # # # #        # # # #
   row 1                  . . . .     # . . .        . . . #       # # # #        # # # #
   row 2                  . . . .     # . . .        . . # .       # # # #        # # # #
   row 3                  . . . .     # . . .        . # . .       # # # #        # # # #

   bytes                  1           4              4             16             16
```

Round 1 spreads the byte over its column. ShiftRows of round 2 sends the four bytes of that column to four different columns (row $r$ moves $r$ columns to the left, so row 1 lands in column 3, row 2 in column 2, row 3 in column 1), and MixColumns of round 2 spreads each of them over its column: after two rounds every byte of the state depends on the byte followed, and the twelve rounds after that work on a state that depends on it everywhere. Starting from any other byte gives the same counts, 1, 4, 16. The same table holds for a single *bit* instead of a byte. The output tweak XOR changes no dependence: $c_i$ depends on every bit of $m_i$, of $c_{i-1}$, of $T_i$ and of $k$.

Across blocks the chain carries it on:

```
encryption: one changed byte of m_i

block              i-1       i         i+1       i+2       …
ciphertext         .         #         #         #         #      c_i changes whole, and every block after it,
                                                                  because c_i is the chain value of block i+1

decryption: one changed byte of c_i (before the tag check; the tag check rejects it)

block              i-1       i         i+1       i+2       …
plaintext          .         #         one byte  .         .      m_i garbled whole; m_(i+1) has the same byte flipped,
                                                                  through the chain XOR; nothing after it
```

`test_primitives` checks on the cipher that one changed bit, or one changed byte, at the input of a block changes between 34 and 94 of the 128 output bits, in both directions. What these facts mean for an attacker is in [@sec:an-7; @sec:an-9].

## Inside the AES box {#sec:vi-6}

The red box of @sec:vi-4 is the diagram below. The key schedule is prepared once per file, when the cipher is set up. Two implementations give the same bytes. The portable code is bitsliced: it holds bit $q$ of every byte of four blocks in one 64-bit value, so one boolean operation advances 64 bytes by one gate, the S-box is a circuit of 113 gates (121 for its inverse) rather than a table, and ShiftRows and MixColumns are shifts and XORs of those values; no branch and no memory address depends on the key or the data. Where the build has them (the CMake option `HAPPYAES_HW_AES`) and the CPU has them, the AES instructions of the CPU run instead: AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64, chosen at run time. The portable code works on four blocks at once, and so can the instructions. The cipher encrypts one block at a time, because each block of CBC needs the one before it: the portable code then runs the other three lanes on zeros, and the instructions run the one block alone. Decryption needs only the ciphertext block before a block, so it runs four blocks at once. The picture is the same; only the order of evaluation differs.

```mermaid
flowchart TD
    subgraph key["key schedule, once per file"]
        direction TB
        k["k &nbsp; 32 bytes"] --> ex["key expansion of FIPS 197<br/>52 words, each from the word<br/>before it and the word eight before"]
        ex --> rk["RK_0 … RK_14<br/>16 bytes each, RK_0 ‖ RK_1 = k"]
    end
    subgraph word["per 16-byte block"]
        direction TB
        x["x &nbsp; 16 bytes<br/>m_i ⊕ c_(i-1) ⊕ T_i"] --> a0["AddRoundKey RK_0"]
        a0 --> r1["round 1 with RK_1"] --> r2["round 2 with RK_2"] --> dots["…"] --> r9["round 13 with RK_13"]
        r9 --> r10["round 14 with RK_14<br/>without MixColumns"] --> y["A &nbsp; 16 bytes"]
    end
    rk --> a0
    rk --> r1
    rk --> r2
    rk --> r9
    rk --> r10
    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef once fill:#e0f2fe,stroke:#0369a1
    class x,a0,r1,r2,dots,r9,r10,y aes
    class k,ex,rk once
```

One round works on the state of @sec:vi-2, four rows and four columns of bytes:

```
SubBytes       every byte through the S-box                                  16 bytes, each on its own
ShiftRows      row r moves r columns to the left                             the 4 bytes of a column
                                                                             go to 4 different columns
MixColumns     every column is multiplied by a fixed matrix over GF(2^8)     4 bytes in, 4 bytes out; not in round 14
AddRoundKey    ⊕ RK_r                                                        position for position
```

The key expansion makes 60 words of 4 bytes, four for every round key. The first eight are the key, so RK_0 and RK_1 are $k$ itself; every later word comes from the word before it and the word eight before it:

```
k          │ w0 │ w1 │ w2 │ w3 │ w4 │ w5 │ w6 │ w7 │          eight words of 4 bytes: RK_0 ‖ RK_1

for i = 8 … 59
  t  =  w(i-1)
  i mod 8 = 0:   t  =  SubWord( RotWord( t ) ) ⊕ rcon_(i/8)      rcon = 01 02 04 08 10 20 40
  i mod 8 = 4:   t  =  SubWord( t )
  w(i)  =  w(i-8) ⊕ t

RK_r       │ w(4r) │ w(4r+1) │ w(4r+2) │ w(4r+3) │                15 round keys, r = 0 … 14
```

After two rounds every byte of the state depends on all sixteen input bytes (@sec:vi-5); after fourteen every output bit depends on every input bit and on every one of the 256 key bits. Decryption runs the inverse steps with the round keys in the opposite order. What is known about AES-256 is in @sec:an-11.

## Work per block and per file {#sec:vi-7}

Counted from the code, for encryption and for decryption alike:

```
per 16-byte block
  AES-256 encryptions        ████            1      (14 rounds; the code runs the other three lanes on zeros)
  SHA-256 compressions       █████           1.25   (1 for the tweaks: 2 per pair of blocks;
                                                     0.25 for the tag: 16 of the 64 bytes of a block of SHA-256)
  16-byte XORs               ███             3      (c_(i-1) and T_i in, T_i out)

per file, before the first block
  SHA-256 compressions under K        10    (2 for the key pads of K, 2 for each of k, K_tw, K_mac, λ)
  AES key expansions                   1    (15 round keys; with the AES instructions also the
                                             round keys of decryption)
  SHA-256 compressions for K_tw        2    (the inner and the outer key pad, kept for every pair)
  with a phrase: Argon2               6 · 2^21 block compressions over 2 GiB with Argon2i,
                                      2^21 with Argon2id

per file, after the last block
  SHA-256 compressions for the tag    2 for the key pads of K_mac, ⌈(49 + 16n)/64⌉ for header
                                      and ciphertext, 1 for the outer hash
```

One bar cell is a quarter of an operation. A file of $n$ blocks takes $n$ AES-256 encryptions (or decryptions) and

$$15 + 2\lceil n/2\rceil + \lceil (49 + 16n)/64\rceil$$

compressions of SHA-256:

| File | Blocks $n$ | AES calls | SHA-256 compressions |
|---|---|---|---|
| the smallest, 88 bytes | 1 | 1 | 19 |
| `test/format-1.0.0/hello.bin`, 232 bytes | 10 | 10 | 29 |
| 1 MiB of message | 65537 | 65537 | 81939 |

The compressions per block tend to 1.25: SHA-256 does more of the work than AES does. SHA-256 runs on the SHA instructions of the CPU where the build and the CPU have them (the CMake option `HAPPYAES_HW_SHA`), as portable code otherwise. Of the compressions, $2\lceil n/2\rceil$ make the tweaks and about a quarter for each block the tag. The tweaks do not depend on the data: for a file of 256 KiB or more up to four threads compute them ahead of the chain, one fewer than the CPUs the program may use. A guess of $K$ against the smallest file takes 9 of the 19 compressions (the MAC key and the tag) and no AES at all (@sec:an-5-6).

Measured with a key file on an x86-64 machine with AES-NI and the SHA extensions under Linux, the build of the `ci` preset: on one core, where the program starts no threads, 16 MiB take 0.12 s to encrypt (140 MB/s) and 0.095 s to decrypt; on all cores, where four threads compute the tweaks ahead, 0.063 s (266 MB/s) and 0.041 s; with the portable code (`-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF`) 0.73 s and 0.39 s on one core. 1 MiB takes 0.009 s to encrypt on one core. A phrase adds 7.6 s with Argon2i and 1.8 s with Argon2id.


For why the construction is built like this and what each attack on it costs in work, data and memory, read @part:security. For the functions behind each box, `derive_keys`, `tweak_pair`, `cbc_encrypt`, `cbc_decrypt`, `pad16`, `unpad16`, `seal`, `unseal` and the `HappyAesCipher` constructor, read @part:implementation, `src/keys.cpp`, `src/happyaes_cipher.cpp` and `src/container.cpp`.
