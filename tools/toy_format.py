#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The format at toy sizes (ANALYSIS.md, sections 3.2 and 3.3). It is the model of section 3.2 with small
# numbers in the place of 256 and 128: a keyed random function R with keys and values of k bits in the
# place of HMAC-SHA-256, an ideal cipher E on blocks of b bits with keys of k bits in the place of
# AES-256, and salts of s bits. A key file makes a file as section 1 says: the keys of the salt from R
# under its key at the four messages of the salt, a tweak for every block from R under the tweak key, CBC
# with the tweak on both sides of E, and the tag from R under the MAC key over the body, which holds the
# salt and the IV. A file submitted is checked under the key of the key file it is submitted to, and
# decrypted if its tag checks. The randomness of a run is drawn value by value from a seed, so that two
# worlds of the derivation can run on the same randomness and be compared answer by answer.
#
# The attacker of parts 1 to 3 makes files with every key file; submits files of other key files,
# altered files, files with fresh salts and files built from keys that it derived from a guess; and
# evaluates R at the messages of the keys, at bodies and under values that it got, and E in both
# directions. There are three salts, so files share salts within a key file and between key files, and
# key files make the salts of foreign files submitted to them before.
#
#   1. Steps 1 to 3 of section 3.3. World 0 with the checks of the files submitted made at the end of the
#      run runs alike with world 0 until a file passes its check. With R programmed at the points of the
#      instances (a key file and a salt that it makes) to rho_j and mu_(j,s) from the first file of the
#      instance, it runs alike with world 3 unless one of the events of the derivation happens: the
#      attacker evaluates R under the key of a key file at a message of a salt that the key file makes, or
#      under the MAC key of an instance at a body with its salt; two key files have one key; two key files
#      that make one salt have one MAC key for it. The frequency of each event in world 3 is set beside
#      the count of the derivation for it.
#   2. Step 4 of sections 3.2 and 3.3. World 3 with E drawn value by value runs alike with world 4 unless
#      two instances have one AES key, two blocks of a file or of two files of one instance have equal
#      inputs or outputs, or an evaluation of E by the attacker meets a block.
#   3. The checks find a wrong derivation: a world 3 with one function for every salt, that of the first
#      key file that makes it, which is right only where one key file makes the salt, and step 4 without
#      the event of two files of one instance, differ from the worlds before them in runs without an event
#      of their lists.
#   4. Attacks on the salts in the real and the ideal world, set beside the terms of the bound at these
#      sizes: a key search at the salt that the most key files make, which stays below q_h/2^k where the
#      bound has nu q_h/2^k; a file submitted to a key file that does not make its salt, built against the
#      attacker's evaluations, whose exact probability of acceptance stays below (c + w + 2 + 2m')/2^k;
#      and two files of one key file with one salt, one IV and one message, which reach about half of the
#      term sigma(sigma-1)/((2^s-1)(2^b-1)).
#   5. The two counts of an evaluation of E that meets a block (section 3.2, step 4), in world 4. An
#      attacker that is told the input of a block reaches the count with known tweaks, q_e/2^k. An
#      attacker that is not told it and makes no evaluation of R reaches the count with secret tweaks,
#      2 sigma q_e/(2^b 2^k). An attacker that also guesses tweak keys has evaluated R under the tweak
#      key and E under the AES key of one salt as often as the count q q_tw q_e/2^(2k) says, and meets a
#      block of such a salt far less often: it needs the two right guesses in one evaluation.
#
# Parts 1 and 2 show that the lists of events are complete at these sizes; what the events cost is the
# count of the derivation, which part 1 sets beside their frequencies for this attacker. Part 4 shows
# what three attacks reach, not that no attack reaches more, and part 5 the same for the three attackers
# of the two counts. The script needs Python 3 and nothing else, takes no argument and about 18
# seconds, and exits with 1 if a check fails. The runs have fixed seeds.
#
#   tools/toy_format.py

import hashlib
import math
import random
import sys
from collections import Counter, defaultdict
from math import factorial

failed = False
LABELS = ("aes", "tweak", "mac", "pad")  # the four messages of a salt: 34 or 36 bytes in the format


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def H(*parts):
    """A uniform 64-bit value for every list of arguments: the randomness of a run, value by value."""
    return int.from_bytes(hashlib.blake2b(repr(parts).encode(), digest_size=8).digest(), "big")


def nu(q, u, n):
    """The factor of section 3.3 for q files, u key files and n salts."""
    return sum(min(1.0, q**t / (factorial(t) * n ** (t - 1))) for t in range(1, u + 1))


class World:
    """One run of the format. The kind says which world:
         real    world 0: R and E, and unseal answers at once
         defer   world 0 with the check of every file submitted made at the end of the run
         prog    defer, with R programmed from the first file of an instance (j, s): rho_j at the four
                 messages of s under K_j, mu_(j,s) at the bodies with s under the MAC key of the instance
         w3      world 3 of section 3.3: rho_j and mu_(j,s) for the format, R for the attacker
         w3salt  world 3 with one function for every salt, that of the first key file that makes it
         w3lazy  world 3 with E drawn value by value, coupled with world 4
         w4      world 4, the ideal world: blocks z_i XOR T_i and tags uniform, and E for the attacker from
                 permutations that the files do not touch"""

    def __init__(self, kind, seed, k, b, s, u):
        self.kind, self.seed, self.u = kind, seed, u
        self.vk, self.vb, self.vs = 1 << k, 1 << b, 1 << s
        self.K = [H(seed, "K", j) % self.vk for j in range(u)]
        self.made = []  # (i, j, s, body, tag, aes key, [(input, output) of every block])
        self.makers = defaultdict(list)  # salt -> the key files that make it, in the order of their first file
        self.submitted = []  # (j, body, tag)
        self.trace = []  # what the attacker sees
        self.a_R, self.a_E = [], []  # the attacker's evaluations
        self.prog_key, self.prog_mac = {}, {}  # world prog: the programmed points
        self.ebase, self.perm, self.mu_lazy = {}, {}, {}

    # The randomness: R, rho_j, mu_(j,s), mu_s and E as functions of the seed.
    def Rb(self, key, msg):
        return H(self.seed, "R", key, msg) % self.vk

    def rho(self, j, msg):
        return H(self.seed, "rho", j, msg) % self.vk

    def mu(self, j, s, body):
        return H(self.seed, "mu", j, s, body) % self.vk

    def mus(self, s, body):
        """World w3salt: one function for every salt, that of the first key file that makes it."""
        return self.mu(self.makers[s][0], s, body)

    def Eb(self, key):
        t = self.ebase.get(key)
        if t is None:
            fwd = list(range(self.vb))
            random.Random(H(self.seed, "E", key)).shuffle(fwd)
            bwd = [0] * self.vb
            for y, z in enumerate(fwd):
                bwd[z] = y
            t = self.ebase[key] = (fwd, bwd)
        return t

    def Rp(self, key, msg):
        """R of world prog."""
        if msg[0] in LABELS:
            v = self.prog_key.get((key, msg))
            if v is not None:
                return v
        elif msg[0] == "body":
            j = self.prog_mac.get((key, msg[1]))
            if j is not None:
                return self.mu(j, msg[1], msg)
        return self.Rb(key, msg)

    def lazy(self, key):
        t = self.perm.get(key)
        if t is None:
            t = self.perm[key] = ({}, {})
        return t

    def block_lazy(self, key, y, i, l):
        """E at the input of block l of file i in world w3lazy: the z of world 4 unless the input has a
        value already or z is taken."""
        fwd, bwd = self.lazy(key)
        if y in fwd:
            return fwd[y]
        z, attempt = H(self.seed, "z", i, l) % self.vb, 0
        while z in bwd:
            attempt += 1
            z = H(self.seed, "z", i, l, attempt) % self.vb
        fwd[y], bwd[z] = z, y
        return z

    # The format.
    def seal(self, j, message):
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        iv = 1 + H(self.seed, "iv", i) % (self.vb - 1)
        if j not in self.makers[s]:
            self.makers[s].append(j)
            if self.kind == "prog":  # program the points of the instance, unless another key file did
                for lab in LABELS:
                    self.prog_key.setdefault((self.K[j], (lab, s)), self.rho(j, (lab, s)))
                self.prog_mac.setdefault((self.Rp(self.K[j], ("mac", s)), s), j)
        if self.kind in ("real", "defer"):
            ak, tk, mk = (self.Rb(self.K[j], (lab, s)) for lab in LABELS[:3])
        elif self.kind == "prog":
            ak, tk, mk = (self.Rp(self.K[j], (lab, s)) for lab in LABELS[:3])
        else:
            ak, tk, mk = (self.rho(j, (lab, s)) for lab in LABELS[:3])
        blocks, io, prev = [], [], iv
        for l, m in enumerate(message):
            T = self.Rb(tk, ("block", l)) % self.vb  # R under a tweak key is R in every world
            y = m ^ prev ^ T
            if self.kind == "w4":
                out = H(self.seed, "z", i, l) % self.vb
            elif self.kind == "w3lazy":
                out = self.block_lazy(ak, y, i, l)
            else:
                out = self.Eb(ak)[0][y]
            prev = out ^ T
            blocks.append(prev)
            io.append((y, out))
        body = ("body", s, iv, tuple(blocks))
        if self.kind in ("real", "defer"):
            tag = self.Rb(mk, body)
        elif self.kind == "prog":
            tag = self.Rp(mk, body)
        elif self.kind == "w3":
            tag = self.mu(j, s, body)
        elif self.kind == "w3salt":
            tag = self.mus(s, body)
        elif self.kind == "w3lazy":
            tag = self.mu_lazy.setdefault((j, s, body), H(self.seed, "tag", i) % self.vk)
        else:
            tag = H(self.seed, "tag", i) % self.vk
        self.made.append((i, j, s, body, tag, ak, io))
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def decrypt(self, j, body):
        s, prev = body[1], body[2]
        ak, tk = self.Rb(self.K[j], ("aes", s)), self.Rb(self.K[j], ("tweak", s))
        message = []
        for l, c in enumerate(body[3]):
            T = self.Rb(tk, ("block", l)) % self.vb
            message.append(self.Eb(ak)[1][c ^ T] ^ T ^ prev)
            prev = c
        return tuple(message)

    def unseal(self, j, body, tag):
        self.submitted.append((j, body, tag))
        answer = "error"
        if self.kind == "real" and self.Rb(self.Rb(self.K[j], ("mac", body[1])), body) == tag:
            answer = ("message", self.decrypt(j, body))
        self.trace.append(("unseal", j, body, tag, answer))
        return answer

    def mu3(self, j, s, body):
        if self.kind == "w3salt":
            return self.mus(s, body)
        if self.kind == "w3lazy" and (j, s, body) in self.mu_lazy:
            return self.mu_lazy[(j, s, body)]
        return self.mu(j, s, body)

    def checks(self):
        """The check of every file submitted, made at the end of the run."""
        out = []
        for j, body, tag in self.submitted:
            s = body[1]
            if self.kind in ("real", "defer"):
                out.append(self.Rb(self.Rb(self.K[j], ("mac", s)), body) == tag)
            elif self.kind == "prog":
                out.append(self.Rp(self.Rp(self.K[j], ("mac", s)), body) == tag)
            elif self.kind == "w4":
                out.append(False)
            elif j in self.makers[s]:  # world 3: the instance makes the salt, before or after
                out.append(self.mu3(j, s, body) == tag)
            else:  # with R, where the MAC key of another key file that makes s stands for its function
                v = self.Rb(self.K[j], ("mac", s))
                owner = next((jj for jj in self.makers[s] if self.rho(jj, ("mac", s)) == v), None)
                out.append((self.mu3(owner, s, body) if owner is not None else self.Rb(v, body)) == tag)
        return out

    # The attacker's evaluations.
    def eval_R(self, key, msg):
        v = self.Rp(key, msg) if self.kind == "prog" else self.Rb(key, msg)
        self.a_R.append((key, msg, v))
        self.trace.append(("R", key, msg, v))
        return v

    def eval_E(self, key, forward, x):
        if self.kind in ("w3lazy", "w4"):  # in w4 the blocks do not write these tables
            fwd, bwd = self.lazy(key)
            table, back = (fwd, bwd) if forward else (bwd, fwd)
            if x not in table:
                v, attempt = H(self.seed, "Ed", key, forward, x) % self.vb, 0
                while v in back:
                    attempt += 1
                    v = H(self.seed, "Ed", key, forward, x, attempt) % self.vb
                table[x], back[v] = v, x
            v = table[x]
        else:
            v = self.Eb(key)[0 if forward else 1][x]
        self.a_E.append((key, forward, x, v))
        self.trace.append(("E", key, forward, x, v))
        return v


def attack(w, seed, steps):
    """The attacker of parts 1 to 3: its choices depend on its seed and on what it has seen."""
    rng = random.Random(H(seed, "attacker"))
    files, got, derived = [], [], defaultdict(dict)
    for _ in range(steps):
        r = rng.random()
        if r < 0.28 or not files:
            j = rng.randrange(w.u)
            body, tag = w.seal(j, [rng.randrange(w.vb) for _ in range(rng.randint(1, 3))])
            files.append((j, body, tag))
        elif r < 0.48:
            way = rng.randrange(4)
            j0, body, tag = files[rng.randrange(len(files))]
            if way == 0 and w.u > 1:  # a file of another key file
                j = rng.choice([x for x in range(w.u) if x != j0])
            elif way == 1:  # an altered file to the key file that made it
                j, tag = j0, tag ^ 1
            else:
                j = rng.randrange(w.u)
                full = [(g, s, d) for (g, s), d in sorted(derived.items()) if all(x in d for x in LABELS[:3])]
                if way == 3 and full:  # a file built from keys derived from a guess
                    g, s, d = full[rng.randrange(len(full))]
                    iv, blocks = 1 + rng.randrange(w.vb - 1), []
                    prev = iv
                    for l in range(rng.randint(1, 2)):
                        T = w.eval_R(d["tweak"], ("block", l)) % w.vb
                        prev = w.eval_E(d["aes"], True, rng.randrange(w.vb) ^ prev ^ T) ^ T
                        blocks.append(prev)
                    body = ("body", s, iv, tuple(blocks))
                    tag = w.eval_R(d["mac"], body)
                else:  # a fresh body with any salt
                    body = ("body", 1 + rng.randrange(w.vs - 1), 1 + rng.randrange(w.vb - 1),
                            tuple(rng.randrange(w.vb) for _ in range(rng.randint(1, 2))))
                    tag = rng.randrange(w.vk)
            if (j, body, tag) not in files:
                w.unseal(j, body, tag)
        elif r < 0.86:
            way = rng.randrange(4)
            if way == 0:  # a guess of the key of a key file at a message of a salt, or more of one guess
                if derived and rng.random() < 0.5:
                    g, s = rng.choice(sorted(derived))
                else:
                    g, s = rng.randrange(w.vk), 1 + rng.randrange(w.vs - 1)
                lab = rng.choice(LABELS)
                derived[(g, s)][lab] = w.eval_R(g, (lab, s))
                got.append(derived[(g, s)][lab])
            elif way == 1:  # a guess of a MAC key, at a body made
                w.eval_R(rng.randrange(w.vk), files[rng.randrange(len(files))][1])
            elif way == 2 and got:  # under a value got before: a body, a tweak or a key message
                key, pick = rng.choice(got), rng.randrange(3)
                msg = (files[rng.randrange(len(files))][1] if pick == 0 else ("block", rng.randrange(3)) if pick == 1
                       else (rng.choice(LABELS), 1 + rng.randrange(w.vs - 1)))
                got.append(w.eval_R(key, msg))
            else:
                got.append(w.eval_R(rng.randrange(w.vk), ("block", rng.randrange(3))))
        else:
            keys = [d["aes"] for d in derived.values() if "aes" in d]
            key = rng.choice(keys) if keys and rng.random() < 0.5 else rng.randrange(w.vk)
            w.eval_E(key, rng.random() < 0.5, rng.randrange(w.vb))
    return w


def events_13(w):
    """The events of steps 1 to 3 of section 3.3 in a run of world 3."""
    ev = set()
    for key, msg, _ in w.a_R:
        if msg[0] in LABELS and any(w.K[j] == key for j in w.makers.get(msg[1], [])):
            ev.add("key of a key file")
        if msg[0] == "body" and any(w.rho(j, ("mac", msg[1])) == key for j in w.makers.get(msg[1], [])):
            ev.add("MAC key of an instance")
    if len(set(w.K)) < w.u:
        ev.add("two key files, one key")
    for s, js in w.makers.items():
        if len({w.rho(j, ("mac", s)) for j in js}) < len(js):
            ev.add("one MAC key for one salt")
    return ev


def counts_13(w):
    """The counts of the derivation for the events of steps 1 to 3 in a run of world 3, in the form that
    the derivation takes their expected value: the attacker's evaluations times the key files that make
    the salt, over 2^k, and so on. The bound puts nu, which bounds the expected largest number of these
    key files, in the place of that number."""
    c = Counter()
    for key, msg, _ in w.a_R:
        if msg[0] in LABELS:
            c["key of a key file"] += len(w.makers.get(msg[1], [])) / w.vk
        elif msg[0] == "body":
            c["MAC key of an instance"] += len(w.makers.get(msg[1], [])) / w.vk
    c["two key files, one key"] = w.u * (w.u - 1) / (2 * w.vk)
    pairs = sum(1 for a in range(len(w.made)) for b2 in range(a) if w.made[a][1] != w.made[b2][1])
    c["one MAC key for one salt"] = pairs / (w.vk * (w.vs - 1))
    for j, body, tag in w.submitted:
        s = body[1]
        if j in w.makers[s]:
            c["a file submitted passes"] += 1 / w.vk
        else:
            keys_tau = {key for key, msg, v in w.a_R if msg == body and v == tag}
            cc = sum(1 for key, msg, v in w.a_R if msg == ("mac", s) and v in keys_tau)
            c["a file submitted passes"] += (cc + len(keys_tau) + 2 + 2 * len(w.makers[s])) / w.vk
    return c


def events_4(w):
    """The events of step 4 in a run of world 4."""
    ev = set()
    keys = {}
    for i, j, s, body, tag, ak, io in w.made:
        if keys.setdefault(ak, (j, s)) != (j, s):
            ev.add("two instances, one AES key")
        ys, zs = [y for y, _ in io], [z for _, z in io]
        if len(set(ys)) < len(ys) or len(set(zs)) < len(zs):
            ev.add("within a file")
    for a in range(len(w.made)):
        for b2 in range(a):
            fa, fb = w.made[a], w.made[b2]
            if (fa[1], fa[2]) == (fb[1], fb[2]):
                if {y for y, _ in fa[6]} & {y for y, _ in fb[6]} or {z for _, z in fa[6]} & {z for _, z in fb[6]}:
                    ev.add("two files of one instance")
    for key, forward, x, v in w.a_E:
        for f in w.made:
            if f[5] == key:
                ys, zs = {y for y, _ in f[6]}, {z for _, z in f[6]}
                if (x in ys or v in zs) if forward else (x in zs or v in ys):
                    ev.add("E meets a block")
    return ev


def compare(kind_a, kind_b, seeds, sizes, steps, events, with_checks):
    """Runs the two worlds on the same seeds and returns, for every run, whether they differ, the events
    of the run of the second world, and the run itself."""
    out = []
    for seed in seeds:
        a = attack(World(kind_a, seed, *sizes), seed, steps)
        b2 = attack(World(kind_b, seed, *sizes), seed, steps)
        differ = a.trace != b2.trace or (with_checks and a.checks() != b2.checks())
        out.append((differ, events(b2), b2, a))
    return out


def salts_shared(w):
    """Whether the run has two files of one key file with one salt, a salt that two key files make, and a
    key file that makes the salt of a foreign file submitted to it before."""
    one = len({(f[1], f[2]) for f in w.made}) < len(w.made)
    two = any(len(js) > 1 for js in w.makers.values())
    later, made, foreign = False, defaultdict(set), defaultdict(set)
    for entry in w.trace:
        if entry[0] == "seal":
            j, salt = entry[1], entry[2][1]
            later |= salt in foreign[j] and salt not in made[j]
            made[j].add(salt)
        elif entry[0] == "unseal" and entry[2][1] not in made[entry[1]]:
            foreign[entry[1]].add(entry[2][1])
    return one, two, later


SIZES = (8, 8, 2, 4)  # k, b, s, u: keys and values of 8 bits, blocks of 8 bits, three salts, four key files
STEPS, RUNS = 40, 1500

print(f"1. Steps 1 to 3 of section 3.3: k = {SIZES[0]}, b = {SIZES[1]}, {2**SIZES[2] - 1} salts, {SIZES[3]} key files, "
      f"{STEPS} queries and evaluations a run, {RUNS} runs")
seeds = range(RUNS)
deferred = compare("real", "defer", seeds, SIZES, STEPS, lambda w: set(), False)
bad = accepted_runs = 0
for differ, _, d, a in deferred:
    first = next((x for x, e in enumerate(a.trace) if e[0] == "unseal" and e[4] != "error"), None)
    if first is None:
        bad += differ or any(d.checks())
    else:
        accepted_runs += 1
        n = sum(1 for e in a.trace[:first] if e[0] == "unseal")
        bad += not (a.trace[:first] == d.trace[:first] and d.trace[first][4] == "error" and d.checks()[n]
                    and not any(d.checks()[:n]))
check(bad == 0, f"world 0 and world 0 with the checks at the end are alike until a file passes its check, in "
                f"{accepted_runs} runs with such a file, and alike in all answers in the other {RUNS - accepted_runs}")
runs = compare("prog", "w3", seeds, SIZES, STEPS, events_13, True)
shared = [salts_shared(w) for _, _, w, _ in runs]
print(f"        runs with two files of one key file with one salt: {sum(x[0] for x in shared)}; with a salt of two key "
      f"files: {sum(x[1] for x in shared)}; with a key file that makes the salt of a foreign file submitted to it before: "
      f"{sum(x[2] for x in shared)}")
unexplained = sum(1 for differ, ev, _, _ in runs if differ and not ev)
check(unexplained == 0, f"world 0 with R programmed and world 3 differ in {sum(r[0] for r in runs)} runs, all of them "
                        f"with an event of the list; {sum(1 for r in runs if not r[1])} runs without an event, "
                        f"alike in all answers and checks")
freq, count = Counter(), Counter()
for _, ev, w, _ in runs:
    for e in ev:
        freq[e] += 1
    if any(w.checks()):
        freq["a file submitted passes"] += 1
    count.update(counts_13(w))
for e in ("key of a key file", "MAC key of an instance", "two key files, one key", "one MAC key for one salt",
          "a file submitted passes"):
    f, c = freq[e] / RUNS, count[e] / RUNS
    sd = math.sqrt(max(f, 1 / RUNS) * (1 - f) / RUNS)
    check(f <= c + 5 * sd, f"{e}: in {f:.4f} of the runs of world 3, count of the derivation {c:.4f}")

print("2. Step 4 of sections 3.2 and 3.3: the same sizes and attacker")
runs4 = compare("w3lazy", "w4", seeds, SIZES, STEPS, events_4, False)
unexplained = sum(1 for differ, ev, _, _ in runs4 if differ and not ev)
kinds = Counter(e for _, ev, _, _ in runs4 for e in ev)
check(unexplained == 0, f"world 3 and world 4 differ in {sum(r[0] for r in runs4)} runs, all of them with an event of "
                        f"the list; {sum(1 for r in runs4 if not r[1])} runs without an event, alike in all answers")
print("        runs with each event: " + ", ".join(f"{e} {n}" for e, n in sorted(kinds.items())))

print("3. A wrong derivation is found")
wrong = compare("prog", "w3salt", seeds, SIZES, STEPS, events_13, True)
odd = [w for differ, ev, w, _ in wrong if differ and not ev]
check(odd and all(any(len(js) > 1 for js in w.makers.values()) for w in odd),
      f"a world 3 with one function for every salt, that of the first key file that makes it, differs from world 0 "
      f"in {len(odd)} runs without an event of the list, each of them with a salt that two key files make")
n_wrong = sum(1 for differ, ev, _, _ in runs4 if differ and not (ev - {"two files of one instance"}))
check(n_wrong > 0, f"step 4 without the event of two files of one instance leaves {n_wrong} runs that differ "
                   f"unexplained")


def search(seed, kind, k, b, s, u, budget):
    """Key files 0 .. u-1 make one file of one block each, the message 0. The attacker takes the salt that
    the most key files make, guesses keys 0, 1, 2, ... at its message of mac, checks each guess against
    the tag of every file with the salt, and confirms a tag that checks by decrypting the block."""
    w = World(kind, seed, k, b, s, u)
    group = defaultdict(list)
    for j in range(u):
        body, tag = w.seal(j, [0])
        group[body[1]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    files = group[salt]
    g = evals = 0
    while evals + 1 + len(files) <= budget:
        mk = w.eval_R(g, ("mac", salt))
        evals += 1
        for body, tag in files:
            evals += 1
            if w.eval_R(mk, body) == tag:
                ak, tk = w.eval_R(g, ("aes", salt)), w.eval_R(g, ("tweak", salt))
                T = w.eval_R(tk, ("block", 0)) % w.vb
                if w.eval_E(ak, False, body[3][0] ^ T) ^ T ^ body[2] == 0:
                    g += 1
                    return 1, len(files), g, len(w.a_R), len(w.a_E), any(w.K[j] < g for j in w.makers[salt])
        g += 1
    return 0, len(files), g, len(w.a_R), len(w.a_E), any(w.K[j] < g for j in w.makers[salt])


print("4. Attacks on the salts, beside the terms of the bound at these sizes")
k, b, s, u, budget, trials = 12, 8, 3, 8, 512, 4000
ns, nb = 2**s - 1, 2**b - 1
real = [search(seed, "real", k, b, s, u, budget) for seed in range(trials)]
ideal = [search(seed, "w4", k, b, s, u, budget) for seed in range(trials)]
p1, p0 = sum(r[0] for r in real) / trials, sum(r[0] for r in ideal) / trials
adv = p1 - p0
sd = math.sqrt((max(p1, 1 / trials) * (1 - p1) + max(p0, 1 / trials) * (1 - p0)) / trials)
qh, qe = max(r[3] for r in real + ideal), max(r[4] for r in real + ideal)
# G guesses fit the budget, M + 1 evaluations each, and one of the M keys is among them
expected = sum(1 - (1 - (budget // (1 + r[1])) / 2**k) ** r[1] for r in real) / trials
hit = sum(r[5] for r in real) / trials
counted = sum(r[2] * r[1] for r in real) / trials / 2**k  # guesses times the key files of the salt, over 2^k
v = nu(u, u, ns)
bound = (v * qh / 2**k + u * (u - 1) / 2 ** (k + 1) + qe / 2**k * (1 + u * (u + 7) / (2 * nb)) + u * (u - 1) / 2 ** (k + 1)
         + u * (u - 1) / (ns * nb))
spread = Counter(r[1] for r in real)
print(f"        {u} key files with a file each, {ns} salts; files M at the salt of the most key files: "
      + ", ".join(f"{m} in {n} runs" for m, n in sorted(spread.items())))
check(adv < qh / 2**k - 3 * sd and abs(adv - expected) < 5 * sd and adv <= bound,
      f"key search at that salt, q_h at most {qh}: advantage {adv:.4f}, expected {expected:.4f} from "
      f"1 - (1 - G/2^k)^M with G = q_h/(M + 1) guesses; q_h/2^k = {qh / 2**k:.4f}, nu q_h/2^k = {v * qh / 2**k:.4f} "
      f"(nu = {v:.3f}), the whole bound {bound:.4f}")
check(hit <= counted + 5 * sd and hit > 0.8 * counted,
      f"the guesses meet the key of a key file of the salt in {hit:.4f} of the runs, where the derivation counts "
      f"{counted:.4f}, every guess against all M key files of the salt: the guesses gain the factor M, and each "
      f"costs M + 1 evaluations of R")


def foreign(seed, k, b, s, u, way):
    """Key files 1 .. u-1 make one file each; key file 0 makes none and gets a file with the salt that the
    most of them make. The attacker evaluates R at the body of the file under every key, and at the
    message of mac of the salt under half of the keys. way 0: a body of its own, with the value that comes
    most often for the tag; way 1: the file of one of the key files of the salt. Returns the exact
    probability that key file 0 accepts the file, over its key (uniform, not one of the other keys) and
    the values of R that nobody has evaluated, and the count (c + w + 2 + 2m')/2^k of the derivation."""
    w = World("real", seed, k, b, s, u)
    group = defaultdict(list)
    for j in range(1, u):
        body, tag = w.seal(j, [0])
        group[body[1]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    if way == 0:
        body = ("body", salt, 1 + H(seed, "my iv") % (w.vb - 1), (H(seed, "my block") % w.vb,))
        values = [w.eval_R(key, body) for key in range(w.vk)]
        tag = Counter(values).most_common(1)[0][0]
    else:
        body, tag = group[salt][0]
        for key in range(w.vk):
            w.eval_R(key, body)
    for key in range(w.vk // 2):
        w.eval_R(key, ("mac", salt))
    known_x = {key: v for key, msg, v in w.a_R if msg == body}  # R at x, as the attacker saw it
    for j in w.makers[salt]:  # and as the format evaluated it: the tag of the file of that key file
        mk = w.Rb(w.K[j], ("mac", salt))
        if any(f[3] == body for f in w.made if f[1] == j):
            known_x.setdefault(mk, w.Rb(mk, body))
    known_m = {key: v for key, msg, v in w.a_R if msg == ("mac", salt)}
    keys_tau = {key for key, v in known_x.items() if v == tag}
    fresh_mk = (len(keys_tau) + (w.vk - len(known_x)) / w.vk) / w.vk  # a MAC key that nobody evaluated
    total, n = 0.0, 0
    for key in range(w.vk):
        if key in w.K[1:]:
            continue
        n += 1
        if key in known_m:
            mk = known_m[key]
            total += (known_x[mk] == tag) if mk in known_x else 1 / w.vk
        else:
            total += fresh_mk
    a_tau = {key for key, msg, v in w.a_R if msg == body and v == tag}
    c = sum(1 for key, v in known_m.items() if v in a_tau)
    return total / n, (c + len(a_tau) + 2 + 2 * len(w.makers[salt])) / w.vk, c, len(a_tau), len(w.makers[salt])


k, b, s, u, trials = 8, 8, 2, 7, 1500
for way, text in ((0, "a body of its own, the tag that its evaluations give most often"),
                  (1, "the file of a key file that makes the salt")):
    res = [foreign(seed, k, b, s, u, way) for seed in range(trials)]
    p, cnt = sum(r[0] for r in res) / trials, sum(r[1] for r in res) / trials
    check(p <= cnt, f"a file submitted to a key file that does not make its salt, {text}: accepted with probability "
                    f"{p:.5f}, count (c + w + 2 + 2m')/2^k {cnt:.5f} (c {sum(r[2] for r in res) / trials:.2f}, "
                    f"w {sum(r[3] for r in res) / trials:.2f}, m' {sum(r[4] for r in res) / trials:.2f} on average)")


def same_header(seed, kind, k, b, s, q):
    """One key file makes q files of one block, the message 0. The attacker answers 1 if two of them have
    one salt and one IV, and the same block and tag."""
    w = World(kind, seed, k, b, s, 1)
    seen = set()
    for _ in range(q):
        body, tag = w.seal(0, [0])  # body: salt, IV and block
        if (body, tag) in seen:
            return 1
        seen.add((body, tag))
    return 0


k, b, s, q, trials = 12, 3, 3, 4, 6000
ns, nb = 2**s - 1, 2**b - 1
real = sum(same_header(seed, "real", k, b, s, q) for seed in range(trials)) / trials
ideal = sum(same_header(seed, "w4", k, b, s, q) for seed in range(trials)) / trials
adv, term = real - ideal, q * (q - 1) / (ns * nb)
exact = 1 - math.prod(1 - i / (ns * nb) for i in range(q))
bound = q * (q - 1) / 2 ** (k + 1) + term
sd = math.sqrt(exact * (1 - exact) / trials)
check(abs(adv - exact) < 5 * sd and adv <= bound and adv > 0.4 * term,
      f"{q} files of one key file, one block and one message, {ns} salts and {nb} IVs: two of them with one salt and IV "
      f"are one file in the real world: advantage {adv:.4f} (expected {exact:.4f}), term sigma(sigma-1)/((2^s-1)(2^b-1)) "
      f"{term:.4f}, the whole bound {bound:.4f}")


def meets(seed, way, k, b, s, q, n, qe):
    """One key file makes q files of n blocks in world 4, and the attacker evaluates E under qe keys.
    way "known": it is told the input of the first block of the first file and puts it to E under each key.
    way "secret": it puts an input of its own to E under each key and evaluates R nowhere.
    way "guess": it evaluates R under qe guesses of a tweak key at the message of the first block, and puts
    to E under its i-th key the input that the i-th guess gives for the first block of the first file.
    Returns whether an evaluation meets a block; whether R was evaluated under the tweak key and E under
    the AES key of one salt; and whether an evaluation meets a block of a salt with both."""
    w = World("w4", seed, k, b, s, 1)
    rng = random.Random(H(seed, "meets", way))
    first = [rng.randrange(w.vb) for _ in range(n)]
    body, _ = w.seal(0, first)
    for _ in range(q - 1):
        w.seal(0, [rng.randrange(w.vb) for _ in range(n)])
    keys, guesses = rng.sample(range(w.vk), qe), set()
    if way == "known":
        for g in keys:
            w.eval_E(g, True, w.made[0][6][0][0])
    elif way == "secret":
        for g in keys:
            w.eval_E(g, True, rng.randrange(w.vb))
    else:
        guesses = set(rng.sample(range(w.vk), qe))
        for g, tk in zip(keys, sorted(guesses)):
            w.eval_E(g, True, first[0] ^ body[2] ^ (w.eval_R(tk, ("block", 0)) % w.vb))
    both = {f[2] for f in w.made if f[5] in keys and w.rho(0, ("tweak", f[2])) in guesses}
    met_both = False
    for key, forward, x, v in w.a_E:
        for f in w.made:
            if f[5] == key and f[2] in both and (x in {y for y, _ in f[6]} or v in {z for _, z in f[6]}):
                met_both = True
    return "E meets a block" in events_4(w), bool(both), met_both


print("5. The two counts of an evaluation of E that meets a block, in world 4")
k, b, s, q, n, qe, trials = 8, 6, 6, 2, 2, 16, 20000
sigma = q * n
first_count = qe / 2**k * (1 + sigma * (sigma + 7) / (2 * (2**b - 1)))
second_a, second_b = 2 * sigma * qe / (2**b * 2**k), q * qe * qe / 2 ** (2 * k)
res = {way: [meets(seed, way, k, b, s, q, n, qe) for seed in range(trials)] for way in ("known", "secret", "guess")}
rate = {way: [sum(r[i] for r in rs) / trials for i in range(3)] for way, rs in res.items()}
sd = {way: math.sqrt(max(rate[way][0], 1 / trials) / trials) for way in res}
print(f"        {q} files of {n} blocks, keys of {k} bits, blocks of {b} bits, q_e = {qe}, and q_tw = {qe} for the "
      f"attacker that guesses tweak keys")
check(rate["known"][0] <= first_count + 3 * sd["known"] and rate["known"][0] > 0.9 * qe / 2**k - 3 * sd["known"],
      f"told the input of a block: an evaluation meets a block in {rate['known'][0]:.4f} of the runs; q_e/2^k = "
      f"{qe / 2**k:.4f}, the count with known tweaks {first_count:.4f}")
check(rate["secret"][0] <= second_a + 3 * sd["secret"] and rate["secret"][0] > 0.7 * second_a,
      f"not told it, no evaluation of R: in {rate['secret'][0]:.4f} of the runs; the count with secret tweaks, "
      f"2 sigma q_e/(2^b 2^k) = {second_a:.4f}")
check(rate["guess"][0] <= second_a + second_b + 3 * sd["guess"] and abs(rate["guess"][1] - second_b) < 0.25 * second_b
      and rate["guess"][2] < 0.25 * second_b,
      f"with guesses of the tweak key: in {rate['guess'][0]:.4f} of the runs, within the two parts of the count, "
      f"{second_a:.4f} + {second_b:.4f}; R under the tweak key and E under the AES key of one salt in "
      f"{rate['guess'][1]:.4f}, where the count q q_tw q_e/2^(2k) is {second_b:.4f}; an evaluation meets a block of "
      f"such a salt in {rate['guess'][2]:.4f}")

sys.exit(1 if failed else 0)
