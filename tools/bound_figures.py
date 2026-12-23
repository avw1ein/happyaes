#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The figures of the bounds (ANALYSIS.md, sections 3.1 to 3.3, and the sections that quote them). This
# script recomputes with exact arithmetic every number that the text gives for the bounds, and checks the
# two counts that section 3.3 takes from a union bound against their exact distribution:
#
#   1. section 3.1: the terms of the salts and of the blocks for 2^32 and 2^64 files, and the work at
#      which the terms of the primitives reach 1;
#   2. section 3.2: the term of two files with one salt, the two values of the factor beta of q_e, the
#      evaluations of AES-256 at which its term reaches 1, the work at which the bound from HMAC-SHA-256
#      as a PRF reaches 1, and the numbers of files of one size at which the terms of the files and the
#      blocks reach 1;
#   3. section 3.3: the factor nu and the level 2^256/nu for 2^32 to 2^128 files made in all, the
#      multicollision bound with 100! and with three evaluations, the constants of a foreign file, the
#      term of the key files and that of two key files with one MAC key; and the figures of sections 7.5
#      and 12.1 that come from these bounds;
#   4. the two counts: the expected largest number of key files that make a file with one salt is at most
#      nu, and t of q uniform draws among N values are equal with probability at most
#      binom(q, t) N^-(t-1). Both are checked against the exact distribution of the largest number of
#      equal draws, for N from 3 to 1023 values and up to 128 draws, so for any way in which the files are
#      shared among the key files.
#
# It needs Python 3 and nothing else, takes no argument and a few seconds, and exits with 1 if a
# figure is not what the analysis says.
#
#   tools/bound_figures.py

import math
import sys
from fractions import Fraction
from math import comb, factorial

failed = False
N = 2**128 - 1  # the salts and the IVs: the 128-bit values that are not all zero


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def lg(x):
    """log2 of a positive integer or fraction, also far beyond the range of a float."""
    x = Fraction(x)
    return math.log2(x.numerator) - math.log2(x.denominator)


def nu(q, u=None, n=N):
    """The factor of section 3.3, sum over t = 1 .. u of min(1, q^t / (t! n^(t-1))), and an upper bound
    of what is left of it when u is unbounded: (value, bound of the rest)."""
    total, t = Fraction(0), 1
    while u is None or t <= u:
        term = Fraction(q**t, factorial(t) * n ** (t - 1))
        if term >= 1:
            total += 1
        else:
            total += term
            if u is None and term < Fraction(1, 2**200):
                # each further term is at most q/(n (t+1)) < 1/2 times the one before it
                return total, 2 * term
        t += 1
    return total, Fraction(0)


def at_most(q, n, t):
    """The number of the sequences of q draws among n values in which no value comes more than t times."""
    ways = [1] + [0] * q  # ways[c]: c draws put on the values so far
    for _ in range(n):
        new = [0] * (q + 1)
        for c, w in enumerate(ways):
            if w:
                for i in range(min(t, q - c) + 1):
                    new[c + i] += comb(c + i, i) * w
        ways = new
    return ways[q]


print("1. Section 3.1")
q = 2**32
salts = Fraction(q * (q - 1), 2 * N)
check(round(lg(salts)) == -65, f"a salt drawn twice among 2^32 files: 2^{lg(salts):.2f}")
q = 2**64
salts = Fraction(q * (q - 1), 2 * N)
check(Fraction(49, 100) < salts < Fraction(1, 2), f"2^64 files: the term of the salts is {float(salts):.6f}, about 1/2")
n = 2**32
check(round(lg(Fraction(n * (n - 1), 2**128))) == -64 and n * 16 == 64 * 2**30,
      f"a file of 2^32 blocks, {n * 16 // 2**30} GiB: n(n-1)/2^128 = 2^{lg(Fraction(n * (n - 1), 2**128)):.2f}")
for files, blocks, text in ((1, 2**64, "one file of 2^64 blocks, 256 EiB"), (2**64, 2**32, "2^64 files of 2^32 blocks")):
    term = Fraction(files * blocks * (blocks - 1), 2**128)
    check(abs(lg(term)) < 0.01, f"{text}: sigma(n-1)/2^128 = 2^{lg(term):.6f}")
check(2**64 * 16 == 256 * 2**60, "2^64 blocks are 256 EiB")
q = qd = 2**32
check(round(lg(Fraction(2**256, 3 * q + qd))) == 222, f"(3q + q_d) t/2^256 = 1 at t = 2^{lg(Fraction(2**256, 3 * q + qd)):.2f} for 2^32 files")
check(round(lg(Fraction(2**256, q + qd + 1))) == 223, f"(q + q_d + 1) t/2^256 = 1 at t = 2^{lg(Fraction(2**256, q + qd + 1)):.2f}")

print("2. Section 3.2")
sigma = 2**64
pair = Fraction(sigma * (sigma - 1), N * N)
check(round(lg(pair)) == -128, f"two files with one salt, 2^64 blocks in all: sigma(sigma-1)/(2^128-1)^2 = 2^{lg(pair):.6f}")
sigma = 2**60
bracket = Fraction(sigma * (sigma + 7), 2 * N)
check(bracket < Fraction(1, 2**8) and sigma * 16 == 16 * 2**60,
      f"below 2^60 blocks, 16 EiB, the first value of beta is below 1 + 2^{lg(bracket):.2f}, below 1 + 2^-8")


def beta(sigma, q, qtw):
    """The factor of q_e of section 3.2: the smaller of the count with known tweaks and the count with
    secret tweaks."""
    known = 1 + Fraction(sigma * (sigma + 7), 2 * N)
    secret = Fraction(sigma, 2**127) + Fraction(q * qtw, 2**256)
    return min(known, secret), known, secret


for e, shown in ((32, -95), (48, -79), (60, -67)):
    v, known, secret = beta(2**e, 2**32, 2**96)  # q q_tw = 2^128
    check(v == secret and round(lg(v)) == shown and round(256 - lg(v)) == 256 - shown,
          f"2^{e} blocks in all, q q_tw = 2^128: beta = 2^{lg(v):.2f}, and beta q_e/2^256 is 1 at 2^{256 - lg(v):.2f} "
          f"evaluations of AES-256")
check(Fraction(2**383, 2**60) == 2**323 and Fraction(2 * 2**60, 2**128 * 2**256) == Fraction(2**60, 2**383),
      "sections 3.2 and 7.1: 2 sigma/(2^128 2^256) is sigma/2^383, which for 2^60 blocks is 1 at 2^323 evaluations")
q = 2**32
v, known, secret = beta(2**60, q, 2**256 // q)
check(v > 1 and beta(2**60, q, 2**200)[0] < Fraction(1, 2**23),
      "beta is above 1 from q_tw = 2^256/q on, and below 2^-23 for 2^32 files, 2^60 blocks and q_tw = 2^200")
check(round(256 - math.log2(3), 1) == 254.4, f"3 t/2^256 = 1 at t = 2^{256 - math.log2(3):.2f}: the bound from HMAC-SHA-256 as a PRF")


def files_at_one(blocks):
    """The largest number of files of that many blocks for which the terms of the files and the blocks of
    section 3.2 stay below 1, as log2."""
    def terms(q):
        s = q * blocks
        return Fraction(q * (q - 1), 2**257) + Fraction(s * (blocks - 1), 2**128) + Fraction(s * (s - 1), N * N)
    lo, hi = 1, 2**130
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if terms(mid) < 1 else (lo, mid)
    return lg(lo)


sizes = ((1, "one block", 128), (1024 // 16 + 1, "1 KiB", 116), (2**20 // 16 + 1, "1 MiB", 96),
         (2**30 // 16 + 1, "1 GiB", 76), (2**36 // 16 + 1, "64 GiB", 64))
for blocks, text, expected in sizes:
    got = files_at_one(blocks)
    check(abs(got - expected) < 0.35, f"files of {text} ({blocks} blocks): the terms stay below 1 up to 2^{got:.2f} files, "
                                      f"about 2^{expected}")
mib = 2**20 // 16 + 1
check(Fraction(2**96 * mib * (mib - 1), 2**128) > 1, "2^96 files of 1 MiB: sigma(n-1)/2^128 is above 1")
check(2**96 * mib**2 == 2**96 * mib * mib and round(lg(Fraction(2**96 * 2**32, 2**128))) == 0,
      "section 7.5: 2^96 files of 2^16 blocks give q n^2/2^128 = 1 equal pair, as one file of 2^64 blocks does")

print("3. Section 3.3")
table = ((32, None, 256.0), (64, "1.5", 255.4), (80, "2.0", 255.0), (96, "3.04", 254.4), (112, "7.0", 253.2))
for e, shown, level in table:
    v, rest = nu(2**e)
    value = float(v)
    text = f"{value:.{len(shown) - 2}f}" if shown else f"1 + 2^{lg(v - 1):.2f}"
    ok = (text == shown) if shown else round(lg(v - 1)) == -65
    check(ok and round(256 - lg(v), 1) == level, f"2^{e} files in all: nu = {text}, 2^256/nu = 2^{256 - lg(v):.2f}")
v, rest = nu(N)
check(v + rest <= Fraction(3404, 100) and round(256 - lg(v + rest), 1) >= 250.9,
      f"below 2^128 files: nu at most {float(v + rest):.6f}, at most 34.04, and 2^256/nu at least 2^{256 - lg(v + rest):.2f}")
check(all(nu(q2, u)[0] <= nu(q2)[0] + nu(q2)[1] for q2 in (2**64, 2**96) for u in (1, 2, 5, 40)) and nu(2**64, 1)[0] == 1,
      "nu for u key files is at most nu for any number, and 1 for one key file")
check(factorial(34) < N < factorial(35),
      f"34! = 2^{lg(factorial(34)):.2f} is below 2^128 - 1 and 35! = 2^{lg(factorial(35)):.2f} above it")
q = 2**128
check(Fraction(q * (q - 1), N * N) > 1, "from 2^128 files on, sigma(sigma-1)/(2^128-1)^2 is above 1")
check(lg(factorial(100)) > 524.7 and lg(Fraction(2**256, factorial(100))) < -268,
      f"100! = 2^{lg(factorial(100)):.2f}, above 2^524.7; 2^256/100! = 2^{lg(Fraction(2**256, factorial(100))):.2f}, below 2^-268")
qh = 2**256
union = Fraction(comb(qh, 100), 2 ** (256 * 99))
check(union <= Fraction(2**256, factorial(100)), "binom(2^256, 100) 2^(-256*99) is at most 2^256/100!")
qh = 2**128
three = Fraction(comb(qh, 3), 2**512)
check(three < Fraction(1, 2**130), f"q_h = 2^128: binom(q_h, 3) 2^-512 = 2^{lg(three):.2f}, below 2^-130")
v, rest = nu(N)
const = 9902 + 2 * (v + rest)
check(lg(const) < 13.3 and lg(const) - 256 < -242.7 and 9900 == 99 * 99 + 99,
      f"9902 + 2 nu is at most {float(const):.2f} = 2^{lg(const):.4f}, below 2^13.3; per file 2^{lg(const) - 256:.3f}, "
      f"below 2^-242.7")
v64, _ = nu(2**64)
check(round(float(8 + 2 * v64), 2) == 11.0 and 6 + 4 == 10, f"q_h <= 2^128, 2^64 files: 8 + 2 nu = {float(8 + 2 * v64):.6f}, about 11")
u = 2**64
check(abs(lg(Fraction(u * (u - 1), 2**257)) + 129) < 0.001, f"2^64 key files: u(u-1)/2^257 = 2^{lg(Fraction(u * (u - 1), 2**257)):.6f}")
q = N
mac = Fraction(q * (q - 1), 2**257 * N)
check(mac < Fraction(1, 2**129), f"two key files with one MAC key, below 2^128 files: q(q-1)/(2^257 (2^128-1)) = 2^{lg(mac):.6f}, below 2^-129")
check(Fraction(1, 2**256 * N) <= Fraction(2, N * N), "one MAC key for two files of two key files, 2^-256/(2^128-1), is below 2/(2^128-1)^2")
v, _ = nu(2**64)
check(round(256 - lg(v), 1) == 255.4, f"section 12.1: 2^64 files in all, 2^256/nu = 2^{256 - lg(v):.2f}")
check(256 - 32 == 224 and Fraction(128 * 2**126, 2**256) == Fraction(128, 2**130),
      "section 12.1: 2^256/u is 2^224 for 2^32 users, and (d + 128) p/2^256 is (d + 128)/2^130 at p = 2^126")

print("4. The two counts, against the exact distribution of the largest number of equal draws")
cases, closest_tail, closest_mean = 0, (0, ""), (0, "")
for n in (3, 7, 15, 31, 63, 127, 255, 511, 1023):
    for q in (2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128):
        if q > 2 * n:
            continue
        top = q if q <= 16 else 9
        below = [Fraction(at_most(q, n, t), n**q) for t in range(top + 1)]  # P(largest <= t)
        at_least = [1 - below[t - 1] for t in range(1, top + 1)]  # P(largest >= t), t = 1 .. top
        for t in range(1, top + 1):
            union = min(Fraction(1), Fraction(comb(q, t), n ** (t - 1)))
            cases += 1
            if at_least[t - 1] > union:
                check(False, f"N = {n}, q = {q}: P({t} equal draws) = {float(at_least[t - 1])} above binom(q,t) N^-(t-1)")
            elif 2 <= t and union < 1 and at_least[t - 1] / union > closest_tail[0]:
                closest_tail = (at_least[t - 1] / union, f"N = {n}, q = {q}, t = {t}")
        for u in sorted({2, 3, 4, 5, 6, 8, top} & set(range(2, top + 1))):
            mean = sum(at_least[:u])  # E[min(u, largest)]: the largest number of key files with one salt
            bound = nu(q, u, n)[0]
            cases += 1
            if mean > bound:
                check(False, f"N = {n}, q = {q}, u = {u}: E = {float(mean)} above nu = {float(bound)}")
            elif bound < u and mean / bound > closest_mean[0]:
                closest_mean = (mean / bound, f"N = {n}, q = {q}, u = {u}: {float(mean):.4f} against {float(bound):.4f}")
check(not failed, f"{cases} cases, none above its bound")
print(f"        closest: t equal draws {float(closest_tail[0]):.3f} of binom(q,t) N^-(t-1) where that is below 1 "
      f"({closest_tail[1]});")
print(f"        the expected largest number {float(closest_mean[0]):.3f} of nu where nu is below u ({closest_mean[1]})")

sys.exit(1 if failed else 0)
