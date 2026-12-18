#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Equal values within a file (ANALYSIS.md, sections 3.1 and 7.5). With independent uniform tweaks a
# block shows v_i = m_i XOR c_(i-1) XOR c_i = pi(y_i) XOR y_i, for the permutation pi of the file and
# uniform inputs y_i that nobody sees. This script checks, with a random permutation in the place of
# AES-256, what the analysis says of these values:
#
#   1. two blocks have equal values with probability 2/N for blocks of N values, twice the 1/N of
#      two uniform strings: counted over all permutations of blocks of 2 and 3 bits;
#   2. the list v_0 .. v_(n-1) differs from n uniform strings by at most n(n-1)/N, the term of the
#      bound of section 3.1: the exact distance for blocks of 2 and 3 bits;
#   3. a count of the equal pairs finds twice as many as among uniform strings, with the advantage of
#      two Poisson distributions: a simulation with blocks of 16 bits;
#   4. the table of section 7.5, for the 128-bit block: the expected pairs and the advantage of the
#      count for 2^64 to 2^67 blocks of one file.
#
# It needs Python 3 and nothing else, takes no argument and a few seconds, and exits with 1 if a
# figure is not what the analysis says. The simulation has a fixed seed.
#
#   tools/equal_values.py

import itertools
import math
import random
import sys
from collections import Counter
from fractions import Fraction

failed = False


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def value_counts(bits):
    """For every permutation of the blocks of that many bits: how often each value pi(y) XOR y comes,
    over all y. Returned as a count of the permutations for each such list."""
    size = 1 << bits
    groups = Counter()
    for perm in itertools.permutations(range(size)):
        counts = [0] * size
        for y in range(size):
            counts[perm[y] ^ y] += 1
        groups[tuple(counts)] += 1
    return groups


def pair_rate(groups, size):
    """The probability that two blocks have equal values, for a uniform permutation and two
    independent uniform inputs."""
    perms = sum(groups.values())
    equal = sum(weight * sum(c * c for c in counts) for counts, weight in groups.items())
    return Fraction(equal, perms * size * size)


def distance(groups, size, n):
    """The total variation distance between the values of n blocks and n uniform strings."""
    perms = sum(groups.values())
    total = perms * size**n
    uniform = Fraction(1, size**n)
    dist = Fraction(0)
    for values in itertools.product(range(size), repeat=n):
        ways = 0
        for counts, weight in groups.items():
            w = weight
            for v in values:
                w *= counts[v]
            ways += w
        dist += abs(Fraction(ways, total) - uniform)
    return dist / 2


def equal_pairs(values):
    return sum(c * (c - 1) // 2 for c in Counter(values).values())


def file_values(size, n, rng):
    """The values of the n blocks of one file: a permutation drawn value by value, at uniform inputs."""
    perm, taken, values = {}, set(), []
    for _ in range(n):
        y = rng.randrange(size)
        if y not in perm:
            z = rng.randrange(size)
            while z in taken:
                z = rng.randrange(size)
            perm[y] = z
            taken.add(z)
        values.append(perm[y] ^ y)
    return values


def poisson(mean, k):
    return math.exp(-mean + k * math.log(mean) - math.lgamma(k + 1))


def poisson_advantage(mean):
    """The total variation distance between the Poisson distributions with that mean and with twice it:
    the advantage of the best test on the number of equal pairs."""
    top = int(2 * mean + 40 * math.sqrt(2 * mean) + 40)
    return sum(max(0.0, poisson(mean, k) - poisson(2 * mean, k)) for k in range(top))


print("1. Two blocks with equal values, over all permutations")
small = {bits: value_counts(bits) for bits in (2, 3)}
for bits, groups in small.items():
    size = 1 << bits
    rate = pair_rate(groups, size)
    check(rate == Fraction(2, size), f"blocks of {bits} bits: probability {rate}, twice 1/{size}")

print("2. The distance from uniform strings, against the term n(n-1)/N")
for bits, groups in small.items():
    size = 1 << bits
    for n in (2, 3, 4):
        d = distance(groups, size, n)
        term = Fraction(n * (n - 1), size)
        check(d <= term, f"blocks of {bits} bits, n = {n}: distance {float(d):.4f}, term {float(term):.4f}, "
                         f"half of it {float(term / 2):.4f}")
    check(distance(groups, size, 2) == Fraction(1, size), f"blocks of {bits} bits, n = 2: the distance is half of the term")

print("3. A count of the equal pairs, blocks of 16 bits, 10000 files for each n")
rng = random.Random(1)
size, trials = 1 << 16, 10000
for n in (64, 256, 512):
    in_file = [equal_pairs(file_values(size, n, rng)) for _ in range(trials)]
    in_uniform = [equal_pairs([rng.randrange(size) for _ in range(n)]) for _ in range(trials)]
    mean = n * (n - 1) / (2 * size)  # the pairs expected among uniform strings
    mean_file, mean_uniform = sum(in_file) / trials, sum(in_uniform) / trials
    best = max(sum(c >= t for c in in_file) - sum(c >= t for c in in_uniform) for t in range(1, 60)) / trials
    expected = poisson_advantage(mean)
    slack = 5 / math.sqrt(trials)  # five standard errors of a mean or of a frequency, with room
    check(abs(mean_file - 2 * mean) < slack * math.sqrt(2 * mean) and abs(mean_uniform - mean) < slack * math.sqrt(mean),
          f"n = {n}: {mean_file:.3f} pairs in a file (expected {2 * mean:.3f}), "
          f"{mean_uniform:.3f} in uniform strings (expected {mean:.3f})")
    check(abs(best - expected) < slack,
          f"n = {n}: advantage of the count {best:.3f}, of the two Poisson distributions {expected:.3f}, "
          f"term n(n-1)/N {n * (n - 1) / size:.3f}")

print("4. The 128-bit block: the table of section 7.5")
table = {64: (1, 0.5, 0.24), 65: (4, 2, 0.44), 66: (16, 8, 0.76), 67: (64, 32, 0.98)}
for log_n, (pairs_file, pairs_uniform, advantage) in table.items():
    mean = 2.0 ** (2 * log_n - 129)  # n^2 / 2^129
    adv = poisson_advantage(mean)
    check(2 * mean == pairs_file and mean == pairs_uniform and round(adv, 2) == advantage,
          f"2^{log_n} blocks: {2 * mean:g} pairs in a file, {mean:g} in uniform strings, advantage {adv:.3f}")
mean = 2.0 ** (2 * 32 - 129)
print(f"        2^32 blocks: advantage about n^2/2^129 = 2^{math.log2(mean):.0f}")

sys.exit(1 if failed else 0)
