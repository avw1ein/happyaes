// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The AES S-box and its inverse as circuits of AND, XOR and XNOR gates over 64 parallel lanes: q[k]
// holds bit k of the byte of every lane (q[7] the most significant bit), in and out. No table and no
// branch, so neither an address nor the time depends on the bytes.
//
// The circuits are those of the circuit minimization team of Joan Boyar and Rene Peralta, published
// as straight-line programs on http://cs-www.cs.yale.edu/homes/peralta/CircuitStuff/CMT.html:
// SLP_AES_113.txt for the S-box (their circuit of "A new combinational logic minimization technique
// with applications to cryptology", SEA 2010, https://eprint.iacr.org/2009/191, improved by Cagdas
// Calik) and Sinv.txt for the inverse. The page states no licence. What is taken from it is the list
// of gates, which is written out below in C++ gate for gate and in the order of the listings (U0 to
// U7 are u0 to u7, a name in capitals is the same name in small letters); no code of another
// implementation is used. test_primitives checks both circuits on all 256 bytes against the S-box
// computed from its definition in FIPS 197.
#pragma once

#include <cstdint>

// The S-box: 113 gates (32 AND, 77 XOR, 4 XNOR), the listing SLP_AES_113.txt.
static inline void aes_sbox(uint64_t q[8])
{
  const uint64_t u0 = q[7], u1 = q[6], u2 = q[5], u3 = q[4], u4 = q[3], u5 = q[2], u6 = q[1], u7 = q[0];
  const uint64_t y14 = u3 ^ u5;
  const uint64_t y13 = u0 ^ u6;
  const uint64_t y9 = u0 ^ u3;
  const uint64_t y8 = u0 ^ u5;
  const uint64_t t0 = u1 ^ u2;
  const uint64_t y1 = t0 ^ u7;
  const uint64_t y4 = y1 ^ u3;
  const uint64_t y12 = y13 ^ y14;
  const uint64_t y2 = y1 ^ u0;
  const uint64_t y5 = y1 ^ u6;
  const uint64_t y3 = y5 ^ y8;
  const uint64_t t1 = u4 ^ y12;
  const uint64_t y15 = t1 ^ u5;
  const uint64_t y20 = t1 ^ u1;
  const uint64_t y6 = y15 ^ u7;
  const uint64_t y10 = y15 ^ t0;
  const uint64_t y11 = y20 ^ y9;
  const uint64_t y7 = u7 ^ y11;
  const uint64_t y17 = y10 ^ y11;
  const uint64_t y19 = y10 ^ y8;
  const uint64_t y16 = t0 ^ y11;
  const uint64_t y21 = y13 ^ y16;
  const uint64_t y18 = u0 ^ y16;
  const uint64_t t2 = y12 & y15;
  const uint64_t t3 = y3 & y6;
  const uint64_t t4 = t3 ^ t2;
  const uint64_t t5 = y4 & u7;
  const uint64_t t6 = t5 ^ t2;
  const uint64_t t7 = y13 & y16;
  const uint64_t t8 = y5 & y1;
  const uint64_t t9 = t8 ^ t7;
  const uint64_t t10 = y2 & y7;
  const uint64_t t11 = t10 ^ t7;
  const uint64_t t12 = y9 & y11;
  const uint64_t t13 = y14 & y17;
  const uint64_t t14 = t13 ^ t12;
  const uint64_t t15 = y8 & y10;
  const uint64_t t16 = t15 ^ t12;
  const uint64_t t17 = t4 ^ y20;
  const uint64_t t18 = t6 ^ t16;
  const uint64_t t19 = t9 ^ t14;
  const uint64_t t20 = t11 ^ t16;
  const uint64_t t21 = t17 ^ t14;
  const uint64_t t22 = t18 ^ y19;
  const uint64_t t23 = t19 ^ y21;
  const uint64_t t24 = t20 ^ y18;
  const uint64_t t25 = t21 ^ t22;
  const uint64_t t26 = t21 & t23;
  const uint64_t t27 = t24 ^ t26;
  const uint64_t t28 = t25 & t27;
  const uint64_t t29 = t28 ^ t22;
  const uint64_t t30 = t23 ^ t24;
  const uint64_t t31 = t22 ^ t26;
  const uint64_t t32 = t31 & t30;
  const uint64_t t33 = t32 ^ t24;
  const uint64_t t34 = t23 ^ t33;
  const uint64_t t35 = t27 ^ t33;
  const uint64_t t36 = t24 & t35;
  const uint64_t t37 = t36 ^ t34;
  const uint64_t t38 = t27 ^ t36;
  const uint64_t t39 = t29 & t38;
  const uint64_t t40 = t25 ^ t39;
  const uint64_t t41 = t40 ^ t37;
  const uint64_t t42 = t29 ^ t33;
  const uint64_t t43 = t29 ^ t40;
  const uint64_t t44 = t33 ^ t37;
  const uint64_t t45 = t42 ^ t41;
  const uint64_t z0 = t44 & y15;
  const uint64_t z1 = t37 & y6;
  const uint64_t z2 = t33 & u7;
  const uint64_t z3 = t43 & y16;
  const uint64_t z4 = t40 & y1;
  const uint64_t z5 = t29 & y7;
  const uint64_t z6 = t42 & y11;
  const uint64_t z7 = t45 & y17;
  const uint64_t z8 = t41 & y10;
  const uint64_t z9 = t44 & y12;
  const uint64_t z10 = t37 & y3;
  const uint64_t z11 = t33 & y4;
  const uint64_t z12 = t43 & y13;
  const uint64_t z13 = t40 & y5;
  const uint64_t z14 = t29 & y2;
  const uint64_t z15 = t42 & y9;
  const uint64_t z16 = t45 & y14;
  const uint64_t z17 = t41 & y8;
  const uint64_t tc1 = z15 ^ z16;
  const uint64_t tc2 = z10 ^ tc1;
  const uint64_t tc3 = z9 ^ tc2;
  const uint64_t tc4 = z0 ^ z2;
  const uint64_t tc5 = z1 ^ z0;
  const uint64_t tc6 = z3 ^ z4;
  const uint64_t tc7 = z12 ^ tc4;
  const uint64_t tc8 = z7 ^ tc6;
  const uint64_t tc9 = z8 ^ tc7;
  const uint64_t tc10 = tc8 ^ tc9;
  const uint64_t tc11 = tc6 ^ tc5;
  const uint64_t tc12 = z3 ^ z5;
  const uint64_t tc13 = z13 ^ tc1;
  const uint64_t tc14 = tc4 ^ tc12;
  const uint64_t s3 = tc3 ^ tc11;
  const uint64_t tc16 = z6 ^ tc8;
  const uint64_t tc17 = z14 ^ tc10;
  const uint64_t tc18 = tc13 ^ tc14;
  const uint64_t s7 = ~(z12 ^ tc18);
  const uint64_t tc20 = z15 ^ tc16;
  const uint64_t tc21 = tc2 ^ z11;
  const uint64_t s0 = tc3 ^ tc16;
  const uint64_t s6 = ~(tc10 ^ tc18);
  const uint64_t s4 = tc14 ^ s3;
  const uint64_t s1 = ~(s3 ^ tc16);
  const uint64_t tc26 = tc17 ^ tc20;
  const uint64_t s2 = ~(tc26 ^ z17);
  const uint64_t s5 = tc21 ^ tc17;
  q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

// The inverse S-box: 121 gates (34 AND, 83 XOR, 4 XNOR), the listing Sinv.txt.
static inline void aes_inv_sbox(uint64_t q[8])
{
  const uint64_t u0 = q[7], u1 = q[6], u2 = q[5], u3 = q[4], u4 = q[3], u5 = q[2], u6 = q[1], u7 = q[0];
  const uint64_t y0 = u0 ^ u3;
  const uint64_t y2 = ~(u1 ^ u3);
  const uint64_t y4 = u0 ^ y2;
  const uint64_t rtl0 = u6 ^ u7;
  const uint64_t y1 = y2 ^ rtl0;
  const uint64_t y7 = ~(u2 ^ y1);
  const uint64_t rtl1 = u3 ^ u4;
  const uint64_t y6 = ~(u7 ^ rtl1);
  const uint64_t y3 = y1 ^ rtl1;
  const uint64_t rtl2 = ~(u0 ^ u2);
  const uint64_t y5 = u5 ^ rtl2;
  const uint64_t sa1 = y0 ^ y2;
  const uint64_t sa0 = y1 ^ y3;
  const uint64_t sb1 = y4 ^ y6;
  const uint64_t sb0 = y5 ^ y7;
  const uint64_t ah = y0 ^ y1;
  const uint64_t al = y2 ^ y3;
  const uint64_t aa = sa0 ^ sa1;
  const uint64_t bh = y4 ^ y5;
  const uint64_t bl = y6 ^ y7;
  const uint64_t bb = sb0 ^ sb1;
  const uint64_t ab20 = sa0 ^ sb0;
  const uint64_t ab22 = al ^ bl;
  const uint64_t ab23 = y3 ^ y7;
  const uint64_t ab21 = sa1 ^ sb1;
  const uint64_t abcd1 = ah & bh;
  const uint64_t rr1 = y0 & y4;
  const uint64_t ph11 = ab20 ^ abcd1;
  const uint64_t t01 = y1 & y5;
  const uint64_t ph01 = t01 ^ abcd1;
  const uint64_t abcd2 = al & bl;
  const uint64_t r1 = y2 & y6;
  const uint64_t pl11 = ab22 ^ abcd2;
  const uint64_t r2 = y3 & y7;
  const uint64_t pl01 = r2 ^ abcd2;
  const uint64_t r3 = sa0 & sb0;
  const uint64_t vr1 = aa & bb;
  const uint64_t pr1 = vr1 ^ r3;
  const uint64_t wr1 = sa1 & sb1;
  const uint64_t qr1 = wr1 ^ r3;
  const uint64_t ab0 = ph11 ^ rr1;
  const uint64_t ab1 = ph01 ^ ab21;
  const uint64_t ab2 = pl11 ^ r1;
  const uint64_t ab3 = pl01 ^ qr1;
  const uint64_t cp1 = ab0 ^ pr1;
  const uint64_t cp2 = ab1 ^ qr1;
  const uint64_t cp3 = ab2 ^ pr1;
  const uint64_t cp4 = ab3 ^ ab23;
  const uint64_t tinv1 = cp3 ^ cp4;
  const uint64_t tinv2 = cp3 & cp1;
  const uint64_t tinv3 = cp2 ^ tinv2;
  const uint64_t tinv4 = cp1 ^ cp2;
  const uint64_t tinv5 = cp4 ^ tinv2;
  const uint64_t tinv6 = tinv5 & tinv4;
  const uint64_t tinv7 = tinv3 & tinv1;
  const uint64_t d2 = cp4 ^ tinv7;
  const uint64_t d0 = cp2 ^ tinv6;
  const uint64_t tinv8 = cp1 & cp4;
  const uint64_t tinv9 = tinv4 & tinv8;
  const uint64_t tinv10 = tinv4 ^ tinv2;
  const uint64_t d1 = tinv9 ^ tinv10;
  const uint64_t tinv11 = cp2 & cp3;
  const uint64_t tinv12 = tinv1 & tinv11;
  const uint64_t tinv13 = tinv1 ^ tinv2;
  const uint64_t d3 = tinv12 ^ tinv13;
  const uint64_t sd1 = d1 ^ d3;
  const uint64_t sd0 = d0 ^ d2;
  const uint64_t dl = d0 ^ d1;
  const uint64_t dh = d2 ^ d3;
  const uint64_t dd = sd0 ^ sd1;
  const uint64_t abcd3 = dh & bh;
  const uint64_t rr2 = d3 & y4;
  const uint64_t t02 = d2 & y5;
  const uint64_t abcd4 = dl & bl;
  const uint64_t r4 = d1 & y6;
  const uint64_t r5 = d0 & y7;
  const uint64_t r6 = sd0 & sb0;
  const uint64_t vr2 = dd & bb;
  const uint64_t wr2 = sd1 & sb1;
  const uint64_t abcd5 = dh & ah;
  const uint64_t r7 = d3 & y0;
  const uint64_t r8 = d2 & y1;
  const uint64_t abcd6 = dl & al;
  const uint64_t r9 = d1 & y2;
  const uint64_t r10 = d0 & y3;
  const uint64_t r11 = sd0 & sa0;
  const uint64_t vr3 = dd & aa;
  const uint64_t wr3 = sd1 & sa1;
  const uint64_t ph12 = rr2 ^ abcd3;
  const uint64_t ph02 = t02 ^ abcd3;
  const uint64_t pl12 = r4 ^ abcd4;
  const uint64_t pl02 = r5 ^ abcd4;
  const uint64_t pr2 = vr2 ^ r6;
  const uint64_t qr2 = wr2 ^ r6;
  const uint64_t p0 = ph12 ^ pr2;
  const uint64_t p1 = ph02 ^ qr2;
  const uint64_t p2 = pl12 ^ pr2;
  const uint64_t p3 = pl02 ^ qr2;
  const uint64_t ph13 = r7 ^ abcd5;
  const uint64_t ph03 = r8 ^ abcd5;
  const uint64_t pl13 = r9 ^ abcd6;
  const uint64_t pl03 = r10 ^ abcd6;
  const uint64_t pr3 = vr3 ^ r11;
  const uint64_t qr3 = wr3 ^ r11;
  const uint64_t p4 = ph13 ^ pr3;
  const uint64_t s7 = ph03 ^ qr3;
  const uint64_t p6 = pl13 ^ pr3;
  const uint64_t p7 = pl03 ^ qr3;
  const uint64_t s3 = p1 ^ p6;
  const uint64_t s6 = p2 ^ p6;
  const uint64_t s0 = p3 ^ p6;
  const uint64_t x11 = p0 ^ p2;
  const uint64_t s5 = s0 ^ x11;
  const uint64_t x13 = p4 ^ p7;
  const uint64_t x14 = x11 ^ x13;
  const uint64_t s1 = s3 ^ x14;
  const uint64_t x16 = p1 ^ s7;
  const uint64_t s2 = x14 ^ x16;
  const uint64_t x18 = p0 ^ p4;
  const uint64_t x19 = s5 ^ x16;
  const uint64_t s4 = x18 ^ x19;
  q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}
