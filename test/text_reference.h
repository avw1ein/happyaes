// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "text.h"

// The oracle of the tests for src/text.cpp: see text_reference.cpp.
namespace reference {

// The canonical form of a phrase without the limit on its length: PHRASE_LONG is never returned.
PhraseFault canonical_phrase(SecretBuf &s);
// NFKC, with drop_ignorable without the default-ignorable code points.
void normalize(CodePoints &cp, bool drop_ignorable);

}  // namespace reference
