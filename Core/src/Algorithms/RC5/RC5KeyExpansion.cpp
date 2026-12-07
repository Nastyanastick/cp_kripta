#include <algorithm>
#include "Algorithms/RC5/RC5.h"

void RC5::expandKey(const type& key)
{
    size_t b = key.size();
    size_t c = std::max<size_t>(1, (b + u - 1) / u);
    size_t t = 2 * (r + 1);

    std::vector<type64> L(c, 0);
    for (size_t offset = 0; offset < b; offset += u) {
        size_t length = std::min(u, b - offset);
        L[offset / u] = readWord(key, offset, length);
    }

    type64 P;
    type64 Q;
    if (w == 16) {
        P = 0xB7E1u;
        Q = 0x9E37u;
    }
    else if (w == 32) {
        P = 0xB7E15163u;
        Q = 0x9E3779B9u;
    }
    else {
        P = 0xB7E151628AED2A6Bull;
        Q = 0x9E3779B97F4A7C15ull;
    }

    S.resize(t);
    S[0] = P;
    for (size_t i = 1; i < t; i++) {
        S[i] = (S[i - 1] + Q) & mask;
    }

    type64 A = 0;
    type64 B = 0;
    size_t i = 0;
    size_t j = 0;
    size_t iterations = 3 * std::max(t, c);

    for (size_t k = 0; k < iterations; k++) {
        type64 sum = (S[i] + A + B) & mask;
        A = rotateLeft(sum, 3);
        S[i] = A;

        type64 shift = (A + B) & mask;
        sum = (L[j] + shift) & mask;
        B = rotateLeft(sum, shift);
        L[j] = B;

        i = (i + 1) % t;
        j = (j + 1) % c;
    }
}
