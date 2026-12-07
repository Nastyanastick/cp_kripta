#include "Algorithms/MacGuffin/MacGuffin.h"

void MacGuffin::expandKey(const type& key)
{
    for (size_t h = 0; h < rounds; h++) {
        K[h][0] = 0;
        K[h][1] = 0;
        K[h][2] = 0;
    }
    for (size_t offset = 0; offset < keySize; offset += blockSize) {
        type16 left = readWord(key, offset);
        type16 a = readWord(key, offset + wordSize);
        type16 b = readWord(key, offset + 2 * wordSize);
        type16 c = readWord(key, offset + 3 * wordSize);
        for (size_t h = 0; h < rounds; h++) {
            encryptWords(left, a, b, c);
            K[h][0] ^= left;
            K[h][1] ^= a;
            K[h][2] ^= b;
        }
    }
}
