#include "Algorithms/MacGuffin/MacGuffin.h"
#include "Algorithms/MacGuffin/MacGuffinTables.h"

type16 MacGuffin::roundTransform(type16 a, type16 b, type16 c, size_t i) const
{
    type16 A = a ^ K[i][0];
    type16 B = b ^ K[i][1];
    type16 C = c ^ K[i][2];
    const type16 words[] = {A, B, C};
    const size_t inputBitsPerWord = 2;
    type16 t = 0;
    for (size_t j = 0; j < MacGuffinTables::sBoxCount; j++) {
        size_t x = 0;
        for (size_t inputBit = 0; inputBit < MacGuffinTables::sBoxInputBits; inputBit++) {
            size_t wordIndex = inputBit / inputBitsPerWord;
            size_t position = MacGuffinTables::inputPermutation[j][inputBit];
            type32 bit = (words[wordIndex] >> position) & 1u;
            x |= bit << inputBit;
        }
        type8 value = MacGuffinTables::sBox[j][x];
        for (size_t outputBit = 0; outputBit < MacGuffinTables::sBoxOutputBits; outputBit++) {
            size_t position = MacGuffinTables::outputPermutation[j][outputBit];
            type32 bit = (value >> outputBit) & 1u;
            t |= static_cast<type16>(bit << position);
        }
    }
    return t;
}
