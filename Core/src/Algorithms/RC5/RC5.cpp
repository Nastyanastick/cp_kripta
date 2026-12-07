#include <limits>
#include "Algorithms/RC5/RC5.h"
#include "Errors.h"

RC5::RC5(size_t w, size_t r)
    : w(w),
    r(r),
    u(w / 8)
{
    if (w != 16 && w != 32 && w != 64) {
        throw Error::WORDSIZE;
    }
    const size_t maxRounds = 255;
    if (r > maxRounds) {
        throw Error::ROUNDCOUNT;
    }
    mask = std::numeric_limits<type64>::max() >> (std::numeric_limits<type64>::digits - w);
}

void RC5::setKey(const type& key)
{
    const size_t maxKeySize = 255;
    if (key.size() > maxKeySize) {
        throw Error::KEYSIZE;
    }
    expandKey(key);
}

size_t RC5::getBlockSize() const
{
    return 2 * u;
}

void RC5::validateBlock(const type& block) const
{
    if (block.size() != getBlockSize()) {
        throw Error::BLOCKSIZE;
    }
    if (S.empty()) {
        throw Error::KEYNOTSET;
    }
}

type64 RC5::readWord(const type& bytes, size_t offset, size_t length)
{
    type64 word = 0;
    for (size_t i = length; i > 0; i--) {
        word = (word << 8) + bytes[offset + i - 1];
    }
    return word;
}

void RC5::writeWord(type& bytes, size_t offset, type64 word) const
{
    for (size_t i = 0; i < u; i++) {
        bytes[offset + i] = static_cast<type8>(word);
        word >>= 8;
    }
}

type64 RC5::rotateLeft(type64 word, type64 shift) const
{
    shift %= w;
    if (shift == 0) {
        return word;
    }
    return ((word << shift) | (word >> (w - shift))) & mask;
}

type64 RC5::rotateRight(type64 word, type64 shift) const
{
    shift %= w;
    if (shift == 0) {
        return word;
    }
    return ((word >> shift) | (word << (w - shift))) & mask;
}

type RC5::encrypt(const type& block)
{
    validateBlock(block);

    type64 A = readWord(block, 0, u);
    type64 B = readWord(block, u, u);
    A = (A + S[0]) & mask;
    B = (B + S[1]) & mask;
    for (size_t i = 1; i <= r; i++) {
        type64 rotatedA = rotateLeft(A ^ B, B);
        A = (rotatedA + S[2 * i]) & mask;

        type64 rotatedB = rotateLeft(B ^ A, A);
        B = (rotatedB + S[2 * i + 1]) & mask;
    }
    type result(getBlockSize());
    writeWord(result, 0, A);
    writeWord(result, u, B);
    return result;
}

type RC5::decrypt(const type& block)
{
    validateBlock(block);
    type64 A = readWord(block, 0, u);
    type64 B = readWord(block, u, u);
    for (size_t i = r; i > 0; i--) {
        type64 differenceB = (B - S[2 * i + 1]) & mask;
        B = rotateRight(differenceB, A) ^ A;

        type64 differenceA = (A - S[2 * i]) & mask;
        A = rotateRight(differenceA, B) ^ B;
    }
    B = (B - S[1]) & mask;
    A = (A - S[0]) & mask;
    type result(getBlockSize());
    writeWord(result, 0, A);
    writeWord(result, u, B);
    return result;
}
