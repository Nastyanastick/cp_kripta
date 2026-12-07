#include "Algorithms/MacGuffin/MacGuffin.h"
#include "Errors.h"

void MacGuffin::setKey(const type& key)
{
    if (key.size() != keySize) {
        throw Error::KEYSIZE;
    }
    expandKey(key);
    keySet = true;
}

size_t MacGuffin::getBlockSize() const
{
    return blockSize;
}

void MacGuffin::validateBlock(const type& block) const
{
    if (block.size() != getBlockSize()) {
        throw Error::BLOCKSIZE;
    }
    if (!keySet) {
        throw Error::KEYNOTSET;
    }
}

type16 MacGuffin::readWord(const type& bytes, size_t offset)
{
    type16 low = bytes[offset];
    type16 high = bytes[offset + 1];
    return static_cast<type16>(low | (high << 8));
}

void MacGuffin::writeWord(type& bytes, size_t offset, type16 word)
{
    bytes[offset] = static_cast<type8>(word);
    bytes[offset + 1] = static_cast<type8>(word >> 8);
}

type MacGuffin::writeBlock(type16 left, type16 a, type16 b, type16 c)
{
    type result(blockSize);
    writeWord(result, 0, left);
    writeWord(result, wordSize, a);
    writeWord(result, 2 * wordSize, b);
    writeWord(result, 3 * wordSize, c);
    return result;
}

void MacGuffin::encryptWords(type16& left, type16& a, type16& b, type16& c) const
{
    for (size_t i = 0; i < rounds; i++) {
        type16 t = roundTransform(a, b, c, i);
        type16 newLeft = left ^ t;
        left = a;
        a = b;
        b = c;
        c = newLeft;
    }
}

type MacGuffin::encrypt(const type& block)
{
    validateBlock(block);
    type16 left = readWord(block, 0);
    type16 a = readWord(block, wordSize);
    type16 b = readWord(block, 2 * wordSize);
    type16 c = readWord(block, 3 * wordSize);
    encryptWords(left, a, b, c);
    return writeBlock(left, a, b, c);
}

type MacGuffin::decrypt(const type& block)
{
    validateBlock(block);

    type16 left = readWord(block, 0);
    type16 a = readWord(block, wordSize);
    type16 b = readWord(block, 2 * wordSize);
    type16 c = readWord(block, 3 * wordSize);
    for (size_t i = rounds; i > 0; i--) {
        type16 oldC = c;
        c = b;
        b = a;
        a = left;
        left = oldC;
        type16 t = roundTransform(a, b, c, i - 1);
        left ^= t;
    }
    return writeBlock(left, a, b, c);
}
