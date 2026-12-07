#pragma once

#include "Interfaces/ISymmetricCipher.h"

class MacGuffin : public ISymmetricCipher {
private:
    static const size_t wordSize = 2;
    static const size_t blockSize = 4 * wordSize;
    static const size_t keySize = 2 * blockSize;
    static const size_t rounds = 32;

    type16 K[rounds][3] = {};
    bool keySet = false;

    void validateBlock(const type& block) const;
    void expandKey(const type& key);

    static type16 readWord(const type& bytes, size_t offset);
    static void writeWord(type& bytes, size_t offset, type16 word);
    static type writeBlock(type16 left, type16 a, type16 b, type16 c);

    type16 roundTransform(type16 a, type16 b, type16 c, size_t i) const;
    void encryptWords(type16& left, type16& a, type16& b, type16& c) const;

public:
    void setKey(const type& key) override;

    size_t getBlockSize() const override;

    type encrypt(const type& block) override;
    type decrypt(const type& block) override;
};
