#pragma once

#include "Interfaces/ISymmetricCipher.h"

class RC5 : public ISymmetricCipher {
private:
    std::vector<type64> S;
    size_t w;   // длина слова в битах
    size_t r;
    size_t u;   // длина слова в байтах
    type64 mask;

    void validateBlock(const type& block) const;
    void expandKey(const type& key);

    static type64 readWord(const type& bytes, size_t offset, size_t length);
    void writeWord(type& bytes, size_t offset, type64 word) const;

    type64 rotateLeft(type64 word, type64 shift) const;
    type64 rotateRight(type64 word, type64 shift) const;

public:
    RC5(size_t w, size_t r);

    void setKey(const type& key) override;

    size_t getBlockSize() const override;

    type encrypt(const type& block) override;
    type decrypt(const type& block) override;
};
