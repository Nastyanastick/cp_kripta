#pragma once

#include <vector>
#include <stdint.h>
#include <stddef.h>

using type8 = uint8_t;
using type16 = uint16_t;
using type32 = uint32_t;
using type64 = uint64_t;

using type = std::vector<uint8_t>;

class ISymmetricCipher {
public:
    virtual void setKey(const type& key) = 0;

    virtual size_t getBlockSize() const = 0;

    virtual type encrypt(const type& block) = 0;
    virtual type decrypt(const type& block) = 0;

    virtual ~ISymmetricCipher() = default;
};
