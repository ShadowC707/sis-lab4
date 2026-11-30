#include "key.h"

#include <algorithm>
#include <bitset>
#include <cstddef>

namespace {

    // 4 weak keys (with correct odd parity): E_K(E_K(x)) = x.
    const std::uint64_t WEAK_KEYS[4] = {
        0x0101010101010101ULL,
        0xFEFEFEFEFEFEFEFEULL,
        0xE0E0E0E0F1F1F1F1ULL,
        0x1F1F1F1F0E0E0E0EULL };

    // 12 semi-weak keys = 6 pairs (K1, K2): E_K2(E_K1(x)) = x.
    const std::uint64_t SEMI_WEAK_KEYS[12] = {
        0x01FE01FE01FE01FEULL, 0xFE01FE01FE01FE01ULL,
        0x1FE01FE00EF10EF1ULL, 0xE01FE01FF10EF10EULL,
        0x01E001E001F101F1ULL, 0xE001E001F101F101ULL,
        0x1FFE1FFE0EFE0EFEULL, 0xFE1FFE1FFE0EFE0EULL,
        0x011F011F010E010EULL, 0x1F011F010E010E01ULL,
        0xE0FEE0FEF1FEF1FEULL, 0xFEE0FEE0FEF1FEF1ULL };

    // Value of one hex digit, or -1 if the character is not a hex digit.
    int hexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

}  // namespace

bool parseHexKey(const std::string& hex, std::uint64_t& key, std::string& error) {
    if (hex.size() != 16) {
        error = "Expected exactly 16 hexadecimal characters.";
        return false;
    }
    std::uint64_t value = 0;
    for (char c : hex) {
        int d = hexDigit(c);
        if (d < 0) {
            error = "Contains a character that is not a hexadecimal digit.";
            return false;
        }
        value = (value << 4) | static_cast<std::uint64_t>(d);
    }
    key = value;
    return true;
}

bool hasOddParity(std::uint64_t key) {
    for (int i = 0; i < 8; ++i) {
        std::bitset<8> byte(static_cast<unsigned long long>((key >> (8 * i)) & 0xFF));
        if (byte.count() % 2 == 0) return false;  // even number of ones: parity violated
    }
    return true;
}

bool isWeakKey(std::uint64_t key) {
    return std::find(WEAK_KEYS, WEAK_KEYS + 4, key) != WEAK_KEYS + 4;
}

bool isSemiWeakKey(std::uint64_t key) {
    return std::find(SEMI_WEAK_KEYS, SEMI_WEAK_KEYS + 12, key) != SEMI_WEAK_KEYS + 12;
}

bool validateKey(const std::string& hex, std::uint64_t& key, std::string& error) {
    std::uint64_t parsed = 0;
    if (!parseHexKey(hex, parsed, error)) {
        error = "Key: " + error;
        return false;
    }
    if (!hasOddParity(parsed)) {
        error = "Parity violation: every byte of the key must have an odd number of 1-bits.";
        return false;
    }
    if (isWeakKey(parsed)) {
        error = "Weak DES key rejected.";
        return false;
    }
    if (isSemiWeakKey(parsed)) {
        error = "Semi-weak DES key rejected.";
        return false;
    }
    key = parsed;
    return true;
}
