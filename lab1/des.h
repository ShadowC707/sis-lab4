#pragma once
#include <array>
#include <cstdint>
#include <ostream>

// DES core: one 64-bit block, 64-bit key (56 significant + 8 parity bits).
// i-th block and key are represented as uint64_t; the most significant bit of the number = bit #1 in the standard.
class DES {
public:
    using Block = std::uint64_t;

    explicit DES(std::uint64_t key);

	// if trace != nullptr, round keys and L, R are printed after each round.
    Block encryptBlock(Block plain, std::ostream* trace = nullptr) const;
    Block decryptBlock(Block cipher, std::ostream* trace = nullptr) const;

private:
    Block process(Block in, bool decrypt, std::ostream* trace) const;

	std::array<std::uint64_t, 16> subkeys_; // 16 of 48 bit subkeys
};
