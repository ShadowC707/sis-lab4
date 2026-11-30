#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "des.h"

using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t BLOCK_SIZE = 8;  // DES block size in bytes

// 8 bytes (first byte = most significant) <-> 64-bit block.
std::uint64_t bytesToBlock(const std::uint8_t* p);
void blockToBytes(std::uint64_t block, std::uint8_t* p);

// PKCS#7: appends 1..8 bytes, each equal to the number of added bytes.
// A length that is already a multiple of 8 gets a whole extra block of 0x08.
Bytes padPkcs7(const Bytes& data);

// Removes the padding in place. Returns false if the padding is invalid.
bool unpadPkcs7(Bytes& data);

// Random 64-bit initialization vector.
std::uint64_t generateIv();

// CBC encryption. Returns IV (8 bytes) || ciphertext. The IV is a parameter so that
// tests can use a fixed IV; the program passes generateIv().
Bytes cbcEncrypt(const DES& des, const Bytes& plain, std::uint64_t iv);

// CBC decryption of IV || ciphertext. Returns false and fills `error` if the input
// has a wrong length or the padding is invalid.
bool cbcDecrypt(const DES& des, const Bytes& input, Bytes& plain, std::string& error);

// CBC-MAC: CBC with a zero IV over the PKCS#7-padded message; the tag is the last block.
std::uint64_t cbcMac(const DES& des, const Bytes& data);