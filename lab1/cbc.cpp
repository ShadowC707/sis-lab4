#include "cbc.h"

#include <random>

std::uint64_t bytesToBlock(const std::uint8_t* p) {
    std::uint64_t block = 0;
    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        block = (block << 8) | p[i];
    }
    return block;
}

void blockToBytes(std::uint64_t block, std::uint8_t* p) {
    for (std::size_t i = BLOCK_SIZE; i-- > 0;) {
        p[i] = static_cast<std::uint8_t>(block & 0xFF);
        block >>= 8;
    }
}

Bytes padPkcs7(const Bytes& data) {
    std::size_t padLen = BLOCK_SIZE - data.size() % BLOCK_SIZE;  // always 1..8
    Bytes out(data);
    out.insert(out.end(), padLen, static_cast<std::uint8_t>(padLen));
    return out;
}

bool unpadPkcs7(Bytes& data) {
    if (data.empty() || data.size() % BLOCK_SIZE != 0) return false;
    std::size_t padLen = data.back();
    if (padLen < 1 || padLen > BLOCK_SIZE) return false;
    for (std::size_t i = data.size() - padLen; i < data.size(); ++i) {
        if (data[i] != padLen) return false;  // all padding bytes must equal padLen
    }
    data.resize(data.size() - padLen);
    return true;
}

std::uint64_t generateIv() {
    std::random_device rd;  // 32 random bits per call
    return (static_cast<std::uint64_t>(rd()) << 32) | rd();
}

Bytes cbcEncrypt(const DES& des, const Bytes& plain, std::uint64_t iv) {
    Bytes padded = padPkcs7(plain);
    Bytes out(BLOCK_SIZE + padded.size());
    blockToBytes(iv, out.data());

    std::uint64_t prev = iv;  // C_0 = IV
    for (std::size_t pos = 0; pos < padded.size(); pos += BLOCK_SIZE) {
        std::uint64_t p = bytesToBlock(&padded[pos]);
        std::uint64_t c = des.encryptBlock(p ^ prev);  // C_i = E_K(P_i xor C_{i-1})
        blockToBytes(c, &out[BLOCK_SIZE + pos]);
        prev = c;
    }
    return out;
}

bool cbcDecrypt(const DES& des, const Bytes& input, Bytes& plain, std::string& error) {
    // Minimum: the IV plus one ciphertext block. The length must be a multiple of 8.
    if (input.size() < 2 * BLOCK_SIZE || input.size() % BLOCK_SIZE != 0) {
        error = "Invalid ciphertext length (expected IV + a whole number of 8-byte blocks).";
        return false;
    }

    std::uint64_t prev = bytesToBlock(input.data());  // C_0 = IV
    Bytes result(input.size() - BLOCK_SIZE);
    for (std::size_t pos = BLOCK_SIZE; pos < input.size(); pos += BLOCK_SIZE) {
        std::uint64_t c = bytesToBlock(&input[pos]);
        std::uint64_t p = des.decryptBlock(c) ^ prev;  // P_i = D_K(C_i) xor C_{i-1}
        blockToBytes(p, &result[pos - BLOCK_SIZE]);
        prev = c;
    }

    if (!unpadPkcs7(result)) {
        error = "Invalid padding (wrong key or corrupted data).";
        return false;
    }
    plain = std::move(result);
    return true;
}

std::uint64_t cbcMac(const DES& des, const Bytes& data) {
    Bytes padded = padPkcs7(data);
    std::uint64_t state = 0;  // zero IV
    for (std::size_t pos = 0; pos < padded.size(); pos += BLOCK_SIZE) {
        state = des.encryptBlock(bytesToBlock(&padded[pos]) ^ state);
    }
    return state;  // the last ciphertext block
}