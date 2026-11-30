#pragma once
#include <cstdint>
#include <string>

// Parses exactly 16 hex characters (upper or lower case) into a 64-bit key.
// Returns false and fills `error` if the length or characters are wrong.
bool parseHexKey(const std::string& hex, std::uint64_t& key, std::string& error);

// True if every byte of the key has an odd number of 1-bits
// (the least significant bit of each byte is the odd-parity bit).
bool hasOddParity(std::uint64_t key);

// True for the 4 weak DES keys.
bool isWeakKey(std::uint64_t key);

// True for the 12 semi-weak DES keys.
bool isSemiWeakKey(std::uint64_t key);

// Full check used by the program: format, parity, weak, semi-weak.
// Returns false and fills `error` with a message for the user if the key is rejected.
bool validateKey(const std::string& hex, std::uint64_t& key, std::string& error);
