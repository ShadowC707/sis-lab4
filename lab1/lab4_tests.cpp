// Lab 4: static test cases for DES / CBC / CBC-MAC, plus a file test with manual input.
// This file has its own main(): build it INSTEAD of lab4.cpp
// (in Visual Studio: exclude lab4.cpp from the build and include this file).
#include <bitset>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include "cbc.h"
#include "des.h"
#include "key.h"

namespace {

    int failed = 0;

    void check(const std::string& name, bool ok) {
        std::cout << (ok ? "  PASS  " : "  FAIL  ") << name << "\n";
        if (!ok) ++failed;
    }

    Bytes bytesOf(const std::string& text) {
        return Bytes(text.begin(), text.end());
    }

    // Deterministic content of a given length: 3, 10, 17, ... (mod 256).
    Bytes patternBytes(std::size_t length) {
        Bytes data(length);
        for (std::size_t i = 0; i < length; ++i) data[i] = static_cast<std::uint8_t>(i * 7 + 3);
        return data;
    }

    bool readFile(const std::string& path, Bytes& data) {
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        data.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        return true;
    }

    bool writeFile(const std::string& path, const Bytes& data) {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        return static_cast<bool>(f);
    }

    // ---- 1. One DES block: the two vectors from the assignment ----
    void testBlockVectors() {
        std::cout << "[DES block vectors]\n";
        DES a(0x133457799BBCDFF1ULL);
        std::uint64_t c1 = a.encryptBlock(0x0123456789ABCDEFULL);
        check("key 133457799BBCDFF1: encrypt gives 85E813540F0AB405", c1 == 0x85E813540F0AB405ULL);
        check("key 133457799BBCDFF1: decrypt returns the plaintext", a.decryptBlock(c1) == 0x0123456789ABCDEFULL);

        DES b(0x0123456789ABCDEFULL);  // "Now is t" = 4E6F772069732074
        std::uint64_t c2 = b.encryptBlock(0x4E6F772069732074ULL);
        check("FIPS 81 'Now is t' gives 3FA40E8A984D4815", c2 == 0x3FA40E8A984D4815ULL);
        check("FIPS 81 'Now is t': decrypt returns the plaintext", b.decryptBlock(c2) == 0x4E6F772069732074ULL);
    }

    // ---- 2. CBC chain from FIPS 81 ----
    void testCbcChain() {
        std::cout << "[CBC chain, FIPS 81, IV = 1234567890ABCDEF]\n";
        DES des(0x0123456789ABCDEFULL);
        Bytes message = bytesOf("Now is the time for all ");  // 24 bytes = 3 blocks
        Bytes encrypted = cbcEncrypt(des, message, 0x1234567890ABCDEFULL);

        check("length = IV (8) + 3 blocks (24) + padding block (8)", encrypted.size() == 40);
        check("first 8 bytes are the IV", bytesToBlock(&encrypted[0]) == 0x1234567890ABCDEFULL);
        check("block 1 = E5C7CDDE872BF27C", bytesToBlock(&encrypted[8]) == 0xE5C7CDDE872BF27CULL);
        check("block 2 = 43E934008C389C0F", bytesToBlock(&encrypted[16]) == 0x43E934008C389C0FULL);
        check("block 3 = 683788499A7C05F6", bytesToBlock(&encrypted[24]) == 0x683788499A7C05F6ULL);

        Bytes decrypted;
        std::string error;
        check("decryption returns the message", cbcDecrypt(des, encrypted, decrypted, error) && decrypted == message);
    }

    // ---- 3. CBC-MAC: vectors, one changed byte, another key ----
    void testMac() {
        std::cout << "[CBC-MAC]\n";
        DES des(0x0123456789ABCDEFULL);
        Bytes message = bytesOf("Now is the time for all ");
        std::uint64_t tag = cbcMac(des, message);

        check("MAC of 'Now is the time for all ' = 11B27D834A55577B", tag == 0x11B27D834A55577BULL);
        check("MAC of an empty file = 086F9A1D74C94D4E", cbcMac(des, Bytes()) == 0x086F9A1D74C94D4EULL);

        Bytes changed = message;
        changed[0] ^= 0x01;  // one bit of one byte
        check("one changed byte gives another MAC (verify would print FAIL)", cbcMac(des, changed) != tag);

        DES other(0x133457799BBCDFF1ULL);
        check("another key gives another MAC (verify would print FAIL)", cbcMac(other, message) != tag);
    }

    // ---- 4. PKCS#7 padding ----
    void testPadding() {
        std::cout << "[PKCS#7 padding]\n";
        const std::size_t lengths[] = { 0, 1, 7, 8, 9, 16 };
        bool sizesOk = true, roundTripOk = true;
        for (std::size_t len : lengths) {
            Bytes data = patternBytes(len);
            Bytes padded = padPkcs7(data);
            if (padded.size() != len + (8 - len % 8)) sizesOk = false;
            if (!unpadPkcs7(padded) || padded != data) roundTripOk = false;
        }
        check("padded length = length + (8 - length mod 8), for 0, 1, 7, 8, 9, 16", sizesOk);
        check("unpad restores the data", roundTripOk);
        check("empty file is padded with 08 08 08 08 08 08 08 08", padPkcs7(Bytes()) == Bytes(8, 0x08));
        check("length 8 gets a whole extra block", padPkcs7(Bytes(8, 0x41)).size() == 16);

        Bytes inconsistent = { 0x41, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02 };
        Bytes zeroPad(8, 0x00);
        Bytes bigPad(8, 0x09);
        check("rejects 02 not preceded by 02", !unpadPkcs7(inconsistent));
        check("rejects padding byte 00", !unpadPkcs7(zeroPad));
        check("rejects padding byte 09", !unpadPkcs7(bigPad));
    }

    // ---- 5. Encrypt then decrypt for the required lengths ----
    void testRoundTripLengths() {
        std::cout << "[encrypt -> decrypt, required lengths]\n";
        DES des(0x0123456789ABCDEFULL);
        const std::size_t lengths[] = { 0, 1, 8, 9, 17, 1000 };  // empty, 1 byte, 8 bytes, 8k+1, longer
        for (std::size_t len : lengths) {
            Bytes data = patternBytes(len);
            Bytes encrypted = cbcEncrypt(des, data, generateIv());
            Bytes decrypted;
            std::string error;
            bool ok = cbcDecrypt(des, encrypted, decrypted, error) && decrypted == data &&
                encrypted.size() == 8 + len + (8 - len % 8);
            check("length " + std::to_string(len) + " bytes", ok);
        }

        Bytes data = patternBytes(40);
        check("two encryptions of the same data differ (random IV)",
            cbcEncrypt(des, data, generateIv()) != cbcEncrypt(des, data, generateIv()));
    }

    // ---- 6. Which keys the program accepts ----
    void testKeyRules() {
        std::cout << "[key rules]\n";
        std::uint64_t key = 0;
        std::string error;
        check("accepts 133457799BBCDFF1", validateKey("133457799BBCDFF1", key, error));
        check("accepts 0123456789abcdef (lower case)", validateKey("0123456789abcdef", key, error));
        check("rejects 0023456789ABCDEF (parity)", !validateKey("0023456789ABCDEF", key, error));
        check("rejects 15 characters", !validateKey("0123456789ABCDE", key, error));
        check("rejects a non-hex character", !validateKey("0123456789ABCDEG", key, error));
        check("rejects weak key 0101010101010101", !validateKey("0101010101010101", key, error));
        check("rejects weak key E0E0E0E0F1F1F1F1", !validateKey("E0E0E0E0F1F1F1F1", key, error));
        check("rejects semi-weak key 01FE01FE01FE01FE", !validateKey("01FE01FE01FE01FE", key, error));
        check("rejects semi-weak key FEE0FEE0FEF1FEF1", !validateKey("FEE0FEE0FEF1FEF1", key, error));
    }

    void runAllStaticTests() {
        failed = 0;
        testBlockVectors();
        testCbcChain();
        testMac();
        testPadding();
        testRoundTripLengths();
        testKeyRules();
        std::cout << (failed == 0 ? "\nAll checks passed.\n" : "\nSome checks FAILED: " + std::to_string(failed) + "\n");
    }

    // ---- 7. Manual input: any file (text, picture, ...) ----
    void testFileManually() {
        std::string keyHex, name;
        std::cout << "Key (16 hex characters, odd parity): ";
        std::getline(std::cin, keyHex);
        std::cout << "File name: ";
        std::getline(std::cin, name);

        std::uint64_t key = 0;
        std::string error;
        if (!validateKey(keyHex, key, error)) {
            std::cout << "Error: " << error << "\n";
            return;
        }
        Bytes original;
        if (!readFile(name, original)) {
            std::cout << "Error: cannot open " << name << "\n";
            return;
        }

        DES des(key);
        Bytes encrypted = cbcEncrypt(des, original, generateIv());
        Bytes decrypted;
        bool decryptedOk = cbcDecrypt(des, encrypted, decrypted, error);
        std::cout << "Original size:  " << original.size() << " bytes\n";
        std::cout << "Encrypted size: " << encrypted.size() << " bytes (IV + ciphertext)\n";
        std::cout << "Decrypted file equals the original: " << (decryptedOk && decrypted == original ? "YES" : "NO") << "\n";

        writeFile(name + ".enc", encrypted);
        writeFile(name + ".dec", decrypted);
        std::cout << "Written: " << name << ".enc and " << name << ".dec\n";

        std::uint64_t tag = cbcMac(des, original);
        std::cout << "MAC of the original file: " << std::hex << std::uppercase << tag << std::dec << "\n";
        if (!original.empty()) {
            Bytes changed = original;
            changed[changed.size() / 2] ^= 0x01;  // change one bit in the middle
            std::cout << "MAC after changing one bit: " << (cbcMac(des, changed) == tag ? "SAME (bad!)" : "different, verify would print FAIL") << "\n";
        }
    }

    // ---- 8. Analysis: avalanche effect ----

    int differingBits(std::uint64_t a, std::uint64_t b) {
        return static_cast<int>(std::bitset<64>(a ^ b).count());
    }

    // Results of many "flip one bit" experiments: how many ciphertext bits changed each time.
    struct AvalancheStats {
        std::vector<long> histogram = std::vector<long>(65, 0);  // histogram[n] = how many times n bits changed
        long samples = 0;
        double sum = 0, sumOfSquares = 0;
        int smallest = 64, largest = 0;

        void add(int changed) {
            ++histogram[changed];
            ++samples;
            sum += changed;
            sumOfSquares += static_cast<double>(changed) * changed;
            if (changed < smallest) smallest = changed;
            if (changed > largest) largest = changed;
        }
        double mean() const { return sum / samples; }
        double standardDeviation() const {
            double m = mean();
            return std::sqrt(sumOfSquares / samples - m * m);
        }
    };

    // flipKey = false: flip each of the 64 plaintext bits.
    // flipKey = true:  flip each of the 56 key bits that are not parity bits
    //                  (the parity bit is the lowest bit of every byte; DES ignores it).
    // `pairs` different (key, plaintext) pairs are used; the numbers come from `rng`.
    AvalancheStats measureAvalanche(bool flipKey, int pairs, std::mt19937_64& rng) {
        AvalancheStats stats;
        for (int n = 0; n < pairs; ++n) {
            std::uint64_t key = rng();
            std::uint64_t plain = rng();
            DES des(key);
            std::uint64_t cipher = des.encryptBlock(plain);
            for (int bit = 0; bit < 64; ++bit) {
                std::uint64_t mask = 1ULL << bit;
                std::uint64_t changedCipher;
                if (!flipKey) {
                    changedCipher = des.encryptBlock(plain ^ mask);
                }
                else {
                    if (bit % 8 == 0) continue;  // parity bit: skip
                    changedCipher = DES(key ^ mask).encryptBlock(plain);
                }
                stats.add(differingBits(cipher, changedCipher));
            }
        }
        return stats;
    }

    void printHistogram(const AvalancheStats& stats) {
        long tallest = 0;
        for (long count : stats.histogram) if (count > tallest) tallest = count;
        std::cout << " changed bits | count\n";
        for (int n = 0; n <= 64; ++n) {
            if (stats.histogram[n] == 0) continue;
            int barLength = static_cast<int>(50.0 * stats.histogram[n] / tallest + 0.5);
            std::cout << std::setw(13) << n << " | " << std::setw(6) << stats.histogram[n] << " "
                << std::string(barLength, '#') << "\n";
        }
        std::cout << "samples = " << stats.samples << ", mean = " << std::fixed << std::setprecision(2) << stats.mean()
            << ", standard deviation = " << stats.standardDeviation()
            << ", min = " << stats.smallest << ", max = " << stats.largest << "\n";
        std::cout.unsetf(std::ios::floatfield);
    }

    void saveHistogramCsv(const std::string& fileName, const AvalancheStats& stats) {
        std::ofstream f(fileName);
        f << "changed_bits,count\n";
        for (int n = 0; n <= 64; ++n) f << n << "," << stats.histogram[n] << "\n";
    }

    void testAvalanche() {
        std::mt19937_64 rng(2024);  // fixed seed: the same numbers on every run (reproducible report)
        std::cout << "An ideal cipher changes half of the 64 ciphertext bits: mean 32, standard deviation 4\n"
            << "(binomial distribution: 64 bits, probability 1/2 each).\n";

        // The vector from the assignment: every single bit of the plaintext is flipped in turn.
        {
            DES des(0x133457799BBCDFF1ULL);
            std::uint64_t plain = 0x0123456789ABCDEFULL;
            std::uint64_t cipher = des.encryptBlock(plain);
            AvalancheStats vectorStats;
            for (int bit = 0; bit < 64; ++bit) vectorStats.add(differingBits(cipher, des.encryptBlock(plain ^ (1ULL << bit))));
            std::cout << "\n[Vector 133457799BBCDFF1 / 0123456789ABCDEF: each of 64 plaintext bits flipped]\n";
            printHistogram(vectorStats);
        }

        AvalancheStats plaintextStats = measureAvalanche(false, 1000, rng);
        std::cout << "\n[Plaintext: 1 bit flipped, 1000 random (key, plaintext) pairs x 64 bits]\n";
        printHistogram(plaintextStats);
        saveHistogramCsv("avalanche_plaintext.csv", plaintextStats);

        AvalancheStats keyStats = measureAvalanche(true, 1000, rng);
        std::cout << "\n[Key: 1 bit flipped (56 non-parity bits), 1000 random pairs x 56 bits]\n";
        printHistogram(keyStats);
        saveHistogramCsv("avalanche_key.csv", keyStats);

        std::cout << "\nWritten: avalanche_plaintext.csv and avalanche_key.csv (columns changed_bits,count) for a chart.\n";
    }

    // ---- 9. Analysis: error propagation in CBC ----

    bool readNumber(const std::string& prompt, int low, int high, int& value) {
        std::cout << prompt << " (" << low << ".." << high << "): ";
        std::string line;
        if (!std::getline(std::cin, line)) return false;
        try {
            value = std::stoi(line);
        }
        catch (...) {
            return false;
        }
        return value >= low && value <= high;
    }

    // CBC decryption of IV || ciphertext WITHOUT removing the padding: the plaintext blocks P_1, P_2, ...
    Bytes decryptBlocksRaw(const DES& des, const Bytes& input) {
        Bytes result(input.size() - BLOCK_SIZE);
        std::uint64_t previous = bytesToBlock(&input[0]);  // C_0 = IV
        for (std::size_t pos = BLOCK_SIZE; pos < input.size(); pos += BLOCK_SIZE) {
            std::uint64_t c = bytesToBlock(&input[pos]);
            blockToBytes(des.decryptBlock(c) ^ previous, &result[pos - BLOCK_SIZE]);
            previous = c;
        }
        return result;
    }

    std::string hex64(std::uint64_t value) {
        std::ostringstream os;
        os << std::hex << std::uppercase << std::setfill('0') << std::setw(16) << value;
        return os.str();
    }

    void testErrorPropagation() {
        DES des(0x0123456789ABCDEFULL);
        Bytes message = bytesOf("SECRET-1SECRET-2SECRET-3SECRET-4SECRET-5");  // 5 blocks of 8 bytes
        Bytes encrypted = cbcEncrypt(des, message, 0x1234567890ABCDEFULL);     // IV + 5 blocks + padding block
        int blocks = static_cast<int>(encrypted.size() / BLOCK_SIZE);          // 7: block 0 is the IV

        std::cout << "Message: 5 blocks 'SECRET-1' ... 'SECRET-5'; the file is IV (block 0), C1..C5 and the padding block C6.\n";
        int damagedBlock = 0, damagedBit = 0;
        if (!readNumber("Block to damage (0 = IV)", 0, blocks - 1, damagedBlock) ||
            !readNumber("Bit to flip, counted from the left", 1, 64, damagedBit)) {
            std::cout << "Invalid input.\n";
            return;
        }

        Bytes damaged = encrypted;
        damaged[damagedBlock * BLOCK_SIZE + (damagedBit - 1) / 8] ^= static_cast<std::uint8_t>(0x80 >> ((damagedBit - 1) % 8));

        Bytes before = decryptBlocksRaw(des, encrypted);
        Bytes after = decryptBlocksRaw(des, damaged);

        std::cout << "\nBit " << damagedBit << " of block " << damagedBlock << (damagedBlock == 0 ? " (IV)" : "") << " is flipped.\n\n"
            << "plaintext block | before                 | after damage           | result\n";
        for (std::size_t i = 0; i < before.size() / BLOCK_SIZE; ++i) {
            std::uint64_t original = bytesToBlock(&before[i * BLOCK_SIZE]);
            std::uint64_t changed = bytesToBlock(&after[i * BLOCK_SIZE]);
            int differing = differingBits(original, changed);
            std::cout << std::setw(15) << ("P" + std::to_string(i + 1)) << " | " << hex64(original) << "       | " << hex64(changed) << "       | ";
            if (differing == 0) {
                std::cout << "intact\n";
            }
            else if (differing == 1) {
                int position = 1;
                while (!((original ^ changed) >> (64 - position) & 1ULL)) ++position;
                std::cout << "exactly one bit differs: bit " << position << " (the same position as the flipped bit)\n";
            }
            else {
                std::cout << "garbled: " << differing << " of 64 bits differ\n";
            }
        }

        Bytes plain;
        std::string error;
        bool accepted = cbcDecrypt(des, damaged, plain, error);
        std::cout << "\ncbcDecrypt (with the padding check): ";
        if (!accepted) std::cout << "rejected (" << error << ")\n";
        else std::cout << "accepted, the message is " << (plain == message ? "unchanged" : "damaged but the padding is valid") << "\n";
    }

}  // namespace

int main() {
    for (;;) {
        std::cout << "\n1 - run all static test cases\n"
            << "2 - encrypt, decrypt and MAC of a file (manual input)\n"
            << "3 - analysis: avalanche effect (histogram)\n"
            << "4 - analysis: bit error propagation in CBC (manual input)\n"
            << "0 - exit\n"
            << "Choice: ";
        std::string choice;
        if (!std::getline(std::cin, choice) || choice == "0") break;
        if (choice == "1") runAllStaticTests();
        else if (choice == "2") testFileManually();
        else if (choice == "3") testAvalanche();
        else if (choice == "4") testErrorPropagation();
        else std::cout << "Unknown choice.\n";
    }
    return failed == 0 ? 0 : 1;
}
