// Lab 4: DES, CBC mode and CBC-MAC. Command-line program (run through run.sh).
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>

#include "cbc.h"
#include "des.h"
#include "key.h"

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {

    const int EXIT_OK = 0;
    const int EXIT_VERIFY_FAIL = 1;  // verify: MAC does not match
    const int EXIT_ERROR = 2;        // bad arguments, bad key, I/O error, invalid ciphertext

    int usage() {
        std::cerr
            << "Usage:\n"
            << "  run.sh enc    KEYHEX in out      encrypt (CBC, random IV)\n"
            << "  run.sh dec    KEYHEX in out      decrypt\n"
            << "  run.sh mac    KEYHEX in          print CBC-MAC (16 hex characters)\n"
            << "  run.sh verify KEYHEX in TAGHEX   print OK (exit 0) or FAIL (exit 1)\n"
            << "  run.sh trace  KEYHEX BLOCKHEX    one DES block with round keys and L/R values\n"
            << "KEYHEX is 16 hex characters; use - to type the key without echo.\n";
        return EXIT_ERROR;
    }

    int fail(const std::string& message) {
        std::cerr << "Error: " << message << "\n";
        return EXIT_ERROR;
    }

    std::string toHex(std::uint64_t value) {
        std::ostringstream os;
        os << std::hex << std::uppercase << std::setfill('0') << std::setw(16) << value;
        return os.str();
    }

    bool readFile(const std::string& path, Bytes& data, std::string& error) {
        std::ifstream f(path, std::ios::binary);
        if (!f) {
            error = "Cannot open input file: " + path;
            return false;
        }
        data.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
        return true;
    }

    bool writeFile(const std::string& path, const Bytes& data, std::string& error) {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        f.flush();
        if (!f) {
            error = "Cannot write output file: " + path;
            return false;
        }
        return true;
    }

    // Reads a line from the keyboard without showing it. The prompt goes to stderr so that
    // stdout stays clean (the mac mode prints only the tag there).
    bool readHidden(const std::string& prompt, std::string& line) {
        std::cerr << prompt << std::flush;
        line.clear();
#ifdef _WIN32
        for (;;) {
            int ch = _getch();
            if (ch == '\r' || ch == '\n') break;
            if (ch == 3) {  // Ctrl+C
                std::cerr << "\n";
                return false;
            }
            if (ch == 0 || ch == 0xE0) {  // special key: the next code belongs to it
                _getch();
                continue;
            }
            if (ch == '\b') {
                if (!line.empty()) line.pop_back();
            }
            else {
                line.push_back(static_cast<char>(ch));
            }
        }
#else
        termios oldSettings{};
        bool changed = false;
        if (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &oldSettings) == 0) {
            termios noEcho = oldSettings;
            noEcho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
            changed = tcsetattr(STDIN_FILENO, TCSANOW, &noEcho) == 0;
        }
        bool ok = static_cast<bool>(std::getline(std::cin, line));
        if (changed) tcsetattr(STDIN_FILENO, TCSANOW, &oldSettings);
        if (!ok) {
            std::cerr << "\n";
            return false;
        }
#endif
        std::cerr << "\n";
        return true;
    }

    // KEYHEX argument -> validated key. "-" means: ask for the key on the keyboard.
    bool obtainKey(const std::string& arg, std::uint64_t& key, std::string& error) {
        std::string hex = arg;
        if (arg == "-" && !readHidden("Key (16 hex characters): ", hex)) {
            error = "No key entered.";
            return false;
        }
        return validateKey(hex, key, error);
    }

    int cmdEnc(char** argv) {
        std::uint64_t key = 0;
        std::string error;
        if (!obtainKey(argv[2], key, error)) return fail(error);

        Bytes plain;
        if (!readFile(argv[3], plain, error)) return fail(error);
        Bytes encrypted = cbcEncrypt(DES(key), plain, generateIv());
        if (!writeFile(argv[4], encrypted, error)) return fail(error);
        return EXIT_OK;
    }

    int cmdDec(char** argv) {
        std::uint64_t key = 0;
        std::string error;
        if (!obtainKey(argv[2], key, error)) return fail(error);

        Bytes input, plain;
        if (!readFile(argv[3], input, error)) return fail(error);
        if (!cbcDecrypt(DES(key), input, plain, error)) return fail(error);  // no output file is created
        if (!writeFile(argv[4], plain, error)) return fail(error);
        return EXIT_OK;
    }

    int cmdMac(char** argv) {
        std::uint64_t key = 0;
        std::string error;
        if (!obtainKey(argv[2], key, error)) return fail(error);

        Bytes data;
        if (!readFile(argv[3], data, error)) return fail(error);
        std::cout << toHex(cbcMac(DES(key), data)) << "\n";
        return EXIT_OK;
    }

    int cmdVerify(char** argv) {
        std::uint64_t key = 0, expectedTag = 0;
        std::string error;
        if (!obtainKey(argv[2], key, error)) return fail(error);
        if (!parseHexKey(argv[4], expectedTag, error)) return fail("TAG: " + error);

        Bytes data;
        if (!readFile(argv[3], data, error)) return fail(error);
        if (cbcMac(DES(key), data) == expectedTag) {
            std::cout << "OK\n";
            return EXIT_OK;
        }
        std::cout << "FAIL\n";
        return EXIT_VERIFY_FAIL;
    }

    // One block with round keys and L/R after every round (for the report and the defense).
    int cmdTrace(char** argv) {
        std::uint64_t key = 0, block = 0;
        std::string error;
        if (!obtainKey(argv[2], key, error)) return fail(error);
        if (!parseHexKey(argv[3], block, error)) return fail("BLOCK: " + error);

        DES des(key);
        std::uint64_t cipher = des.encryptBlock(block, &std::cout);
        std::cout << "Plaintext  = " << toHex(block) << "\n";
        std::cout << "Ciphertext = " << toHex(cipher) << "\n";
        std::cout << "Decrypted  = " << toHex(des.decryptBlock(cipher)) << "\n";
        return EXIT_OK;
    }

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    const std::string mode = argv[1];

    // The number of arguments (program name included) each mode expects.
    if (mode == "enc" && argc == 5) return cmdEnc(argv);
    if (mode == "dec" && argc == 5) return cmdDec(argv);
    if (mode == "mac" && argc == 4) return cmdMac(argv);
    if (mode == "verify" && argc == 5) return cmdVerify(argv);
    if (mode == "trace" && argc == 4) return cmdTrace(argv);
    return usage();
}
