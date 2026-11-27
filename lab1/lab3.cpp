#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <limits>
#include "BigInt.h"
#include "RSA.h"

using namespace std;

bool EncryptFile(const string& input_filename, const string& encrypted_filename, const RSAKeyPair& rsa,	size_t& processed_bytes) 
{
	ifstream in(input_filename, ios::binary);

	if (!in.is_open()) {
		cerr << "Error: cannot open input file '" << input_filename << "'.\n";
		return false;
	}

	ofstream out(encrypted_filename);
	if (!out.is_open()) {
		cerr << "Error: cannot open encrypted output file '" << encrypted_filename << "'.\n";
		return false;
	}

	processed_bytes = 0;
	char raw_byte = 0;

	while (in.get(raw_byte)) {
		unsigned char byte_val = static_cast<unsigned char>(raw_byte);
		BigInt m(static_cast<long long>(byte_val));
		BigInt c = BigInt::PowerMod(m, rsa.e, rsa.n);

		out << c.ToString() << '\n';
		++processed_bytes;
	}

	return true;
}

bool DecryptFile(const string& encrypted_filename, const string& decrypted_filename, const RSAKeyPair& rsa, size_t& restored_bytes)
{
	ifstream in(encrypted_filename);
	if (!in.is_open()) {
		cerr << "Error: cannot open encrypted file '" << encrypted_filename << "'.\n";
		return false;
	}

	ofstream out(decrypted_filename, ios::binary);
	if (!out.is_open()) {
		cerr << "Error: cannot open decrypted output file '" << decrypted_filename << "'.\n";
		return false;
	}

	restored_bytes = 0;
	string cipher_token;
		
	while (in >> cipher_token) {
		BigInt c(cipher_token);
		BigInt m = BigInt::PowerMod(c, rsa.d, rsa.n);

		unsigned char byte_val = m.digits.empty()
			? 0
			: static_cast<unsigned char>(m.digits[0]);

		out.put(static_cast<char>(byte_val));
		++restored_bytes;

		if (restored_bytes % 50 == 0) {
			out.flush();
			cout << "\rDecrypted bytes: " << restored_bytes << flush;
		}
	}
	cout << "\rDecrypted bytes: " << restored_bytes << "\n";

	return true;
}

bool VerifyFilesEqual(const string& file1, const string& file2, size_t& total_bytes)
{
	ifstream f1(file1, ios::binary);
	ifstream f2(file2, ios::binary);

	if (!f1.is_open() || !f2.is_open()) {
		cerr << "Error: cannot open files for verification.\n";
		return false;
	}

	total_bytes = 0;
	char b1 = 0;
	char b2 = 0;

	while (true) {
		bool read1 = static_cast<bool>(f1.get(b1));
		bool read2 = static_cast<bool>(f2.get(b2));

		if (read1 != read2) {
			return false;
		}
		if (!read1) {
			break; // both files ended simultaneously
		}
		if (b1 != b2) {
			return false;
		}
		++total_bytes;
	}

	return true;
}

int main() {
	int prime_digits = 0;
	cout << "Enter key base length (decimal digits for p and q, >= 3): ";
	if (!(cin >> prime_digits) || prime_digits < 3) {
		cerr << "Error: key base length must be an integer >= 3 (so that n > 255).\n";
		return 1;
	}

	// Cleaning \n symbol from the buffer before getline calls
	cin.ignore(numeric_limits<streamsize>::max(), '\n');

	RSAKeyPair rsa = GenerateRSAKeys(prime_digits);

	cout << "\n=== Generated RSA Parameters ===\n";
	cout << "p   = " << rsa.p.ToString() << "\n";
	cout << "q   = " << rsa.q.ToString() << "\n";
	cout << "phi = " << rsa.phi.ToString() << "\n";

	cout << "\n--- Public Key (e, n) ---\n";
	cout << "e = " << rsa.e.ToString() << "\n";
	cout << "n = " << rsa.n.ToString() << "\n";

	cout << "\n--- Private Key (d, n) ---\n";
	cout << "d = " << rsa.d.ToString() << "\n";
	cout << "n = " << rsa.n.ToString() << "\n\n";

	string input_filename;
	string encrypted_filename;
	string decrypted_filename;

	cout << "Enter source filename to encrypt (e.g., input.txt): ";
	getline(cin, input_filename);

	cout << "Enter output filename for encrypted data (e.g., encrypted.txt): ";
	getline(cin, encrypted_filename);

	size_t encrypted_count = 0;
	if (!EncryptFile(input_filename, encrypted_filename, rsa, encrypted_count)) {
		return 1;
	}
	cout << "Encryption complete. Processed bytes: " << encrypted_count << "\n\n";

	cout << "Enter output filename for decrypted data (e.g., decrypted.txt): ";
	getline(cin, decrypted_filename);

	size_t decrypted_count = 0;
	if (!DecryptFile(encrypted_filename, decrypted_filename, rsa, decrypted_count)) {
		return 1;
	}
	cout << "Decryption complete. Restored bytes: " << decrypted_count << "\n\n";

	size_t verified_bytes = 0;
	bool is_identical = VerifyFilesEqual(input_filename, decrypted_filename, verified_bytes);

	cout << "=== Verification Result ===\n";
	if (is_identical) {
		cout << "SUCCESS: Decrypted file matches the original file identically ("
			<< verified_bytes << " bytes verified).\n";
	}
	else {
		cout << "FAILURE: Files do not match.\n";
		return 1;
	}

	return 0;
}