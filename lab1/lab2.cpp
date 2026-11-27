#include <iostream>
#include "BigInt.h"
#include "RSA.h"

int main() {
	int digits = 20;
	RSAKeyPair rsa = GenerateRSAKeys(digits);

	std::cout << "Generated RSA parameters:\n";
	std::cout << "p = " << rsa.p.ToString() << "\n";
	std::cout << "q = " << rsa.q.ToString() << "\n";
	std::cout << "n = " << rsa.n.ToString() << "\n";
	std::cout << "phi = " << rsa.phi.ToString() << "\n";
	std::cout << "e = " << rsa.e.ToString() << "\n";
	std::cout << "d = " << rsa.d.ToString() << "\n";

	// Check the keys for correctness: (e * d) mod phi == 1
	BigInt check = (rsa.e * rsa.d) % rsa.phi;
	std::cout << "Check (e * d) mod phi = " << check.ToString() << "\n\n";

	// test message M (must be less than n)
	BigInt message("1234567890123456789012345");
	std::cout << "Initial M = " << message.ToString() << "\n";

	// Encoding: C = M^e mod n
	BigInt ciphertext = BigInt::PowerMod(message, rsa.e, rsa.n);
	std::cout << "Encrypted m = " << ciphertext.ToString() << "\n";

	// Decoding: M' = C^d mod n
	BigInt decrypted = BigInt::PowerMod(ciphertext, rsa.d, rsa.n);
	std::cout << "Decrypted M' = " << decrypted.ToString() << "\n";

	return 0;
}