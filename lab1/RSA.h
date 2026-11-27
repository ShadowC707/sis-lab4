#pragma once

#include <random>
#include "BigInt.h"

const long long bases[] = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29 };

std::mt19937_64 rng(std::random_device{}());

inline BigInt GenerateOddCandidate(int num_digits) {
	std::uniform_int_distribution<int> first_dist(1, 9);
	std::uniform_int_distribution<int> mid_dist(0, 9);

	// last digits 1, 3, 7, 9 - exclude divisibility by 2 and 5
	const int last_digits[4] = { 1, 3, 7, 9 };
	std::uniform_int_distribution<int> last_dist(0, 3);

	std::string s = "";
	s.reserve(num_digits);
	s += std::to_string(first_dist(rng));

	for (int i = 1; i < num_digits - 1; ++i) {
		s += std::to_string(mid_dist(rng));
	}

	if (num_digits > 1) {
		s += std::to_string(last_digits[last_dist(rng)]);
	}

	return BigInt(s);
}

inline bool FermatTest(const BigInt& n, int iterations = 5) {
	BigInt one(1LL);
	BigInt n_minus_1 = n - one;


	for (int i = 0; i < iterations; ++i) {
		BigInt a(bases[i % 10]);
		if (n <= a) break;

		if (BigInt::PowerMod(a, n_minus_1, n) != one) {
			return false;
		}
	}
	return true;
}


inline bool MillerRabinTest(const BigInt& n, int iterations = 5) {
	BigInt one(1LL);
	BigInt n_minus_1 = n - one;

	// find d and s, such that n - 1 = 2^s * d
	BigInt d = n_minus_1;
	int s = 0;
	while (!d.IsOdd()) {
		d = d.Div2();
		s++;
	}


	for (int i = 0; i < iterations; ++i) {
		BigInt a(bases[i % 10]);
		if (n <= a) break;

		BigInt x = BigInt::PowerMod(a, d, n);

		if (x == one || x == n_minus_1) {
			continue;
		}

		bool passed = false;
		for (int r = 1; r < s; ++r) {
			x = (x * x) % n;
			if (x == one) {
				return false; // untrivial root -> composite
			}
			if (x == n_minus_1) {
				passed = true;
				break;
			}
		}

		if (!passed) {
			return false;
		}
	}
	return true;
}

inline BigInt GenerateLargePrime(int num_digits) {
	// obvious primes to quickly eliminate candidates
	const long long small_primes[] = { 3, 7, 11, 13, 17, 19, 23, 29, 31, 37 };
	BigInt zero(0LL);

	while (true) {
		BigInt candidate = GenerateOddCandidate(num_digits);

		// quick check on divisibility by small primes
		bool divisible = false;
		for (long long sp : small_primes) {
			BigInt prime_bi(sp);
			if (prime_bi < candidate && (candidate % prime_bi) == zero) {
				divisible = true;
				break;
			}
		}
		if (divisible) continue;

		if (FermatTest(candidate, 5) && MillerRabinTest(candidate, 5)) {
			return candidate;
		}
	}
}


struct RSAKeyPair {
	BigInt p;
	BigInt q;
	BigInt n;   // modulus of the system
	BigInt phi; // euler function (p-1)*(q-1)
	BigInt e;   // public key (exponent)
	BigInt d;   // private key (secret exponent)
};

inline RSAKeyPair GenerateRSAKeys(int prime_digits) {
	RSAKeyPair keys{ BigInt(0LL), BigInt(0LL), BigInt(0LL), BigInt(0LL), BigInt(0LL), BigInt(0LL) };
	BigInt one(1LL);

	std::cout << "Generating prime p (" << prime_digits << " digits)...\n";
	keys.p = GenerateLargePrime(prime_digits);

	std::cout << "Generating prime q (" << prime_digits << " digits)...\n";
	do {
		keys.q = GenerateLargePrime(prime_digits);
	} while (keys.p == keys.q);

	keys.n = keys.p * keys.q;
	keys.phi = (keys.p - one) * (keys.q - one);

	// picking open exponent e (starting with 655537)
	keys.e = BigInt(65537LL);
	while (BigInt::GCD(keys.e, keys.phi) != one) {
		keys.e = keys.e + BigInt(2LL);
	}

	// computing private key d: (e * d) mod phi == 1
	keys.d = BigInt::ModInverse(keys.e, keys.phi);

	return keys;
}