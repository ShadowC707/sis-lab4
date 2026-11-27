#include <iostream>
#include "BigInt.h"
#include "RSA.h"

void testEdgeCases() {
	std::cout << "--- TESTING EDGE CASES ---\n";
	BigInt zero("0");
	BigInt one("1");
	BigInt nines("99999999999999999999999999999999999999999999999999"); // 50 nines

	std::cout << "0 + 0 = " << (zero + zero).ToString() << "\n";
	std::cout << "1 * 0 = " << (one * zero).ToString() << "\n";
	std::cout << "Cascading carry (999...9 + 1): \n"
		<< (nines + one).ToString() << "\n\n";
}

void testBasicMath() {
	std::cout << "--- TESTING BASIC ARITHMETIC ---\n";
	BigInt a("100000000000000000000"); // 10^20
	BigInt b("3");

	std::cout << "A = " << a.ToString() << "\n";
	std::cout << "B = " << b.ToString() << "\n";
	std::cout << "Addition (A + B): " << (a + b).ToString() << "\n";
	std::cout << "Subtraction (A - B): " << (a - b).ToString() << "\n";
	std::cout << "Multiplication (A * B): " << (a * b).ToString() << "\n";
	std::cout << "Modulus (A % B): " << (a % b).ToString() << " (Expected: 1, since sum of digits of 10^20 is 1)\n\n";
}

void testArbitrary() {
	std::cout << "--- TESTING ARBITRARY LARGE NUMBERS ---\n";
	BigInt a("123456789012345678901234567890");
	BigInt b("987654321098765432109876543210");

	std::cout << "A = " << a.ToString() << "\n";
	std::cout << "B = " << b.ToString() << "\n";
	std::cout << "Sum (A+B):       " << (a + b).ToString() << "\n";
	std::cout << "Difference(B-A): " << (b - a).ToString() << "\n";
	std::cout << "Product (A*B):   " << (a * b).ToString() << "\n";
	std::cout << "Modulus (B%A):   " << (b % a).ToString() << "\n\n";
}

void testFastExponentiation() {
	std::cout << "--- TESTING FAST DISCRETE EXPONENTIATION ---\n";

	// Simple test: 2^10 % 1000 = 1024 % 1000 = 24
	BigInt base1("2");
	BigInt exp1("10");
	BigInt mod1("1000");
	std::cout << "2^10 % 1000 = " << BigInt::PowerMod(base1, exp1, mod1).ToString() << " (Expected: 24)\n";

	// Complex test (RSA simulation)
	BigInt base2("123456789");
	BigInt exp2("987654321");
	BigInt mod2("1000000007"); // Classic competitive programming modulo
	std::cout << base2.ToString() << "^" << exp2.ToString() << " % " << mod2.ToString()
		<< " = " << BigInt::PowerMod(base2, exp2, mod2).ToString() << "\n\n";
}

int main() {
	testEdgeCases();
	testBasicMath();
	testArbitrary();
	testFastExponentiation();

	return 0;
}