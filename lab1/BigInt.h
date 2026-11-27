#pragma once

#include <iostream>
#include <vector>
#include <string>
#include <iomanip>
#include <random>

const int BASE = 1e9;

struct BigInt {

private:
	void remove_leading_zeros() {
		while (digits.size() > 1 && digits.back() == 0) {
			digits.pop_back();
		}
	}

public:
	std::vector<int> digits;

	explicit BigInt(std::string s)
	{
		if (s.empty())
		{
			digits.push_back(0);
			return;
		}

		for (int i = (int)s.length(); i > 0; i -= 9)
		{
			if (i < 9)
				digits.push_back(stoi(s.substr(0, i)));
			else
				digits.push_back(stoi(s.substr(i - 9, 9)));
		}

		remove_leading_zeros();
	}

	explicit BigInt(long long v)
	{
		if (v == 0) digits.push_back(0);
		while (v > 0)
		{
			digits.push_back(v % BASE);
			v /= BASE;
		}
	}

	static BigInt PowerMod(BigInt base, BigInt exp, BigInt mod) {
		BigInt result(1LL);

		base = base % mod;

		BigInt zero(0LL);

		while (zero < exp) {

			if (exp.IsOdd()) {
				result = (result * base) % mod;
			}

			base = (base * base) % mod;

			exp = exp.Div2();
		}

		return result;
	}

	// helper method: check if the long number is odd
	bool IsOdd() const {
		if (digits.empty()) return false;
		return digits[0] % 2 != 0;
	}

	// helper method: fast division of a long number by 2
	BigInt Div2() const {
		BigInt result = *this;
		long long carry = 0;

		for (int i = (int)result.digits.size() - 1; i >= 0; --i) {

			long long current = result.digits[i] + carry * BASE;

			result.digits[i] = current / 2;
			carry = current % 2;
		}

		result.remove_leading_zeros();
		return result;
	}

	std::string ToString() const {
		if (digits.empty()) return "0";

		std::string result = "";

		for (int i = (int)digits.size() - 1; i >= 0; --i) {

			if (i == (int)digits.size() - 1) {
				result += std::to_string(digits[i]);
			}
			else {
				std::string block = std::to_string(digits[i]);
				std::string padding(9 - block.length(), '0');

				result += padding + block;
			}
		}

		return result;
	}

	// operator overloads
	bool operator==(const BigInt& other) const
	{
		return this->digits == other.digits;
	}

	bool operator<(const BigInt& other) const
	{
		if (this->digits.size() != other.digits.size())
		{
			return this->digits.size() < other.digits.size();
		}

		for (int i = (int)this->digits.size() - 1; i >= 0; --i)
		{
			if (this->digits[i] != other.digits[i])
			{
				return this->digits[i] < other.digits[i];
			}
		}
		return false; // Вони рівні
	}

	bool operator<=(const BigInt& other) const {
		return (*this < other) || (*this == other);
	}

	BigInt operator+(const BigInt& other) const {
		BigInt result("");
		result.digits.clear();

		long long carry = 0;

		int maxSize = std::max(this->digits.size(), other.digits.size());

		for (int i = 0; i < maxSize || carry > 0; ++i)
		{
			long long sum = carry;

			if (i < this->digits.size())
			{
				sum += this->digits[i];
			}

			if (i < other.digits.size())
			{
				sum += other.digits[i];
			}

			carry = sum / BASE;

			result.digits.push_back(sum % BASE);
		}

		return result;
	}

	BigInt operator-(const BigInt& other) const {
		BigInt result(0LL);
		result.digits.clear();
		long long borrow = 0;

		for (size_t i = 0; i < this->digits.size(); ++i) {
			long long diff = this->digits[i] - borrow;

			if (i < other.digits.size()) {
				diff -= other.digits[i];
			}
			// if result is negative, we need to borrow from the next digit
			if (diff < 0) {
				diff += BASE;
				borrow = 1;
			}
			else {
				borrow = 0;
			}
			result.digits.push_back((int)diff);
		}
		result.remove_leading_zeros();
		return result;
	}

	BigInt operator*(const BigInt& other) const {
		BigInt result("");

		if ((this->digits.size() == 1 && this->digits[0] == 0) ||
			(other.digits.size() == 1 && other.digits[0] == 0))
		{
			result.digits = { 0 };
			return result;
		}

		result.digits.assign(this->digits.size() + other.digits.size(), 0);

		for (size_t i = 0; i < this->digits.size(); ++i)
		{
			long long carry = 0;

			for (size_t j = 0; j < other.digits.size() || carry > 0; ++j)
			{
				long long current = result.digits[i + j] + carry;

				if (j < other.digits.size())
				{
					current += this->digits[i] * 1LL * other.digits[j];
				}

				result.digits[i + j] = current % BASE;

				carry = current / BASE;
			}
		}

		result.remove_leading_zeros();

		return result;
	}

	// added or changed for lab2

	BigInt operator%(const BigInt& other) const {
		// changed for code duplication
		return DivMod(*this, other).second;
	}


	bool operator!=(const BigInt& other) const {
		return !(*this == other);
	}

	// returns pair {quotient), remainder}
	static std::pair<BigInt, BigInt> DivMod(const BigInt& a, const BigInt& b) {
		if (a < b) return { BigInt(0LL), a };

		BigInt quotient(0LL);
		quotient.digits.resize(a.digits.size(), 0);

		BigInt current(0LL);

		for (int i = static_cast<int>(a.digits.size()) - 1; i >= 0; --i) {
			if (!(current.digits.size() == 1 && current.digits[0] == 0)) {
				current.digits.insert(current.digits.begin(), 0);
			}
			current.digits[0] = a.digits[i];
			current.remove_leading_zeros();

			int left = 0, right = BASE - 1;
			int q = 0;

			while (left <= right) {
				int mid = left + (right - left) / 2;
				if ((b * BigInt(static_cast<long long>(mid))) <= current) {
					q = mid;
					left = mid + 1;
				}
				else {
					right = mid - 1;
				}
			}

			quotient.digits[i] = q;
			current = current - (b * BigInt(static_cast<long long>(q)));
		}

		quotient.remove_leading_zeros();
		return { quotient, current };
	}

	BigInt operator/(const BigInt& other) const {
		return DivMod(*this, other).first;
	}

	// Euclidean algorithm
	static BigInt GCD(BigInt a, BigInt b) {
		BigInt zero(0LL);
		while (zero < b) {
			a = a % b;
			std::swap(a, b);
		}
		return a;
	}

	// finds d that (e * d) % phi == 1
	static BigInt ModInverse(BigInt e, BigInt phi) {
		BigInt t0(0LL);
		BigInt t1(1LL);
		BigInt r0 = phi;
		BigInt r1 = e;
		BigInt zero(0LL);

		while (zero < r1) {
			std::pair<BigInt, BigInt> dm = BigInt::DivMod(r0, r1);
			BigInt q = dm.first;
			BigInt r2 = dm.second;

			r0 = r1;
			r1 = r2;

			// compute t2 = (t0 - q * t1) mod phi with no negative numbers
			BigInt step = (q * t1) % phi;
			BigInt t2(0LL);
			if (step <= t0) {
				t2 = t0 - step;
			}
			else {
				t2 = phi - (step - t0);
			}

			t0 = t1;
			t1 = t2;
		}

		return t0;
	}
};