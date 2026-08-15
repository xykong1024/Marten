#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <openssl/types.h>

namespace zkfedb {

// Small RAII wrapper around OpenSSL BIGNUM.  The public surface is limited to
// the integer operations used by the ZK-FEDB protocols.
class BigInt {
public:
    enum class Base { Hex, Dec };

    BigInt();
    BigInt(const BigInt& other);
    BigInt(BigInt&& other) noexcept;
    explicit BigInt(const BIGNUM* value);
    explicit BigInt(std::uint64_t value);
    explicit BigInt(const std::string& value);
    ~BigInt();

    BigInt& operator=(const BigInt& other);
    BigInt& operator=(BigInt&& other) noexcept;

    BigInt negate() const;
    BigInt add(const BigInt& other) const;
    BigInt sub(const BigInt& other) const;
    BigInt mul(const BigInt& other) const;
    BigInt div(const BigInt& other) const;
    BigInt square() const;
    BigInt exp(const BigInt& exponent) const;

    BigInt gcd(const BigInt& other) const;
    BigInt mod(const BigInt& modulus) const;
    BigInt mod_add(const BigInt& other, const BigInt& modulus) const;
    BigInt mod_sub(const BigInt& other, const BigInt& modulus) const;
    BigInt mod_mul(const BigInt& other, const BigInt& modulus) const;
    BigInt mod_exp(const BigInt& exponent, const BigInt& modulus) const;
    BigInt mod_inverse(const BigInt& modulus) const;
    BigInt mod_square(const BigInt& modulus) const;

    int compare_to(const BigInt& other) const noexcept;
    BigInt lshift(int bits) const;
    BigInt rshift(int bits) const;
    BigInt get_last_n_bits(int bits) const;

    BigInt operator-() const { return negate(); }
    BigInt operator+(const BigInt& other) const { return add(other); }
    BigInt operator-(const BigInt& other) const { return sub(other); }
    BigInt operator*(const BigInt& other) const { return mul(other); }
    BigInt operator/(const BigInt& other) const { return div(other); }
    BigInt operator%(const BigInt& modulus) const { return mod(modulus); }

    BigInt& operator+=(const BigInt& other);
    BigInt& operator-=(const BigInt& other);
    BigInt& operator*=(const BigInt& other);
    BigInt& operator/=(const BigInt& other);
    BigInt& operator<<=(int bits);
    BigInt& operator>>=(int bits);

    bool operator==(const BigInt& other) const noexcept {
        return compare_to(other) == 0;
    }
    bool operator!=(const BigInt& other) const noexcept {
        return compare_to(other) != 0;
    }
    bool operator<(const BigInt& other) const noexcept {
        return compare_to(other) < 0;
    }
    bool operator>(const BigInt& other) const noexcept {
        return compare_to(other) > 0;
    }
    bool operator<=(const BigInt& other) const noexcept {
        return compare_to(other) <= 0;
    }
    bool operator>=(const BigInt& other) const noexcept {
        return compare_to(other) >= 0;
    }

    std::uint64_t to_uint64() const;
    std::vector<std::uint8_t> to_bytes() const;
    void from_bytes(const std::uint8_t* data, std::size_t size);
    std::string to_hex() const;
    void from_hex(const std::string& value);
    std::string to_dec() const;
    void from_dec(const std::string& value);
    std::string to_string(Base base = Base::Hex) const;

    std::size_t get_bit_length() const noexcept;
    bool is_zero() const noexcept;
    bool is_one() const noexcept;
    bool is_non_negative() const noexcept;
    bool is_prime() const;
    void clear() noexcept;

    BIGNUM* native_handle() noexcept { return value_; }
    const BIGNUM* native_handle() const noexcept { return value_; }

private:
    BIGNUM* value_;
};

BigInt random_bigint_less_than(const BigInt& upper_bound);
BigInt generate_random_prime(std::size_t bit_length);

} // namespace zkfedb
