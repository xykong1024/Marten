#include "zkfedb/crypto/bigint.hpp"

#include <climits>
#include <limits>
#include <stdexcept>
#include <utility>

#include <openssl/bn.h>
#include <openssl/crypto.h>

#include "openssl_context.hpp"

namespace zkfedb {

namespace {

void require_success(int status, const char* operation) {
    if (status != 1) {
        throw std::runtime_error(std::string("OpenSSL: ") + operation +
                                 " failed.");
    }
}

BIGNUM* allocate_bignum() {
    BIGNUM* value = BN_new();
    if (value == nullptr) {
        throw std::runtime_error("OpenSSL: unable to allocate BIGNUM.");
    }
    return value;
}

void require_nonnegative_shift(int bits) {
    if (bits < 0) {
        throw std::invalid_argument("BigInt: shift count must be nonnegative.");
    }
}

} // namespace

BigInt::BigInt() : value_(allocate_bignum()) {
    BN_zero(value_);
}

BigInt::BigInt(const BigInt& other) : value_(BN_dup(other.value_)) {
    if (value_ == nullptr) {
        throw std::runtime_error("OpenSSL: unable to copy BIGNUM.");
    }
}

BigInt::BigInt(BigInt&& other) noexcept : value_(other.value_) {
    other.value_ = nullptr;
}

BigInt::BigInt(const BIGNUM* value) : value_(BN_dup(value)) {
    if (value_ == nullptr) {
        throw std::runtime_error("OpenSSL: unable to copy BIGNUM.");
    }
}

BigInt::BigInt(std::uint64_t value) : BigInt() {
    require_success(BN_set_word(value_, static_cast<BN_ULONG>(value)),
                    "BN_set_word");
}

BigInt::BigInt(const std::string& value) : BigInt() {
    if (value.empty()) {
        return;
    }
    if (value.size() >= 2U && value[0] == '0' &&
        (value[1] == 'x' || value[1] == 'X')) {
        from_hex(value.substr(2U));
    } else {
        from_dec(value);
    }
}

BigInt::~BigInt() {
    BN_free(value_);
}

BigInt& BigInt::operator=(const BigInt& other) {
    if (this != &other) {
        if (value_ == nullptr) {
            value_ = allocate_bignum();
        }
        if (BN_copy(value_, other.value_) == nullptr) {
            throw std::runtime_error("OpenSSL: unable to assign BIGNUM.");
        }
    }
    return *this;
}

BigInt& BigInt::operator=(BigInt&& other) noexcept {
    if (this != &other) {
        BN_free(value_);
        value_ = other.value_;
        other.value_ = nullptr;
    }
    return *this;
}

BigInt BigInt::negate() const {
    BigInt result(*this);
    if (!result.is_zero()) {
        BN_set_negative(result.value_, BN_is_negative(result.value_) == 0);
    }
    return result;
}

BigInt BigInt::add(const BigInt& other) const {
    BigInt result;
    require_success(BN_add(result.value_, value_, other.value_), "BN_add");
    return result;
}

BigInt BigInt::sub(const BigInt& other) const {
    BigInt result;
    require_success(BN_sub(result.value_, value_, other.value_), "BN_sub");
    return result;
}

BigInt BigInt::mul(const BigInt& other) const {
    BigInt result;
    require_success(BN_mul(result.value_, value_, other.value_,
                           detail::openssl_bn_context()), "BN_mul");
    return result;
}

BigInt BigInt::div(const BigInt& other) const {
    if (other.is_zero()) {
        throw std::invalid_argument("BigInt: division by zero.");
    }
    BigInt result;
    require_success(BN_div(result.value_, nullptr, value_, other.value_,
                           detail::openssl_bn_context()), "BN_div");
    return result;
}

BigInt BigInt::square() const {
    BigInt result;
    require_success(BN_sqr(result.value_, value_,
                           detail::openssl_bn_context()), "BN_sqr");
    return result;
}

BigInt BigInt::exp(const BigInt& exponent) const {
    if (!exponent.is_non_negative()) {
        throw std::invalid_argument("BigInt: exponent must be nonnegative.");
    }
    BigInt result;
    require_success(BN_exp(result.value_, value_, exponent.value_,
                           detail::openssl_bn_context()), "BN_exp");
    return result;
}

BigInt BigInt::gcd(const BigInt& other) const {
    BigInt result;
    require_success(BN_gcd(result.value_, value_, other.value_,
                           detail::openssl_bn_context()), "BN_gcd");
    return result;
}

BigInt BigInt::mod(const BigInt& modulus) const {
    if (modulus.is_zero() || !modulus.is_non_negative()) {
        throw std::invalid_argument("BigInt: modulus must be positive.");
    }
    BigInt result;
    require_success(BN_nnmod(result.value_, value_, modulus.value_,
                             detail::openssl_bn_context()), "BN_nnmod");
    return result;
}

BigInt BigInt::mod_add(const BigInt& other, const BigInt& modulus) const {
    BigInt result;
    require_success(BN_mod_add(result.value_, value_, other.value_,
                               modulus.value_, detail::openssl_bn_context()),
                    "BN_mod_add");
    return result;
}

BigInt BigInt::mod_sub(const BigInt& other, const BigInt& modulus) const {
    BigInt result;
    require_success(BN_mod_sub(result.value_, value_, other.value_,
                               modulus.value_, detail::openssl_bn_context()),
                    "BN_mod_sub");
    return result;
}

BigInt BigInt::mod_mul(const BigInt& other, const BigInt& modulus) const {
    BigInt result;
    require_success(BN_mod_mul(result.value_, value_, other.value_,
                               modulus.value_, detail::openssl_bn_context()),
                    "BN_mod_mul");
    return result;
}

BigInt BigInt::mod_exp(const BigInt& exponent, const BigInt& modulus) const {
    if (!exponent.is_non_negative()) {
        throw std::invalid_argument("BigInt: exponent must be nonnegative.");
    }
    BigInt result;
    require_success(BN_mod_exp(result.value_, value_, exponent.value_,
                               modulus.value_, detail::openssl_bn_context()),
                    "BN_mod_exp");
    return result;
}

BigInt BigInt::mod_inverse(const BigInt& modulus) const {
    BigInt result;
    if (BN_mod_inverse(result.value_, value_, modulus.value_,
                       detail::openssl_bn_context()) == nullptr) {
        throw std::domain_error("BigInt: modular inverse does not exist.");
    }
    return result;
}

BigInt BigInt::mod_square(const BigInt& modulus) const {
    BigInt result;
    require_success(BN_mod_sqr(result.value_, value_, modulus.value_,
                               detail::openssl_bn_context()), "BN_mod_sqr");
    return result;
}

int BigInt::compare_to(const BigInt& other) const noexcept {
    return BN_cmp(value_, other.value_);
}

BigInt BigInt::lshift(int bits) const {
    require_nonnegative_shift(bits);
    BigInt result;
    require_success(BN_lshift(result.value_, value_, bits), "BN_lshift");
    return result;
}

BigInt BigInt::rshift(int bits) const {
    require_nonnegative_shift(bits);
    BigInt result;
    require_success(BN_rshift(result.value_, value_, bits), "BN_rshift");
    return result;
}

BigInt BigInt::get_last_n_bits(int bits) const {
    require_nonnegative_shift(bits);
    if (bits == 0) {
        return BigInt(std::uint64_t{0});
    }
    BigInt result(*this);
    if (static_cast<std::size_t>(bits) < result.get_bit_length()) {
        require_success(BN_mask_bits(result.value_, bits), "BN_mask_bits");
    }
    return result;
}

BigInt& BigInt::operator+=(const BigInt& other) {
    require_success(BN_add(value_, value_, other.value_), "BN_add");
    return *this;
}

BigInt& BigInt::operator-=(const BigInt& other) {
    require_success(BN_sub(value_, value_, other.value_), "BN_sub");
    return *this;
}

BigInt& BigInt::operator*=(const BigInt& other) {
    require_success(BN_mul(value_, value_, other.value_,
                           detail::openssl_bn_context()), "BN_mul");
    return *this;
}

BigInt& BigInt::operator/=(const BigInt& other) {
    if (other.is_zero()) {
        throw std::invalid_argument("BigInt: division by zero.");
    }
    require_success(BN_div(value_, nullptr, value_, other.value_,
                           detail::openssl_bn_context()), "BN_div");
    return *this;
}

BigInt& BigInt::operator<<=(int bits) {
    require_nonnegative_shift(bits);
    require_success(BN_lshift(value_, value_, bits), "BN_lshift");
    return *this;
}

BigInt& BigInt::operator>>=(int bits) {
    require_nonnegative_shift(bits);
    require_success(BN_rshift(value_, value_, bits), "BN_rshift");
    return *this;
}

std::uint64_t BigInt::to_uint64() const {
    return static_cast<std::uint64_t>(BN_get_word(value_));
}

std::vector<std::uint8_t> BigInt::to_bytes() const {
    const int size = BN_num_bytes(value_);
    if (size == 0) {
        return {0U};
    }
    std::vector<std::uint8_t> result(static_cast<std::size_t>(size));
    if (BN_bn2bin(value_, result.data()) != size) {
        throw std::runtime_error("OpenSSL: BN_bn2bin failed.");
    }
    return result;
}

void BigInt::from_bytes(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr && size != 0U) {
        throw std::invalid_argument("BigInt: null byte input.");
    }
    if (size > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument("BigInt: byte input is too large.");
    }
    if (size == 0U) {
        BN_zero(value_);
        return;
    }
    if (BN_bin2bn(data, static_cast<int>(size), value_) == nullptr) {
        throw std::runtime_error("OpenSSL: BN_bin2bn failed.");
    }
}

std::string BigInt::to_hex() const {
    char* encoded = BN_bn2hex(value_);
    if (encoded == nullptr) {
        throw std::runtime_error("OpenSSL: BN_bn2hex failed.");
    }
    std::string result(encoded);
    OPENSSL_free(encoded);
    return result;
}

void BigInt::from_hex(const std::string& value) {
    if (value.empty() || BN_hex2bn(&value_, value.c_str()) == 0) {
        throw std::invalid_argument("BigInt: invalid hexadecimal input.");
    }
}

std::string BigInt::to_dec() const {
    char* encoded = BN_bn2dec(value_);
    if (encoded == nullptr) {
        throw std::runtime_error("OpenSSL: BN_bn2dec failed.");
    }
    std::string result(encoded);
    OPENSSL_free(encoded);
    return result;
}

void BigInt::from_dec(const std::string& value) {
    if (value.empty() || BN_dec2bn(&value_, value.c_str()) == 0) {
        throw std::invalid_argument("BigInt: invalid decimal input.");
    }
}

std::string BigInt::to_string(Base base) const {
    return base == Base::Hex ? to_hex() : to_dec();
}

std::size_t BigInt::get_bit_length() const noexcept {
    return static_cast<std::size_t>(BN_num_bits(value_));
}

bool BigInt::is_zero() const noexcept {
    return BN_is_zero(value_) == 1;
}

bool BigInt::is_one() const noexcept {
    return BN_is_one(value_) == 1;
}

bool BigInt::is_non_negative() const noexcept {
    return BN_is_negative(value_) == 0;
}

bool BigInt::is_prime() const {
    const int result = BN_check_prime(value_, detail::openssl_bn_context(),
                                      nullptr);
    if (result < 0) {
        throw std::runtime_error("OpenSSL: BN_check_prime failed.");
    }
    return result == 1;
}

void BigInt::clear() noexcept {
    if (value_ != nullptr) {
        BN_clear(value_);
    }
}

BigInt random_bigint_less_than(const BigInt& upper_bound) {
    if (!upper_bound.is_non_negative() || upper_bound.is_zero()) {
        throw std::invalid_argument(
            "random_bigint_less_than: upper bound must be positive.");
    }
    BigInt result;
    require_success(BN_rand_range(result.native_handle(),
                                  upper_bound.native_handle()),
                    "BN_rand_range");
    return result;
}

BigInt generate_random_prime(std::size_t bit_length) {
    if (bit_length < 2U ||
        bit_length > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "generate_random_prime: invalid bit length.");
    }
    BigInt result;
    require_success(BN_generate_prime_ex(
                        result.native_handle(), static_cast<int>(bit_length),
                        0, nullptr, nullptr, nullptr),
                    "BN_generate_prime_ex");
    return result;
}

} // namespace zkfedb
