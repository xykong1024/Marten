#include "zkfedb/setup.hpp"

#include <array>
#include <climits>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "byte_encoding.hpp"
#include "crypto/openssl_context.hpp"
#include "rsa_group_internal.hpp"

namespace zkfedb {

using detail::encode_uint64;

SetupTrapdoor::~SetupTrapdoor() {
    p.clear();
    q.clear();
}

namespace {

struct ProcessHPrimeKey {
    std::string domain;
    std::size_t minimum_bits;
    std::string input;

    bool operator==(const ProcessHPrimeKey& other) const {
        return minimum_bits == other.minimum_bits &&
               domain == other.domain && input == other.input;
    }
};

struct ProcessHPrimeKeyHash {
    std::size_t operator()(const ProcessHPrimeKey& key) const noexcept {
        std::size_t result = std::hash<std::string>{}(key.domain);
        const auto combine = [&result](std::size_t value) {
            result ^= value + static_cast<std::size_t>(0x9e3779b9U) +
                      (result << 6U) + (result >> 2U);
        };
        combine(std::hash<std::size_t>{}(key.minimum_bits));
        combine(std::hash<std::string>{}(key.input));
        return result;
    }
};

std::unordered_map<ProcessHPrimeKey, BigInt, ProcessHPrimeKeyHash>
    process_hprime_cache;
std::shared_mutex process_hprime_cache_mutex;
std::filesystem::path persistent_hprime_path;

// Hprime examines thousands of large odd candidates. OpenSSL's check includes
// trial division before Miller--Rabin and preserves the first-prime output.
bool is_prime_with_trial_division(const BigInt& candidate) {
    const int result = BN_check_prime(
        candidate.native_handle(), detail::openssl_bn_context(), nullptr);
    if (result < 0) {
        throw std::runtime_error(
            "hash_to_prime: OpenSSL primality test failed.");
    }
    return result == 1;
}

void validate_domain(const std::string& domain) {
    if (domain.empty() || domain.find_first_of("\t\r\n") != std::string::npos) {
        throw std::invalid_argument("hash_to_prime: invalid cache domain.");
    }
}

std::string bytes_to_hex(const std::string& input) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(input.size() * 2U);
    for (const unsigned char byte : input) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

unsigned char hex_digit(char value) {
    if (value >= '0' && value <= '9') return static_cast<unsigned char>(value - '0');
    if (value >= 'a' && value <= 'f') return static_cast<unsigned char>(value - 'a' + 10);
    if (value >= 'A' && value <= 'F') return static_cast<unsigned char>(value - 'A' + 10);
    throw std::runtime_error("Hprime cache contains invalid hex.");
}

std::string hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2U != 0U) {
        throw std::runtime_error("Hprime cache contains odd-length hex.");
    }
    std::string result(hex.size() / 2U, '\0');
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<char>((hex_digit(hex[2U * i]) << 4U) |
                                      hex_digit(hex[2U * i + 1U]));
    }
    return result;
}

void ensure_parent_directory(const std::filesystem::path& path) {
    if (!path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path());
    }
}

void append_hprime(const ProcessHPrimeKey& key, const BigInt& prime) {
    if (persistent_hprime_path.empty()) return;
    ensure_parent_directory(persistent_hprime_path);
    const bool needs_header = !std::filesystem::exists(persistent_hprime_path) ||
                              std::filesystem::file_size(persistent_hprime_path) == 0U;
    std::ofstream output(persistent_hprime_path, std::ios::app);
    if (!output) throw std::runtime_error("Unable to append Hprime cache.");
    if (needs_header) output << "ZKFEDB_HPRIME_CACHE_V1\n";
    output << key.domain << '\t' << key.minimum_bits << '\t'
           << bytes_to_hex(key.input) << '\t' << prime.to_hex() << '\n';
    output.flush();
    if (!output) throw std::runtime_error("Unable to flush Hprime cache.");
}

BigInt compute_transcript_prime(const std::string& input,
                                std::size_t bit_bound) {
    if (bit_bound < 2U) {
        throw std::invalid_argument(
            "transcript prime: bit bound must be at least 2.");
    }
    constexpr std::size_t max_transcript_prime_bits = 65536U;
    if (bit_bound > max_transcript_prime_bits) {
        throw std::invalid_argument(
            "transcript prime: bit bound exceeds the supported limit.");
    }
    const std::size_t byte_length = (bit_bound + 7U) / 8U;

    const auto encoded_bits =
        encode_uint64(static_cast<std::uint64_t>(bit_bound));
    const auto encoded_input_size =
        encode_uint64(static_cast<std::uint64_t>(input.size()));
    static const std::string domain = "zkfedb/fs-prime/xof/v1";
    std::vector<std::uint8_t> xof_input;
    xof_input.reserve(domain.size() + encoded_bits.size() +
                      encoded_input_size.size() + input.size() +
                      sizeof(std::uint64_t));
    xof_input.insert(xof_input.end(), domain.begin(), domain.end());
    xof_input.insert(xof_input.end(), encoded_bits.begin(), encoded_bits.end());
    xof_input.insert(xof_input.end(), encoded_input_size.begin(),
                     encoded_input_size.end());
    const auto* input_bytes =
        reinterpret_cast<const std::uint8_t*>(input.data());
    xof_input.insert(xof_input.end(), input_bytes, input_bytes + input.size());
    const std::size_t batch_offset = xof_input.size();

    // Amortize one SHAKE256 initialization over many independent candidates.
    // At 128 bits an odd candidate is prime after about 44 trials on average.
    constexpr std::size_t candidates_per_batch = 256U;
    std::vector<std::uint8_t> candidate_stream(
        byte_length * candidates_per_batch);
    using DigestContext = std::unique_ptr<EVP_MD_CTX,
        decltype(&EVP_MD_CTX_free)>;
    DigestContext digest(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!digest) {
        throw std::runtime_error(
            "transcript prime: unable to allocate SHAKE256 context.");
    }

    const std::size_t excess_bits = byte_length * 8U - bit_bound;
    for (std::uint64_t batch = 0;; ++batch) {
        xof_input.resize(batch_offset);
        const auto encoded_batch = encode_uint64(batch);
        xof_input.insert(xof_input.end(), encoded_batch.begin(),
                         encoded_batch.end());
        if (EVP_DigestInit_ex(digest.get(), EVP_shake256(), nullptr) != 1 ||
            EVP_DigestUpdate(digest.get(), xof_input.data(),
                             xof_input.size()) != 1 ||
            EVP_DigestFinalXOF(digest.get(), candidate_stream.data(),
                               candidate_stream.size()) != 1) {
            throw std::runtime_error("transcript prime: SHAKE256 failed.");
        }

        for (std::size_t index = 0; index < candidates_per_batch; ++index) {
            std::uint8_t* candidate_bytes =
                candidate_stream.data() + index * byte_length;
            candidate_bytes[0] &=
                static_cast<std::uint8_t>(0xffU >> excess_bits);
            candidate_bytes[byte_length - 1U] |= 1U;

            BigInt candidate;
            candidate.from_bytes(candidate_bytes, byte_length);
            if (is_prime_with_trial_division(candidate)) return candidate;
        }
        if (batch == std::numeric_limits<std::uint64_t>::max()) {
            throw std::runtime_error(
                "transcript prime: XOF batch space exhausted.");
        }
    }
}

// Preserve the legacy implementation's SHAKE256 candidate stream and
// incrementing nonce search for Hprime. Domain and input lengths are encoded
// before the legacy msg || nonce step so the two ZKS profiles and ZK-EDB stay
// separated without depending on ambiguous string concatenation.
BigInt compute_hprime_shake256(const std::string& input,
                               std::size_t minimum_bits,
                               const std::string& domain) {
    if (minimum_bits < 2U) {
        throw std::invalid_argument(
            "hash_to_prime: minimum_bits must be at least 2.");
    }
    constexpr std::size_t max_shake_bits =
        static_cast<std::size_t>(INT_MAX) * 8U;
    if (minimum_bits > max_shake_bits) {
        throw std::invalid_argument(
            "hash_to_prime: requested SHAKE256 output is too large.");
    }
    const std::size_t byte_length = (minimum_bits + 7U) / 8U;

    const auto encoded_domain_size =
        encode_uint64(static_cast<std::uint64_t>(domain.size()));
    const auto encoded_input_size =
        encode_uint64(static_cast<std::uint64_t>(input.size()));
    std::vector<std::uint8_t> message;
    message.reserve(encoded_domain_size.size() + domain.size() +
                    encoded_input_size.size() + input.size() + 8U);
    message.insert(message.end(), encoded_domain_size.begin(),
                   encoded_domain_size.end());
    message.insert(message.end(), domain.begin(), domain.end());
    message.insert(message.end(), encoded_input_size.begin(),
                   encoded_input_size.end());
    message.insert(message.end(), input.begin(), input.end());
    const std::size_t nonce_offset = message.size();
    std::vector<std::uint8_t> candidate_bytes(byte_length);

    using DigestContext = std::unique_ptr<EVP_MD_CTX,
        decltype(&EVP_MD_CTX_free)>;
    DigestContext digest(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!digest) {
        throw std::runtime_error(
            "hash_to_prime: unable to allocate SHAKE256 context.");
    }

    for (std::uint64_t nonce = 0;; ++nonce) {
        message.resize(nonce_offset);
        if (nonce != 0U) {
            const auto encoded_nonce = encode_uint64(nonce);
            auto first = encoded_nonce.begin();
            while (first != encoded_nonce.end() && *first == 0U) ++first;
            message.insert(message.end(), first, encoded_nonce.end());
        }
        if (EVP_DigestInit_ex(digest.get(), EVP_shake256(), nullptr) != 1 ||
            EVP_DigestUpdate(digest.get(), message.data(), message.size()) != 1 ||
            EVP_DigestFinalXOF(digest.get(), candidate_bytes.data(),
                               candidate_bytes.size()) != 1) {
            throw std::runtime_error(
                "hash_to_prime: SHAKE256 failed.");
        }

        const std::size_t excess_bits = byte_length * 8U - minimum_bits;
        candidate_bytes.front() &=
            static_cast<std::uint8_t>(0xffU >> excess_bits);
        candidate_bytes.front() |=
            static_cast<std::uint8_t>(1U << (7U - excess_bits));
        candidate_bytes.back() |= 1U;

        BigInt candidate;
        candidate.from_bytes(candidate_bytes.data(), candidate_bytes.size());
        if (is_prime_with_trial_division(candidate)) return candidate;
        if (nonce == std::numeric_limits<std::uint64_t>::max()) {
            throw std::runtime_error(
                "hash_to_prime: nonce space exhausted.");
        }
    }
}

} // namespace

BigInt derive_prime_without_cache(const std::string& input,
                                  std::size_t bit_bound) {
    return compute_transcript_prime(input, bit_bound);
}

// Map the same input and bit bound to the same prime. Only the first call in
// this process performs trial-to-prime; all later paths trust the cache entry.
BigInt hash_to_prime(const std::string& input,
                     std::size_t minimum_bits,
                     const std::string& domain) {
    validate_domain(domain);
    const ProcessHPrimeKey key{domain, minimum_bits, input};
    {
        std::shared_lock<std::shared_mutex> lock(process_hprime_cache_mutex);
        const auto cached = process_hprime_cache.find(key);
        if (cached != process_hprime_cache.end()) {
            return cached->second;
        }
    }

    // Prime searches for independent inputs are CPU-heavy and independent.
    // Do not hold the cache lock during this work so the explicit prewarmer
    // can fill a cold cache in parallel. Persistent writes remain serialized.
    BigInt prime = compute_hprime_shake256(
        input, minimum_bits, domain);

    std::unique_lock<std::shared_mutex> lock(process_hprime_cache_mutex);
    const auto cached = process_hprime_cache.find(key);
    if (cached != process_hprime_cache.end()) {
        return cached->second;
    }
    append_hprime(key, prime);
    return process_hprime_cache.emplace(key, std::move(prime)).first->second;
}

std::optional<BigInt> mod_inverse_if_coprime(const BigInt& value,
                                             const BigInt& modulus) {
    if (!modulus.is_non_negative() || modulus <= BigInt(1U)) {
        throw std::invalid_argument(
            "mod_inverse_if_coprime: modulus must exceed one.");
    }
    BigInt result;
    ERR_clear_error();
    BIGNUM* inverse = BN_mod_inverse(
        result.native_handle(), value.native_handle(), modulus.native_handle(),
        detail::openssl_bn_context());
    if (inverse == nullptr) {
        ERR_clear_error();
        return std::nullopt;
    }
    return result;
}

void configure_hprime_cache(const std::string& path) {
    std::unique_lock<std::shared_mutex> lock(process_hprime_cache_mutex);
    process_hprime_cache.clear();
    persistent_hprime_path = path;
    if (path.empty() || !std::filesystem::exists(persistent_hprime_path)) return;

    std::ifstream input(persistent_hprime_path);
    std::string line;
    if (!std::getline(input, line) || line != "ZKFEDB_HPRIME_CACHE_V1") {
        throw std::runtime_error("Unsupported Hprime cache format.");
    }
    std::size_t line_number = 1U;
    while (std::getline(input, line)) {
        ++line_number;
        if (line.empty()) continue;
        std::istringstream fields(line);
        std::string domain, bits_text, input_hex, prime_hex, extra;
        if (!std::getline(fields, domain, '\t') ||
            !std::getline(fields, bits_text, '\t') ||
            !std::getline(fields, input_hex, '\t') ||
            !std::getline(fields, prime_hex, '\t') ||
            std::getline(fields, extra, '\t')) {
            throw std::runtime_error("Malformed Hprime cache line " +
                                     std::to_string(line_number) + ".");
        }
        validate_domain(domain);
        std::size_t consumed = 0U;
        const std::size_t bits = std::stoull(bits_text, &consumed);
        if (consumed != bits_text.size()) {
            throw std::runtime_error("Malformed Hprime bit length.");
        }
        BigInt prime;
        prime.from_hex(prime_hex);
        const ProcessHPrimeKey key{domain, bits, hex_to_bytes(input_hex)};
        const auto existing = process_hprime_cache.find(key);
        if (existing != process_hprime_cache.end() && existing->second != prime) {
            throw std::runtime_error("Conflicting Hprime cache entries.");
        }
        process_hprime_cache.emplace(key, std::move(prime));
    }
}

// Reuse a cached prime or compute and cache it to avoid repeating the prime search.
const BigInt& HPrimeLookupTable::get_or_compute(
    const std::string& input,
    std::size_t minimum_bits,
    const std::string& domain
) {
    if (frozen_.load(std::memory_order_acquire)) {
        const BigInt* cached = find_unlocked(
            input, minimum_bits, domain);
        if (cached != nullptr) return *cached;
        throw std::logic_error(
            "HPrimeLookupTable: lookup missed after freeze.");
    }
    {
        std::shared_lock<std::shared_mutex> lock(mutex_);
        const BigInt* cached = find_unlocked(
            input, minimum_bits, domain);
        if (cached != nullptr) return *cached;
    }

    // A private/query-local miss falls back to the process cache. Do not hold
    // the local lock while the potentially expensive prime search runs.
    BigInt prime = hash_to_prime(input, minimum_bits, domain);
    std::unique_lock<std::shared_mutex> lock(mutex_);
    const BigInt* cached = find_unlocked(input, minimum_bits, domain);
    if (cached != nullptr) return *cached;
    if (frozen_.load(std::memory_order_relaxed)) {
        throw std::logic_error(
            "HPrimeLookupTable: lookup missed after freeze.");
    }
    InputToPrimeMap& table = tables_[domain][minimum_bits];
    return table.emplace(input, std::move(prime)).first->second;
}

const BigInt* HPrimeLookupTable::find_unlocked(
    const std::string& input,
    std::size_t minimum_bits,
    const std::string& domain
) const {
    if (domain.empty()) {
        for (const auto& domain_entry : tables_) {
            const auto bit_table = domain_entry.second.find(minimum_bits);
            if (bit_table == domain_entry.second.end()) continue;
            const auto value = bit_table->second.find(input);
            if (value != bit_table->second.end()) return &value->second;
        }
        return nullptr;
    }
    const auto domain_table = tables_.find(domain);
    if (domain_table == tables_.end()) return nullptr;
    const auto bit_table = domain_table->second.find(minimum_bits);
    if (bit_table == domain_table->second.end()) return nullptr;
    const auto value = bit_table->second.find(input);
    return value == bit_table->second.end() ? nullptr : &value->second;
}

// Return a cached prime without computing one so proofs use the commitment's saved value.
const BigInt* HPrimeLookupTable::find(
    const std::string& input,
    std::size_t minimum_bits,
    const std::string& domain
) const {
    if (frozen_.load(std::memory_order_acquire)) {
        return find_unlocked(input, minimum_bits, domain);
    }
    std::shared_lock<std::shared_mutex> lock(mutex_);
    return find_unlocked(input, minimum_bits, domain);
}

void HPrimeLookupTable::freeze() {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    frozen_.store(true, std::memory_order_release);
}

bool HPrimeLookupTable::is_frozen() const noexcept {
    return frozen_.load(std::memory_order_acquire);
}

// Return the number of cached input-to-prime mappings for inspection and tests.
std::size_t HPrimeLookupTable::size() const {
    std::shared_lock<std::shared_mutex> lock;
    if (!frozen_.load(std::memory_order_acquire)) {
        lock = std::shared_lock<std::shared_mutex>(mutex_);
    }
    std::size_t total = 0U;
    for (const auto& domain : tables_) {
        for (const auto& entry : domain.second) total += entry.second.size();
    }
    return total;
}

namespace {

std::shared_ptr<const RsaGroupContext> create_rsa_group_context(
    const BigInt& modulus
) {
    if (!modulus.is_non_negative() || modulus <= BigInt(1U) ||
        BN_is_odd(modulus.native_handle()) == 0) {
        throw std::invalid_argument(
            "RsaGroup: RSA modulus must be odd and greater than one.");
    }

    auto context = std::make_shared<RsaGroupContext>();
    context->modulus = modulus;
    context->modulus_bits = modulus.get_bit_length();
    context->element_byte_length =
        static_cast<std::size_t>(BN_num_bytes(modulus.native_handle()));

    BN_MONT_CTX* raw_montgomery = BN_MONT_CTX_new();
    if (raw_montgomery == nullptr) {
        throw std::runtime_error(
            "RsaGroup: unable to allocate Montgomery context.");
    }
    context->montgomery = std::shared_ptr<BN_MONT_CTX>(
        raw_montgomery, BN_MONT_CTX_free);
    if (BN_MONT_CTX_set(context->montgomery.get(), modulus.native_handle(),
                        detail::openssl_bn_context()) != 1) {
        throw std::runtime_error(
            "RsaGroup: unable to initialize Montgomery context.");
    }

    if (context->modulus_bits == 2048U) {
        const int bytes = static_cast<int>(
            context->modulus_le.size() * sizeof(std::uint64_t));
        if (BN_bn2lebinpad(
                modulus.native_handle(),
                reinterpret_cast<unsigned char*>(context->modulus_le.data()),
                bytes) != bytes) {
            throw std::runtime_error(
                "RsaGroup: unable to cache the AVX-512 modulus encoding.");
        }
    }
    return context;
}

} // namespace

RsaGroupElement::RsaGroupElement() : context_(nullptr), value_() {}

// This is the only external-value boundary.  It validates canonical range and
// unit membership once; internal arithmetic uses from_reduced_value().
RsaGroupElement::RsaGroupElement(
    std::shared_ptr<const RsaGroupContext> context,
    const BigInt& value
) : context_(std::move(context)), value_(value) {
    if (!context_) {
        throw std::invalid_argument(
            "RsaGroupElement: group context cannot be null.");
    }
    if (!value.is_non_negative() || value >= context_->modulus) {
        throw std::invalid_argument(
            "RsaGroupElement: value is outside [0, N).");
    }
    if (value.gcd(context_->modulus) != BigInt(1U)) {
        throw std::invalid_argument(
            "RsaGroupElement: value is not in Z_N^*.");
    }
}

RsaGroupElement::RsaGroupElement(
    std::shared_ptr<const RsaGroupContext> context,
    BigInt value,
    ReducedValueTag
) : context_(std::move(context)), value_(std::move(value)) {
    if (!context_) {
        throw std::logic_error(
            "RsaGroupElement: reduced construction lacks group context.");
    }
}

RsaGroupElement RsaGroupElement::from_reduced_value(
    const std::shared_ptr<const RsaGroupContext>& context,
    BigInt value
) {
    return RsaGroupElement(context, std::move(value), ReducedValueTag{});
}

bool RsaGroupElement::is_identity() const {
    if (!context_) {
        throw std::logic_error("RsaGroupElement: invalid group context.");
    }
    return value_.is_one();
}

RsaGroupElement RsaGroupElement::mul(
    const RsaGroupElement& other
) const {
    if (!context_ || context_ != other.context_) {
        throw std::invalid_argument("RsaGroupElement: group context mismatch.");
    }
    return from_reduced_value(
        context_, value_.mod_mul(other.value_, context_->modulus));
}

RsaGroupElement RsaGroupElement::pow_mul(
    const BigInt& exponent,
    const RsaGroupElement& other,
    const BigInt& other_exponent
) const {
    if (!context_ || context_ != other.context_) {
        throw std::invalid_argument("RsaGroupElement: group context mismatch.");
    }
    if (!exponent.is_non_negative() || !other_exponent.is_non_negative()) {
        throw std::invalid_argument(
            "RsaGroupElement: joint exponents must be nonnegative.");
    }
    BigInt result;
    if (BN_mod_exp2_mont(
            result.native_handle(), value_.native_handle(),
            exponent.native_handle(), other.value_.native_handle(),
            other_exponent.native_handle(), context_->modulus.native_handle(),
            detail::openssl_bn_context(), context_->montgomery.get()) != 1) {
        throw std::runtime_error(
            "RsaGroupElement: joint modular exponentiation failed.");
    }
    return from_reduced_value(context_, std::move(result));
}

RsaGroupElement RsaGroupElement::inv() const {
    if (!context_) {
        throw std::logic_error("RsaGroupElement: invalid group context.");
    }
    std::optional<BigInt> inverse =
        mod_inverse_if_coprime(value_, context_->modulus);
    if (!inverse) {
        throw std::logic_error(
            "RsaGroupElement: unit has no modular inverse.");
    }
    return from_reduced_value(context_, std::move(*inverse));
}

RsaGroupElement RsaGroupElement::pow(const BigInt& exponent) const {
    if (!context_) {
        throw std::logic_error("RsaGroupElement: invalid group context.");
    }
    if (!exponent.is_non_negative()) {
        throw std::invalid_argument(
            "RsaGroupElement: exponent must be nonnegative.");
    }
    BigInt result;
    if (BN_mod_exp_mont(
            result.native_handle(), value_.native_handle(),
            exponent.native_handle(), context_->modulus.native_handle(),
            detail::openssl_bn_context(), context_->montgomery.get()) != 1) {
        throw std::runtime_error(
            "RsaGroupElement: modular exponentiation failed.");
    }
    return from_reduced_value(context_, std::move(result));
}

bool RsaGroupElement::has_same_group(
    const RsaGroupElement& other
) const {
    return context_ && other.context_ &&
           (context_ == other.context_ ||
            context_->modulus == other.context_->modulus);
}

const BigInt& RsaGroupElement::value() const {
    if (!context_) {
        throw std::logic_error("RsaGroupElement: invalid group context.");
    }
    return value_;
}

std::vector<std::uint8_t> RsaGroupElement::to_bytes() const {
    if (!context_) {
        throw std::logic_error("RsaGroupElement: invalid group context.");
    }
    std::vector<std::uint8_t> encoded(context_->element_byte_length);
    const int expected = static_cast<int>(encoded.size());
    if (BN_bn2binpad(value_.native_handle(), encoded.data(), expected) !=
        expected) {
        throw std::runtime_error("RsaGroupElement: encoding failed.");
    }
    return encoded;
}

RsaGroup::RsaGroup(const BigInt& modulus)
    : context_(create_rsa_group_context(modulus)) {}

const BigInt& RsaGroup::modulus() const {
    return context_->modulus;
}

RsaGroupElement RsaGroup::element_from_bytes(
    const std::vector<std::uint8_t>& encoded
) const {
    if (encoded.size() != context_->element_byte_length) {
        throw std::invalid_argument(
            "RsaGroup: non-canonical element byte length.");
    }
    BigInt value;
    value.from_bytes(encoded.data(), encoded.size());
    return element(value);
}

RsaGroupElement RsaGroup::element(const BigInt& value) const {
    return RsaGroupElement(context_, value);
}

RsaGroupElement RsaGroup::identity() const {
    return RsaGroupElement::from_reduced_value(context_, BigInt(1U));
}

RsaGroupElement RsaGroup::random_unit() const {
    BigInt candidate;
    do {
        candidate = random_bigint_less_than(context_->modulus);
    } while (candidate.is_one() ||
             candidate.gcd(context_->modulus) != BigInt(1U));
    return RsaGroupElement::from_reduced_value(
        context_, std::move(candidate));
}

// Store the group, generator, bound, Hash-to-Prime, and security parameter together.
PublicParams::PublicParams(const BigInt& modulus,
                           const BigInt& generator_value,
                           const BigInt& input_order_bound,
                           std::size_t input_security_parameter)
    : group(modulus),
      generator(group.element(generator_value)),
      order_bound(input_order_bound),
      security_parameter(input_security_parameter) {}

// Generate the public RSA parameters and return p and q as the secret setup trapdoor.
SetupResult setup(const RsaGroupSetupConfig& config) {
    if (config.security_parameter == 0U) {
        throw std::invalid_argument(
            "setup: security parameter must be positive.");
    }
    if (config.prime_bits < 2U ||
        config.prime_bits > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "setup: prime_bits must be in [2, INT_MAX].");
    }
    if (config.prime_bits >
        std::numeric_limits<std::size_t>::max() / 2U ||
        config.modulus_bits != 2U * config.prime_bits) {
        throw std::invalid_argument(
            "setup: modulus_bits must equal 2 * prime_bits.");
    }

    BigInt p = generate_random_prime(config.prime_bits);
    BigInt q = generate_random_prime(config.prime_bits);
    while (p == q) {
        q = generate_random_prime(config.prime_bits);
    }
    const BigInt modulus = p * q;

    RsaGroup group(modulus);
    RsaGroupElement generator = group.random_unit();

    PublicParams public_params{
        modulus,
        generator.value(),
        modulus,
        config.security_parameter
    };

    SetupTrapdoor trapdoor{std::move(p), std::move(q)};
    return SetupResult{public_params, trapdoor};
}

PublicParams load_or_create_public_params(
    const std::string& path,
    const RsaGroupSetupConfig& config
) {
    const std::filesystem::path file(path);
    if (std::filesystem::exists(file)) {
        std::ifstream input(file);
        std::string header, security_text, modulus_hex, generator_hex, bound_hex;
        if (!std::getline(input, header) || header != "ZKFEDB_RSA_PUBLIC_PARAMS_V1" ||
            !std::getline(input, security_text) ||
            !std::getline(input, modulus_hex) ||
            !std::getline(input, generator_hex) ||
            !std::getline(input, bound_hex)) {
            throw std::runtime_error("Malformed RSA public-parameter file: " + path);
        }
        std::size_t consumed = 0U;
        const std::size_t security = std::stoull(security_text, &consumed);
        if (consumed != security_text.size() || security != config.security_parameter) {
            throw std::runtime_error("RSA parameter security level mismatch: " + path);
        }
        BigInt modulus, generator, bound;
        modulus.from_hex(modulus_hex);
        generator.from_hex(generator_hex);
        bound.from_hex(bound_hex);
        if (modulus.get_bit_length() != config.modulus_bits || bound != modulus) {
            throw std::runtime_error("RSA parameter configuration mismatch: " + path);
        }
        return PublicParams(modulus, generator, bound, security);
    }

    SetupResult generated = setup(config);
    ensure_parent_directory(file);
    const std::filesystem::path temporary = file.string() + ".tmp";
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output) throw std::runtime_error("Unable to write RSA parameters: " + path);
        output << "ZKFEDB_RSA_PUBLIC_PARAMS_V1\n"
               << generated.public_params.security_parameter << '\n'
               << generated.public_params.group.modulus().to_hex() << '\n'
               << generated.public_params.generator.value().to_hex() << '\n'
               << generated.public_params.order_bound.to_hex() << '\n';
        output.flush();
        if (!output) throw std::runtime_error("Unable to flush RSA parameters: " + path);
    }
    std::filesystem::rename(temporary, file);
    return generated.public_params;
}

}
