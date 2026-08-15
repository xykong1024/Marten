#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "zkfedb/crypto/bigint.hpp"

namespace zkfedb {

// Deterministically derive a prime p < 2^bit_bound from a SHAKE256 candidate
// stream without consulting or updating either Hprime cache. Fiat-Shamir
// transcript challenges use this path because they are protocol challenges,
// not set elements.
BigInt derive_prime_without_cache(const std::string& input,
                                  std::size_t bit_bound);

// Deterministic Hprime instantiation using the legacy scheme's SHAKE256
// candidate generation and trial-to-prime search. Each
// (domain, minimum_bits, input) is primality-tested only on its first uncached
// use; later calls use the trusted cache entry.
BigInt hash_to_prime(const std::string& input,
                     std::size_t minimum_bits,
                     const std::string& domain = "generic/v1");

// Compute one modular inverse and report a non-coprime input without first
// running a separate GCD. This is for internal prover arithmetic whose inputs
// are already range-checked by the protocol layer.
std::optional<BigInt> mod_inverse_if_coprime(const BigInt& value,
                                             const BigInt& modulus);

// Configure an append-only, cross-process Hprime cache. Existing entries are
// trusted outputs of hash_to_prime and are not primality-tested again.
void configure_hprime_cache(const std::string& path);

// Private prover-side cache for Hprime outputs.  One table can be shared by
// every ZKS commitment made by the same top-level Commit algorithm.
class HPrimeLookupTable {
public:
    // Return a cached value, or compute and store Hprime(input) on a miss.
    const BigInt& get_or_compute(const std::string& input,
                                 std::size_t minimum_bits,
                                 const std::string& domain = "generic/v1");

    // Return the cached Hprime(input), or nullptr if it is not cached.
    const BigInt* find(const std::string& input,
                       std::size_t minimum_bits,
                       const std::string& domain = "") const;
    // After all expected elements have been inserted, make the table
    // immutable. Hits then require no mutex, which is important for parallel
    // bit-set commitments and repeated verifier queries.
    void freeze();
    bool is_frozen() const noexcept;
    std::size_t size() const;

private:
    using InputToPrimeMap = std::unordered_map<std::string, BigInt>;

    std::unordered_map<std::string,
        std::unordered_map<std::size_t, InputToPrimeMap>> tables_;
    const BigInt* find_unlocked(const std::string& input,
                                std::size_t minimum_bits,
                                const std::string& domain) const;
    std::atomic<bool> frozen_{false};
    mutable std::shared_mutex mutex_;
};

struct RsaGroupSetupConfig {
    std::size_t security_parameter = 128;
    std::size_t prime_bits = 1024;
    std::size_t modulus_bits = 2048;
};

struct SetupTrapdoor {
    BigInt p;
    BigInt q;

    ~SetupTrapdoor();
};

class RsaGroupElement;
struct RsaGroupContext;
struct RsaGroupBatchPowAccess;

struct RsaGroupPowTask {
    const RsaGroupElement* base;
    const BigInt* exponent;
};

struct BatchPowStatistics {
    std::uint64_t avx512_batches;
    std::uint64_t scalar_batches;
};

class RsaGroupElement {
public:
    RsaGroupElement();
    bool is_identity() const;

    RsaGroupElement mul(const RsaGroupElement& other) const;
    // Compute this^exponent * other^other_exponent with OpenSSL's joint
    // Montgomery exponentiation. Both exponents must be nonnegative.
    RsaGroupElement pow_mul(const BigInt& exponent,
                            const RsaGroupElement& other,
                            const BigInt& other_exponent) const;
    RsaGroupElement inv() const;
    RsaGroupElement pow(const BigInt& exponent) const;

    bool has_same_group(const RsaGroupElement& other) const;
    const BigInt& value() const;
    std::vector<std::uint8_t> to_bytes() const;

private:
    friend class RsaGroup;
    friend struct RsaGroupBatchPowAccess;
    friend std::vector<RsaGroupElement> pow_batch(
        std::span<const RsaGroupPowTask> tasks);
    struct ReducedValueTag {};

    RsaGroupElement(std::shared_ptr<const RsaGroupContext> context,
                    const BigInt& value);
    RsaGroupElement(std::shared_ptr<const RsaGroupContext> context,
                    BigInt value,
                    ReducedValueTag);
    static RsaGroupElement from_reduced_value(
        const std::shared_ptr<const RsaGroupContext>& context,
        BigInt value);

    std::shared_ptr<const RsaGroupContext> context_;
    BigInt value_;
};

// Execute independent exponentiations in AVX-512 IFMA batches when the
// optional backend is available. Exponents must be nonnegative. Unsupported
// machines and non-2048-bit groups transparently use the scalar OpenSSL path.
std::vector<RsaGroupElement> pow_batch(
    std::span<const RsaGroupPowTask> tasks);

BatchPowStatistics batch_pow_statistics();
void reset_batch_pow_statistics();

class RsaGroup {
public:
    explicit RsaGroup(const BigInt& modulus);

    const BigInt& modulus() const;

    // Boundary API for proof/network decoding: fixed-width canonical bytes,
    // followed by the same range and GCD checks as element().
    RsaGroupElement element_from_bytes(
        const std::vector<std::uint8_t>& encoded) const;
    RsaGroupElement element(const BigInt& value) const;
    RsaGroupElement identity() const;
    RsaGroupElement random_unit() const;

private:
    std::shared_ptr<const RsaGroupContext> context_;
};

// Runtime public parameters delta = (G, g, B, Hprime), plus the explicit
// security parameter used to derive protocol challenge bounds.
struct PublicParams {
    PublicParams(const BigInt& modulus,
                 const BigInt& generator_value,
                 const BigInt& order_bound,
                 std::size_t security_parameter = 128);

    RsaGroup group;
    RsaGroupElement generator;
    BigInt order_bound;
    std::size_t security_parameter;
};

struct SetupResult {
    PublicParams public_params;
    // Trusted-setup output. Never expose p or q to protocol participants.
    SetupTrapdoor trapdoor;
};

SetupResult setup(const RsaGroupSetupConfig& config);

// Load fixed public RSA parameters from path, or generate and save them on the
// first run. The setup trapdoor is deliberately never persisted.
PublicParams load_or_create_public_params(
    const std::string& path,
    const RsaGroupSetupConfig& config);

} // namespace zkfedb
