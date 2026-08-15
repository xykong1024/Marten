#include <gtest/gtest.h>

#include <array>
#include <climits>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "zkfedb/setup.hpp"

namespace {

zkfedb::RsaGroupSetupConfig test_setup_config() {
    zkfedb::RsaGroupSetupConfig config;
    config.security_parameter = 32;
    config.prime_bits = 128;
    config.modulus_bits = 256;
    return config;
}

} // namespace

TEST(RsaSetupTest, GeneratesPrimeWithRequestedBitLength) {
    const zkfedb::BigInt prime = zkfedb::generate_random_prime(128);

    EXPECT_EQ(prime.get_bit_length(), 128u);
    EXPECT_TRUE(prime.is_prime());
    EXPECT_TRUE(prime.is_non_negative());
}

TEST(RsaSetupTest, GeneratesDistinctPrimesAndModulus) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());

    EXPECT_EQ(result.trapdoor.p.get_bit_length(), 128u);
    EXPECT_EQ(result.trapdoor.q.get_bit_length(), 128u);
    EXPECT_TRUE(result.trapdoor.p.is_prime());
    EXPECT_TRUE(result.trapdoor.q.is_prime());
    EXPECT_TRUE(result.trapdoor.p != result.trapdoor.q);

    const zkfedb::BigInt expected_modulus =
        result.trapdoor.p * result.trapdoor.q;

    EXPECT_TRUE(result.public_params.group.modulus() == expected_modulus);
    EXPECT_EQ(result.public_params.group.modulus().get_bit_length(), 256u);
    EXPECT_TRUE(result.public_params.order_bound ==
                result.public_params.group.modulus());
}

TEST(RsaSetupTest, SamplesNontrivialUnitGenerator) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());
    const zkfedb::RsaGroup& group = result.public_params.group;
    const zkfedb::RsaGroupElement& generator =
        result.public_params.generator;

    EXPECT_TRUE(generator.value().gcd(group.modulus()) ==
                zkfedb::BigInt(1U));
    EXPECT_FALSE(generator.is_identity());
}

TEST(RsaGroupTest, InverseAndExponentiationWork) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());
    const zkfedb::RsaGroup& group = result.public_params.group;
    const zkfedb::RsaGroupElement element = group.random_unit();

    EXPECT_TRUE(element.value().gcd(group.modulus()) ==
                zkfedb::BigInt(1U));
    EXPECT_TRUE(element.mul(element.inv()).is_identity());

    const zkfedb::BigInt exponent(3);
    const zkfedb::RsaGroupElement cube = element.pow(exponent);
    EXPECT_TRUE(cube.value().gcd(group.modulus()) ==
                zkfedb::BigInt(1U));
    EXPECT_TRUE(cube.value() == element.value().mod_exp(
        exponent, group.modulus()));
}

TEST(RsaGroupTest, JointExponentiationMatchesSeparateOperations) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());
    const zkfedb::RsaGroupElement first =
        result.public_params.group.random_unit();
    const zkfedb::RsaGroupElement second =
        result.public_params.group.random_unit();
    const zkfedb::BigInt first_exponent(17U);
    const zkfedb::BigInt second_exponent(29U);

    const zkfedb::RsaGroupElement joint = first.pow_mul(
        first_exponent, second, second_exponent);
    const zkfedb::RsaGroupElement separate =
        first.pow(first_exponent).mul(second.pow(second_exponent));
    EXPECT_EQ(joint.value(), separate.value());
}

TEST(RsaGroupTest, BatchExponentiationMatchesScalarResults) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());
    const zkfedb::RsaGroupElement first =
        result.public_params.group.random_unit();
    const zkfedb::RsaGroupElement second =
        result.public_params.group.random_unit();
    const std::array<zkfedb::BigInt, 3U> exponents{
        zkfedb::BigInt(17U), zkfedb::BigInt(65537U),
        zkfedb::BigInt(3U).lshift(300)};
    const std::array<zkfedb::RsaGroupPowTask, 3U> tasks{{
        {&first, &exponents[0]},
        {&second, &exponents[1]},
        {&first, &exponents[2]}}};

    const std::vector<zkfedb::RsaGroupElement> batched =
        zkfedb::pow_batch(tasks);
    ASSERT_EQ(batched.size(), tasks.size());
    EXPECT_EQ(batched[0].value(), first.pow(exponents[0]).value());
    EXPECT_EQ(batched[1].value(), second.pow(exponents[1]).value());
    EXPECT_EQ(batched[2].value(), first.pow(exponents[2]).value());
}

TEST(BigIntOptimizationTest, ModularInverseDetectsNonCoprimeInputOnce) {
    const auto inverse = zkfedb::mod_inverse_if_coprime(
        zkfedb::BigInt(3U), zkfedb::BigInt(7U));
    ASSERT_TRUE(inverse.has_value());
    EXPECT_EQ(*inverse, zkfedb::BigInt(5U));

    EXPECT_FALSE(zkfedb::mod_inverse_if_coprime(
        zkfedb::BigInt(6U), zkfedb::BigInt(15U)).has_value());
}

TEST(RsaGroupTest, PublicParamsOwnsMatchingGroupAndGenerator) {
    const zkfedb::SetupResult result =
        zkfedb::setup(test_setup_config());
    const zkfedb::PublicParams& params = result.public_params;

    EXPECT_TRUE(params.generator.mul(params.group.identity()).value() ==
                params.generator.value());
}

TEST(RsaSetupTest, RejectsInvalidConfiguration) {
    zkfedb::RsaGroupSetupConfig config = test_setup_config();
    config.security_parameter = 0U;
    EXPECT_THROW(zkfedb::setup(config), std::invalid_argument);

    config = test_setup_config();
    config.prime_bits = 1U;
    EXPECT_THROW(zkfedb::setup(config), std::invalid_argument);

    config = test_setup_config();
    config.prime_bits = static_cast<std::size_t>(INT_MAX) + 1U;
    EXPECT_THROW(zkfedb::setup(config), std::invalid_argument);

    config = test_setup_config();
    config.modulus_bits = 255U;
    EXPECT_THROW(zkfedb::setup(config), std::invalid_argument);
}

TEST(RsaGroupTest, RuntimeChecksRejectInvalidElementsAndContexts) {
    EXPECT_THROW(zkfedb::RsaGroup(zkfedb::BigInt{}),
                 std::invalid_argument);

    const zkfedb::RsaGroup first(zkfedb::BigInt(15U));
    const zkfedb::RsaGroup second(zkfedb::BigInt(21U));
    EXPECT_THROW(first.element(zkfedb::BigInt(3U)),
                 std::invalid_argument);
    // External encodings must be canonical. Values equal to or above N are
    // rejected instead of being reduced silently.
    EXPECT_THROW(first.element(zkfedb::BigInt(15U)),
                 std::invalid_argument);
    EXPECT_THROW(first.element(zkfedb::BigInt(16U)),
                 std::invalid_argument);
    EXPECT_THROW(first.element_from_bytes({1U, 2U}),
                 std::invalid_argument);
    EXPECT_EQ(first.element_from_bytes({2U}).value(),
              zkfedb::BigInt(2U));
    EXPECT_THROW(first.identity().mul(second.identity()),
                 std::invalid_argument);

    const zkfedb::RsaGroupElement invalid;
    EXPECT_THROW(invalid.mul(invalid), std::logic_error);
}

TEST(HashToPrimeTest, RejectsBitLengthOverflow) {
    EXPECT_THROW(
        zkfedb::hash_to_prime(
            "input", std::numeric_limits<std::size_t>::max()),
        std::invalid_argument);
}

TEST(HashToPrimeTest, UsesDirectDomainSeparatedOpenSslShake256) {
    // Regression vector for:
    // SHAKE256(len(domain) || domain || len(input) || input || nonce),
    // with minimal unsigned nonce encoding, forced top bit and odd bit.
    // The first prime is found at nonce 5. This detects an accidental return
    // to the legacy counter-expanded SHA-256 KDF for element Hprime.
    zkfedb::configure_hprime_cache("");
    zkfedb::BigInt expected;
    expected.from_hex("CEFF5733");
    EXPECT_TRUE(zkfedb::hash_to_prime(
                    "shake256-regression", 32U,
                    "test/shake256/v1") == expected);
}

TEST(HashToPrimeTest, PersistentCacheSeparatesDomainsAndTrustsHits) {
    const auto path = std::filesystem::temp_directory_path() /
        ("zkfedb-hprime-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
         ".tsv");
    {
        std::ofstream output(path);
        output << "ZKFEDB_HPRIME_CACHE_V1\n"
               << "protocol/a/v1\t32\t78\t09\n"
               << "protocol/b/v1\t32\t78\t0b\n";
    }

    // Cache hits are trusted directly: no repeated primality test changes or
    // rejects the stored value. Domains with identical input/bits stay apart.
    zkfedb::configure_hprime_cache(path.string());
    EXPECT_TRUE(zkfedb::hash_to_prime("x", 32, "protocol/a/v1") ==
                zkfedb::BigInt(9U));
    EXPECT_TRUE(zkfedb::hash_to_prime("x", 32, "protocol/b/v1") ==
                zkfedb::BigInt(11U));
    zkfedb::configure_hprime_cache("");
    std::filesystem::remove(path);
}

TEST(HashToPrimeTest, ParallelSearchesProduceReusableCacheEntries) {
    const auto path = std::filesystem::temp_directory_path() /
        ("zkfedb-hprime-parallel-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
         ".tsv");
    zkfedb::configure_hprime_cache(path.string());
    const std::vector<std::string> inputs{
        "parallel-0", "parallel-1", "parallel-2", "parallel-3"};
    std::vector<zkfedb::BigInt> primes(inputs.size());
    std::vector<std::thread> workers;
    workers.reserve(inputs.size());
    for (std::size_t index = 0; index < inputs.size(); ++index) {
        workers.emplace_back([&, index] {
            primes[index] = zkfedb::hash_to_prime(
                inputs[index], 64U, "test/parallel/v1");
        });
    }
    for (std::thread& worker : workers) worker.join();

    for (std::size_t index = 0; index < inputs.size(); ++index) {
        EXPECT_TRUE(primes[index].is_prime());
        EXPECT_EQ(zkfedb::hash_to_prime(
                      inputs[index], 64U, "test/parallel/v1"),
                  primes[index]);
    }
    zkfedb::configure_hprime_cache(path.string());
    for (std::size_t index = 0; index < inputs.size(); ++index) {
        EXPECT_EQ(zkfedb::hash_to_prime(
                      inputs[index], 64U, "test/parallel/v1"),
                  primes[index]);
    }
    zkfedb::configure_hprime_cache("");
    std::filesystem::remove(path);
}

TEST(HashToPrimeTest, FrozenPrivateLookupAcceptsHitsAndRejectsMisses) {
    zkfedb::HPrimeLookupTable lookup;
    const zkfedb::BigInt expected = lookup.get_or_compute(
        "known", 32U, "test/frozen/v1");
    lookup.freeze();

    EXPECT_TRUE(lookup.is_frozen());
    EXPECT_EQ(lookup.get_or_compute(
                  "known", 32U, "test/frozen/v1"),
              expected);
    EXPECT_THROW(
        lookup.get_or_compute("missing", 32U, "test/frozen/v1"),
        std::logic_error);
}

TEST(RsaSetupTest, PublicParametersPersistWithoutTrapdoor) {
    const auto path = std::filesystem::temp_directory_path() /
        ("zkfedb-params-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
         ".txt");
    const auto config = test_setup_config();
    const zkfedb::PublicParams first =
        zkfedb::load_or_create_public_params(path.string(), config);
    const zkfedb::PublicParams second =
        zkfedb::load_or_create_public_params(path.string(), config);

    EXPECT_TRUE(first.group.modulus() == second.group.modulus());
    EXPECT_TRUE(first.generator.value() == second.generator.value());
    EXPECT_TRUE(first.order_bound == second.order_bound);
    std::string serialized;
    {
        std::ifstream contents(path);
        serialized.assign(
            (std::istreambuf_iterator<char>(contents)),
            std::istreambuf_iterator<char>());
    }
    EXPECT_EQ(serialized.find(first.group.modulus().to_hex()),
              serialized.find(first.order_bound.to_hex()));
    std::filesystem::remove(path);
}
