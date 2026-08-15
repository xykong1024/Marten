#include "zkfedb/basic_protocols/zks.hpp"

#include <algorithm>
#include <array>
#include <climits>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "bigint_tree.hpp"
#include "zkfedb/database.hpp"
#include "zkfedb/transcript.hpp"

namespace zkfedb::basic_protocols::zks {

// Returning one bit more than the selected lower bound makes every generated
// prime strictly larger than the threshold used by that ZKS-SO construction.
std::size_t hprime_bits(const PublicParams& params,
                        PrimeProfile prime_profile) {
    const std::size_t multiplier =
        prime_profile == PrimeProfile::zd23 ? 8U : 5U;
    if (params.security_parameter >
        static_cast<std::size_t>((INT_MAX - 1) / multiplier)) {
        throw std::invalid_argument(
            "zks: security parameter is too large.");
    }

    // ZD23 uses 8 lambda. The current Marten analysis uses 5 lambda+1.
    BigInt lower_bound = params.order_bound * params.order_bound;
    lower_bound *= params.order_bound;
    std::size_t exponent = multiplier * params.security_parameter;
    if (prime_profile == PrimeProfile::marten) {
        ++exponent;
    }
    lower_bound <<= static_cast<int>(exponent);
    return lower_bound.get_bit_length() + 1U;
}

namespace {

struct SetHash {
    std::size_t operator()(const Set& set) const noexcept {
        std::size_t hash = set.size();
        const std::hash<BitString> element_hash;
        for (const BitString& element : set) {
            const std::size_t value = element_hash(element);
            hash ^= value + 0x9e3779b97f4a7c15ULL +
                    (hash << 6U) + (hash >> 2U);
        }
        return hash;
    }
};

struct CachedSetEncoding {
    BigInt prime_product;
    RsaGroupElement generator_to_prime_product;
    std::shared_ptr<const std::unordered_set<BitString>> element_index;
};

std::size_t profile_index(PrimeProfile profile) {
    return profile == PrimeProfile::zd23 ? 0U : 1U;
}

const char* hprime_domain(PrimeProfile profile) {
    return profile == PrimeProfile::zd23
        ? "zks/zd23/v1"
        : "zks/marten/v1";
}

void validate_element(const BitString& element, const char* name) {
    if (!zkfedb::is_bit_string(element)) {
        throw std::invalid_argument(
            std::string("zks: ") + name +
            " must be a nonempty binary string.");
    }
}

std::unordered_set<BitString> validate_and_index_set(const Set& set) {
    std::unordered_set<BitString> unique_elements;
    unique_elements.reserve(set.size());
    for (const BitString& element : set) {
        validate_element(element, "set element");
        if (!unique_elements.insert(element).second) {
            throw std::invalid_argument(
                "zks: input contains a duplicate set element.");
        }
    }
    return unique_elements;
}

BigInt query_prime_product(
    const Set& elements,
    std::size_t prime_bits,
    PrimeProfile prime_profile,
    HPrimeLookupTable* hprime_lookup
) {
    std::vector<BigInt> owned_primes;
    owned_primes.reserve(elements.size());
    std::vector<const BigInt*> query_primes;
    query_primes.reserve(elements.size());
    for (const BitString& element : elements) {
        if (hprime_lookup != nullptr) {
            // Always consult the query/private table first. On a miss it
            // falls back to the process cache once and retains the result.
            query_primes.push_back(&hprime_lookup->get_or_compute(
                element, prime_bits, hprime_domain(prime_profile)));
        } else {
            owned_primes.push_back(zkfedb::hash_to_prime(
                element, prime_bits, hprime_domain(prime_profile)));
            query_primes.push_back(&owned_primes.back());
        }
    }
    return bigint_tree::balanced_product(query_primes);
}

} // namespace

namespace detail {

// Prove is deliberately sequential in the benchmark implementation, so this
// query-local table has no mutex. Parallel top-level Commit calls do not use it.
class SetEncodingCache {
public:
    const CachedSetEncoding* find(PrimeProfile profile,
                                  const Set& canonical_set) const {
        const auto& table = tables_[profile_index(profile)];
        const auto found = table.find(canonical_set);
        return found == table.end() ? nullptr : &found->second;
    }

    void remember(
        PrimeProfile profile,
        const Set& canonical_set,
        const BigInt& prime_product,
        const RsaGroupElement& generator_to_prime_product,
        const std::shared_ptr<
            const std::unordered_set<BitString>>& element_index
    ) {
        auto& table = tables_[profile_index(profile)];
        table.try_emplace(
            canonical_set,
            CachedSetEncoding{prime_product,
                              generator_to_prime_product,
                              element_index});
    }

private:
    using EncodingMap =
        std::unordered_map<Set, CachedSetEncoding, SetHash>;
    std::array<EncodingMap, 2U> tables_;
};

std::shared_ptr<SetEncodingCache> make_set_encoding_cache() {
    return std::make_shared<SetEncodingCache>();
}

void attach_set_encoding_cache(
    const std::shared_ptr<SetEncodingCache>& cache,
    PrimeProfile prime_profile,
    OpenInformation& opening
) {
    if (!cache) {
        throw std::invalid_argument(
            "zks: cannot attach a null set-encoding cache.");
    }
    cache->remember(prime_profile, opening.set,
                    opening.prime_product,
                    opening.generator_to_prime_product,
                    opening.element_index);
    opening.set_encoding_cache = cache;
}

} // namespace detail

SetupResult setup(const RsaGroupSetupConfig& config) {
    // ZKS uses the common unknown-order-group setup implementation.
    return ::zkfedb::setup(config);
}

CommitmentResult commit(
    const PublicParams& params,
    Set set,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& supplied_hprime_lookup,
    const std::shared_ptr<detail::SetEncodingCache>& set_encoding_cache
) {
    // Canonical order makes mathematically equal sets share one cache key.
    // Every internally generated set is valid; on a miss the public boundary
    // validation below still rejects malformed or duplicate elements.
    std::sort(set.begin(), set.end());
    const auto hprime_lookup = supplied_hprime_lookup
        ? supplied_hprime_lookup
        : std::make_shared<HPrimeLookupTable>();
    BigInt product;
    RsaGroupElement generator_to_product;
    std::shared_ptr<const std::unordered_set<BitString>> element_index;

    const CachedSetEncoding* cached = set_encoding_cache
        ? set_encoding_cache->find(prime_profile, set)
        : nullptr;
    if (cached != nullptr) {
        product = cached->prime_product;
        generator_to_product = cached->generator_to_prime_product;
        element_index = cached->element_index;
    } else {
        element_index = std::make_shared<
            const std::unordered_set<BitString>>(
                validate_and_index_set(set));
        const std::size_t prime_bits = hprime_bits(params, prime_profile);

        // Fig. 5 Commit, step 1: p_i = Hprime(x_i). get_or_compute stores
        // element primes; the set cache additionally reuses P and g^P.
        std::vector<const BigInt*> primes;
        primes.reserve(set.size());
        for (const BitString& element : set) {
            primes.push_back(&hprime_lookup->get_or_compute(
                element, prime_bits, hprime_domain(prime_profile)));
        }
        product = bigint_tree::balanced_product(primes);
        generator_to_product = params.generator.pow(product);
        if (set_encoding_cache) {
            set_encoding_cache->remember(
                prime_profile, set, product,
                generator_to_product, element_index);
        }
    }

    if (params.security_parameter > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "zks::commit: security parameter is too large.");
    }
    const BigInt randomness_bound =
        params.order_bound.lshift(
            static_cast<int>(params.security_parameter));

    // Fig. 5 Commit, step 2: sample nonzero r from [2^lambda * B].
    // Excluding zero avoids the degenerate public commitment C = 1.
    BigInt randomness;
    do {
        randomness = random_bigint_less_than(randomness_bound);
    } while (randomness.is_zero());

    // Fig. 5 Commit, step 3: every commitment still samples a fresh r and
    // computes a fresh C=(g^P)^r, including on a deterministic encoding hit.
    Commitment commitment{
        generator_to_product.pow(randomness),
        prime_profile
    };
    OpenInformation open_information{
        std::move(randomness),
        std::move(product),
        std::move(generator_to_product),
        std::move(set),
        std::move(element_index),
        hprime_lookup,
        set_encoding_cache
    };
    return CommitmentResult{
        std::move(commitment),
        std::move(open_information)
    };
}

namespace detail {

void prewarm_hprime_lookup(
    const PublicParams& params,
    const Set& elements,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup
) {
    const std::size_t prime_bits = hprime_bits(params, prime_profile);
    for (const BitString& element : elements) {
        static_cast<void>(hprime_lookup->get_or_compute(
            element, prime_bits, hprime_domain(prime_profile)));
    }
}

} // namespace detail

bool verify_open_information(
    const Commitment& commitment,
    const OpenInformation& open_information,
    const detail::PreparedBatchQuery& query
) {
    try {
        const RsaGroupElement expected =
            query.base.pow(open_information.randomness);
        return expected.has_same_group(commitment.value) &&
               expected.value() == commitment.value.value();
    } catch (const std::exception&) {
        return false;
    }
}

Proof prove(const PublicParams& params,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const BitString& element,
            Membership membership,
            Transcript& transcript,
            TranscriptContext context) {
    validate_element(element, "query element");
    const bool is_member =
        open_information.element_index->find(element) !=
        open_information.element_index->end();
    if (is_member != (membership == Membership::member)) {
        throw std::invalid_argument(
            "zks::prove: query answer disagrees with the committed set.");
    }
    return prove_batch(
        params, commitment, open_information, Set{element}, membership,
        transcript, context);
}

bool verify(const PublicParams& params,
            const Commitment& commitment,
            const BitString& element,
            Membership membership,
            const Proof& proof,
            Transcript& transcript,
            TranscriptContext context) {
    return verify_batch(
        params, commitment, Set{element}, membership, proof,
        transcript, context);
}

BatchProof prove_batch(const PublicParams& params,
                       const Commitment& commitment,
                       const OpenInformation& open_information,
                       const Set& elements,
                       Membership membership,
                       Transcript& transcript,
                       TranscriptContext context) {
    if (!open_information.hprime_lookup) {
        throw std::invalid_argument(
            "zks::prove_batch: open information has no Hprime lookup table.");
    }

    const detail::PreparedBatchQuery prepared =
        detail::prepare_batch_query(
            params, elements, commitment.prime_profile,
            open_information.hprime_lookup);
    return detail::prove_batch_core(
        params, commitment, open_information, membership,
        prepared.prime_product, prepared.base, transcript, context);
}

namespace detail {

PreparedBatchQuery prepare_batch_query(
    const PublicParams& params,
    const Set& elements,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup
) {
    const auto lookup = hprime_lookup
        ? hprime_lookup
        : std::make_shared<HPrimeLookupTable>();
    BigInt product = query_prime_product(
        elements, hprime_bits(params, prime_profile), prime_profile,
        lookup.get());
    RsaGroupElement base = params.generator.pow(product);
    return PreparedBatchQuery{
        std::move(product), std::move(base), lookup};
}

PreparedComplementaryBatchQueries prepare_complementary_batch_queries(
    const PublicParams& params,
    const Set& zero_elements,
    const Set& one_elements,
    const BigInt& total_prime_product,
    const RsaGroupElement& total_base,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup
) {
    const auto lookup = hprime_lookup
        ? hprime_lookup
        : std::make_shared<HPrimeLookupTable>();
    const std::size_t prime_bits = hprime_bits(params, prime_profile);
    const auto prepare = [&](const Set& elements) {
        BigInt product = query_prime_product(
            elements, prime_bits, prime_profile, lookup.get());
        RsaGroupElement base = params.generator.pow(product);
        return PreparedBatchQuery{
            std::move(product), std::move(base), lookup};
    };

    // Both sets partition the same public output support. Multiply only the
    // smaller side and obtain the complementary product by exact division of
    // the already available total product. Empty/full partitions also reuse
    // the public generator and cached total base without exponentiation.
    if (zero_elements.empty()) {
        return PreparedComplementaryBatchQueries{
            PreparedBatchQuery{BigInt(1U), params.generator, lookup},
            PreparedBatchQuery{total_prime_product, total_base, lookup}};
    }
    if (one_elements.empty()) {
        return PreparedComplementaryBatchQueries{
            PreparedBatchQuery{total_prime_product, total_base, lookup},
            PreparedBatchQuery{BigInt(1U), params.generator, lookup}};
    }
    if (zero_elements.size() <= one_elements.size()) {
        PreparedBatchQuery zero = prepare(zero_elements);
        BigInt one_product = total_prime_product / zero.prime_product;
        RsaGroupElement one_base = params.generator.pow(one_product);
        return PreparedComplementaryBatchQueries{
            std::move(zero),
            PreparedBatchQuery{
                std::move(one_product), std::move(one_base), lookup}};
    }

    PreparedBatchQuery one = prepare(one_elements);
    BigInt zero_product = total_prime_product / one.prime_product;
    RsaGroupElement zero_base = params.generator.pow(zero_product);
    return PreparedComplementaryBatchQueries{
        PreparedBatchQuery{
            std::move(zero_product), std::move(zero_base), lookup},
        std::move(one)};
}

std::vector<PreparedComplementaryBatchQueries>
prepare_complementary_batch_queries(
    const PublicParams& params,
    std::span<const Set> zero_sets,
    std::span<const Set> one_sets,
    const BigInt& total_prime_product,
    const RsaGroupElement& total_base,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup
) {
    if (zero_sets.size() != one_sets.size()) {
        throw std::invalid_argument(
            "zks: complementary query dimensions differ.");
    }
    const auto lookup = hprime_lookup
        ? hprime_lookup
        : std::make_shared<HPrimeLookupTable>();
    const std::size_t prime_bits = hprime_bits(params, prime_profile);

    struct Products {
        BigInt zero;
        BigInt one;
        bool zero_is_identity = false;
        bool one_is_identity = false;
    };
    std::vector<Products> products;
    products.reserve(zero_sets.size());
    for (std::size_t index = 0; index < zero_sets.size(); ++index) {
        if (zero_sets[index].empty()) {
            products.push_back(Products{
                BigInt(1U), total_prime_product, true, false});
            continue;
        }
        if (one_sets[index].empty()) {
            products.push_back(Products{
                total_prime_product, BigInt(1U), false, true});
            continue;
        }
        if (zero_sets[index].size() <= one_sets[index].size()) {
            BigInt zero = query_prime_product(
                zero_sets[index], prime_bits, prime_profile, lookup.get());
            BigInt one = total_prime_product / zero;
            products.push_back(Products{
                std::move(zero), std::move(one), false, false});
        } else {
            BigInt one = query_prime_product(
                one_sets[index], prime_bits, prime_profile, lookup.get());
            BigInt zero = total_prime_product / one;
            products.push_back(Products{
                std::move(zero), std::move(one), false, false});
        }
    }

    std::vector<RsaGroupPowTask> tasks;
    tasks.reserve(2U * products.size());
    for (Products& product : products) {
        if (!product.zero_is_identity && !product.one_is_identity) {
            tasks.push_back(RsaGroupPowTask{
                &params.generator, &product.zero});
            tasks.push_back(RsaGroupPowTask{
                &params.generator, &product.one});
        }
    }
    std::vector<RsaGroupElement> bases = pow_batch(tasks);

    std::vector<PreparedComplementaryBatchQueries> queries;
    queries.reserve(products.size());
    std::size_t base_index = 0U;
    for (Products& product : products) {
        if (product.zero_is_identity) {
            queries.push_back(PreparedComplementaryBatchQueries{
                PreparedBatchQuery{
                    std::move(product.zero), params.generator, lookup},
                PreparedBatchQuery{
                    std::move(product.one), total_base, lookup}});
        } else if (product.one_is_identity) {
            queries.push_back(PreparedComplementaryBatchQueries{
                PreparedBatchQuery{
                    std::move(product.zero), total_base, lookup},
                PreparedBatchQuery{
                    std::move(product.one), params.generator, lookup}});
        } else {
            queries.push_back(PreparedComplementaryBatchQueries{
                PreparedBatchQuery{
                    std::move(product.zero),
                    std::move(bases[base_index++]), lookup},
                PreparedBatchQuery{
                    std::move(product.one),
                    std::move(bases[base_index++]), lookup}});
        }
    }
    return queries;
}

BatchProof prove_batch_core(
    const PublicParams& params,
    const Commitment& commitment,
    const OpenInformation& open_information,
    Membership membership,
    const BigInt& query_product,
    const RsaGroupElement& query_base,
    Transcript& transcript,
    TranscriptContext context
) {
    const RsaGroupElement& g = params.generator;

    if (membership == Membership::member) {
        // Scheme queries are partitioned directly from the committed database,
        // so query_product divides the cached committed product.
        const BigInt witness = open_information.randomness *
            (open_information.prime_product / query_product);
        return dl::prove(params, query_base, commitment.value, witness,
                         transcript, context);
    }

    if (query_product == BigInt(1U)) {
        // The empty batch is a vacuous non-membership statement:
        // g^1 * C^0 = g. Avoid asking OpenSSL for an inverse modulo one.
        return dl_two::prove(params, query_base, commitment.value, g,
                             BigInt(1U), BigInt{},
                             transcript, context);
    }
    const BigInt committed_exponent =
        open_information.randomness * open_information.prime_product;
    const std::optional<BigInt> second_exponent =
        mod_inverse_if_coprime(committed_exponent, query_product);
    if (!second_exponent) {
        throw std::runtime_error(
            "zks::prove_batch: non-membership Bezout relation is absent.");
    }
    const BigInt first_exponent =
        (BigInt(1U) - *second_exponent * committed_exponent) /
        query_product;
    return dl_two::prove(params, query_base, commitment.value, g,
                         first_exponent, *second_exponent,
                         transcript, context);
}

} // namespace detail

bool verify_batch(const PublicParams& params,
                  const Commitment& commitment,
                  const Set& elements,
                  Membership membership,
                  const BatchProof& proof,
                  Transcript& transcript,
                  TranscriptContext context,
                  const std::shared_ptr<HPrimeLookupTable>& hprime_lookup) {
    try {
        const detail::PreparedBatchQuery prepared =
            detail::prepare_batch_query(
                params, elements, commitment.prime_profile, hprime_lookup);
        return detail::verify_batch_core(
            params, commitment, membership, proof,
            prepared.base,
            transcript, context);
    } catch (const std::exception&) {
        return false;
    }
}

namespace detail {

bool verify_batch_core(
    const PublicParams& params,
    const Commitment& commitment,
    Membership membership,
    const BatchProof& proof,
    const RsaGroupElement& query_base,
    Transcript& transcript,
    TranscriptContext context
) {
    try {
        const RsaGroupElement& g = params.generator;
        if (membership == Membership::member) {
            const auto* membership_proof = std::get_if<dl::Proof>(&proof);
            return membership_proof != nullptr &&
                   dl::verify(params, query_base, commitment.value,
                              *membership_proof, transcript, context);
        }
        const auto* non_membership_proof =
            std::get_if<dl_two::Proof>(&proof);
        return non_membership_proof != nullptr &&
               dl_two::verify(params, query_base, commitment.value, g,
                              *non_membership_proof, transcript, context);
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace detail

}
