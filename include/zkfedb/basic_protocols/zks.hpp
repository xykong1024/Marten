#pragma once

#include <memory>
#include <string>
#include <unordered_set>
#include <variant>
#include <vector>

#include "zkfedb/basic_protocols/subprotocols.hpp"

namespace zkfedb::basic_protocols::zks {

// Each ZKS element is represented as a nonempty string of '0' and '1'.
using BitString = std::string;
using Set = std::vector<BitString>;

// ZD23 uses Hprime(x)>2^(8 lambda)B^3. The current Marten analysis uses
// Hprime(x)>2^(5 lambda+1)B^3 for its sWI ZKS-SO scheme.
enum class PrimeProfile {
    zd23,
    marten,
};

namespace detail {
class SetEncodingCache;
}

std::size_t hprime_bits(const PublicParams& params,
                        PrimeProfile prime_profile);

// The public answer S(x): either x is a member or it is not a member.
enum class Membership {
    non_member,
    member,
};

// Public set commitment C = g^(r * product(Hprime(x_i))).
struct Commitment {
    RsaGroupElement value;
    PrimeProfile prime_profile = PrimeProfile::zd23;
};

// Private opening information tau.  Hprime outputs are kept in one shared
// prover lookup table, rather than copied into every ZKS opening.
struct OpenInformation {
    // The hiding factor r sampled from [2^lambda * B].
    BigInt randomness;
    // Cached P = product_i Hprime(set[i]).
    BigInt prime_product;
    // Cached g^P. Set-operation provers reuse it instead of exponentiating g
    // by the same large hidden product in every pseudo-DDH proof.
    RsaGroupElement generator_to_prime_product;
    // The committed set. This is private prover state, not public proof data.
    Set set;
    // Commit builds this index once. Repeated membership and non-membership
    // proofs no longer rebuild an index of the whole committed set.
    std::shared_ptr<const std::unordered_set<BitString>> element_index;
    // Entire Hprime lookup table owned by the prover's top-level commitment.
    std::shared_ptr<HPrimeLookupTable> hprime_lookup;
    // Query-local cache of deterministic whole-set encodings. It is attached
    // only after the parallel top-level Commit phase; Prove is sequential, so
    // cache hits need no global lock. Commitment and proof randomness are
    // deliberately not cached.
    std::shared_ptr<detail::SetEncodingCache> set_encoding_cache;
};

// Commit returns the public commitment together with its private opening data.
struct CommitmentResult {
    Commitment commitment;
    OpenInformation open_information;
};

// Membership uses NIZKDL; non-membership uses NIZK2DL.
using Proof = std::variant<dl::Proof, dl_two::Proof>;
using BatchProof = Proof;

namespace detail {

// Creates an empty prover-private cache and seeds it with an already committed
// opening. Top-level schemes call these only after their parallel Commit phase,
// before entering the sequential proof hot path.
std::shared_ptr<SetEncodingCache> make_set_encoding_cache();
void attach_set_encoding_cache(
    const std::shared_ptr<SetEncodingCache>& cache,
    PrimeProfile prime_profile,
    OpenInformation& opening);

// Opaque, locally derived query arithmetic. A verifier constructs this from
// the public element strings itself; it is never deserialized from a proof.
struct PreparedBatchQuery {
    BigInt prime_product;
    RsaGroupElement base;
    std::shared_ptr<HPrimeLookupTable> hprime_lookup;
};

// The zero-set and one-set of one output bit partition the same output keys.
// Multiply the smaller side, derive the other product from the total, and
// share one HPrime lookup table.
struct PreparedComplementaryBatchQueries {
    PreparedBatchQuery zero;
    PreparedBatchQuery one;
};

void prewarm_hprime_lookup(
    const PublicParams& params,
    const Set& elements,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup);

PreparedBatchQuery prepare_batch_query(
    const PublicParams& params,
    const Set& elements,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup = {});

PreparedComplementaryBatchQueries prepare_complementary_batch_queries(
    const PublicParams& params,
    const Set& zero_elements,
    const Set& one_elements,
    const BigInt& total_prime_product,
    const RsaGroupElement& total_base,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup = {});

std::vector<PreparedComplementaryBatchQueries>
prepare_complementary_batch_queries(
    const PublicParams& params,
    std::span<const Set> zero_sets,
    std::span<const Set> one_sets,
    const BigInt& total_prime_product,
    const RsaGroupElement& total_base,
    PrimeProfile prime_profile,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup = {});

BatchProof prove_batch_core(
    const PublicParams& params,
    const Commitment& commitment,
    const OpenInformation& open_information,
    Membership membership,
    const BigInt& query_prime_product,
    const RsaGroupElement& query_base,
    Transcript& transcript,
    TranscriptContext context);

bool verify_batch_core(
    const PublicParams& params,
    const Commitment& commitment,
    Membership membership,
    const BatchProof& proof,
    const RsaGroupElement& query_base,
    Transcript& transcript,
    TranscriptContext context);

} // namespace detail

// Setup selects the unknown-order group, generator g, order bound B,
// Hprime and lambda.
SetupResult setup(const RsaGroupSetupConfig& config);

// Commit hashes all set elements to primes and computes C = g^(r * P).
CommitmentResult commit(
    const PublicParams& params, Set set,
    PrimeProfile prime_profile = PrimeProfile::zd23,
    const std::shared_ptr<HPrimeLookupTable>& hprime_lookup = {},
    const std::shared_ptr<detail::SetEncodingCache>&
        set_encoding_cache = {});

// Checks that tau opens commitment without revealing tau to a verifier.
// This helper is used internally by the set-operation protocols.
bool verify_open_information(const Commitment& commitment,
                             const OpenInformation& open_information,
                             const detail::PreparedBatchQuery& query);

// Produces either a membership or non-membership proof for element.
Proof prove(const PublicParams& params,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const BitString& element,
            Membership membership,
            Transcript& transcript,
            TranscriptContext context);

// Verifies only public inputs and the selected proof alternative.
bool verify(const PublicParams& params,
            const Commitment& commitment,
            const BitString& element,
            Membership membership,
            const Proof& proof,
            Transcript& transcript,
            TranscriptContext context);

// ZD23 Remark 1 and Marten Figs. 8-9 batch a collection of equal-answer
// queries by multiplying their hash primes into one DL statement.
BatchProof prove_batch(const PublicParams& params,
                       const Commitment& commitment,
                       const OpenInformation& open_information,
                       const Set& elements,
                       Membership membership,
                       Transcript& transcript,
                       TranscriptContext context);
bool verify_batch(const PublicParams& params,
                  const Commitment& commitment,
                  const Set& elements,
                  Membership membership,
                  const BatchProof& proof,
                  Transcript& transcript,
                  TranscriptContext context,
                  const std::shared_ptr<HPrimeLookupTable>& hprime_lookup = {});

} // namespace zkfedb::basic_protocols::zks
