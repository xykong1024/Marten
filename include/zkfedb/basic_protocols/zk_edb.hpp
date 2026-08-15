#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>

#include "zkfedb/basic_protocols/subprotocols.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb::basic_protocols::zk_edb {

// ZD23, Fig. 13: Protocol ZK-EDB.
using QueryResult = std::optional<std::string>;

enum class QueryAnswer {
    member,
    non_member
};

struct Query {
    std::string key;
    QueryResult value;
};

struct BatchQuery {
    QueryAnswer answer = QueryAnswer::member;
    std::vector<Query> queries;
};

struct Commitment {
    RsaGroupElement support;
    RsaGroupElement values;
};

struct OpenInformation {
    BigInt support_randomness;
    BigInt value_randomness;
    std::vector<BigInt> prime_list;
    Database database;
    // Private prover caches created by Commit. Prove reuses them instead of
    // multiplying all primes and rebuilding the CRT value for every query.
    std::unordered_map<std::string, std::size_t> key_to_prime_index;
    BigInt prime_product;
    BigInt encoded_values;
};

struct CommitmentResult {
    Commitment commitment;
    OpenInformation open_information;
};

// ZD23 Fig. 13 lower bound used by ZK-EDB's Hprime. Exposed so benchmark
// tooling can precompute exactly the same cache entries as Commit.
std::size_t hprime_bits(const PublicParams& params,
                        const DatabaseRecordLengths& lengths);

struct MembershipProof {
    dl::Proof support;
    dl::Proof value;
};

using Proof = std::variant<MembershipProof, dl_two::Proof>;
using BatchProof = Proof;

SetupResult setup(const RsaGroupSetupConfig& config,
                  const DatabaseRecordLengths& lengths);
CommitmentResult commit(const PublicParams& params,
                        const DatabaseRecordLengths& lengths,
                        const Database& database);
Proof prove(const PublicParams& params,
            const DatabaseRecordLengths& lengths,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const std::string& key,
            const QueryResult& value,
            Transcript& transcript,
            TranscriptContext context);
bool verify(const PublicParams& params,
            const DatabaseRecordLengths& lengths,
            const Commitment& commitment,
            const std::string& key,
            const QueryResult& value,
            const Proof& proof,
            Transcript& transcript,
            TranscriptContext context);

// Batch queries must all have the same answer. Member batches carry values;
// non-member batches carry nullopt. Single-query APIs below are wrappers over
// these two functions.
BatchProof prove_batch(
    const PublicParams& params,
    const DatabaseRecordLengths& lengths,
    const Commitment& commitment,
    const OpenInformation& open_information,
    const BatchQuery& query,
    Transcript& transcript,
    TranscriptContext context);
bool verify_batch(
    const PublicParams& params,
    const DatabaseRecordLengths& lengths,
    const Commitment& commitment,
    const BatchQuery& query,
    const BatchProof& proof,
    Transcript& transcript,
    TranscriptContext context);

} // namespace zkfedb::basic_protocols::zk_edb
