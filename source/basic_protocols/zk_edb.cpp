#include "zkfedb/basic_protocols/zk_edb.hpp"

#include <climits>
#include <future>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "bigint_tree.hpp"
#include "zkfedb/transcript.hpp"

namespace zkfedb::basic_protocols::zk_edb {

std::size_t hprime_bits(const PublicParams& params,
                        const DatabaseRecordLengths& lengths) {
    if (params.security_parameter > static_cast<std::size_t>(INT_MAX) ||
        lengths.value_bit_length >
            static_cast<std::size_t>(INT_MAX) -
                params.security_parameter) {
        throw std::invalid_argument(
            "zk_edb: security parameter and value length are too large.");
    }

    // ZD23 Fig. 13: Hprime(x) > 2^(lambda + ell) * B, where ell is the
    // value bit length. ZKS set-operation commitments use their separate
    // Fig. 5 bound, 2^(8 lambda) * B^3.
    const std::size_t exponent =
        params.security_parameter + lengths.value_bit_length;
    BigInt lower_bound = params.order_bound.lshift(
        static_cast<int>(exponent));
    return lower_bound.get_bit_length() + 1U;
}

namespace {

BigInt binary_to_big_int(const std::string& bits) {
    BigInt value;
    for (char bit : bits) {
        value *= BigInt(2U);
        if (bit == '1') {
            value += BigInt(1U);
        }
    }
    return value;
}

struct CrtEncoding {
    BigInt product;
    BigInt value;
};

CrtEncoding encode_values(
    const Database& database,
    std::vector<const BigInt*> prime_list
) {
    bigint_tree::ProductTree product_tree(std::move(prime_list));
    std::vector<BigInt> values;
    values.reserve(database.size());
    for (const DatabaseEntry& entry : database) {
        values.push_back(binary_to_big_int(entry.value));
    }
    BigInt value = product_tree.reconstruct(values);
    return CrtEncoding{
        product_tree.take_product(),
        std::move(value)
    };
}

} // namespace

SetupResult setup(const RsaGroupSetupConfig& config,
                  const DatabaseRecordLengths& lengths) {
    static_cast<void>(lengths.record_bit_length());
    SetupResult result = ::zkfedb::setup(config);
    static_cast<void>(hprime_bits(result.public_params, lengths));
    return result;
}

CommitmentResult commit(const PublicParams& params,
                        const DatabaseRecordLengths& lengths,
                        const Database& database) {
    DatabaseKeyIndex key_to_prime_index =
        validate_database(database, lengths);
    const std::size_t prime_bits = hprime_bits(params, lengths);

    std::vector<BigInt> prime_list;
    prime_list.reserve(database.size());
    for (std::size_t index = 0U; index < database.size(); ++index) {
        const DatabaseEntry& entry = database[index];
        BigInt prime = zkfedb::hash_to_prime(
            entry.key, prime_bits, "zk-edb/zd23/v1");
        prime_list.push_back(std::move(prime));
    }

    std::vector<const BigInt*> prime_refs;
    prime_refs.reserve(prime_list.size());
    for (const BigInt& prime : prime_list) {
        prime_refs.push_back(&prime);
    }
    CrtEncoding encoding = encode_values(database, std::move(prime_refs));
    if (params.security_parameter > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "zk_edb: security parameter is too large.");
    }
    const BigInt randomness_bound = params.order_bound.lshift(
        static_cast<int>(params.security_parameter));
    const auto sample_nonzero = [&randomness_bound]() {
        BigInt result;
        do {
            result = random_bigint_less_than(randomness_bound);
        } while (result.is_zero());
        return result;
    };
    BigInt support_randomness = sample_nonzero();
    BigInt value_randomness = sample_nonzero();

    const BigInt support_exponent =
        support_randomness * encoding.product;
    const BigInt value_exponent =
        encoding.value + value_randomness * encoding.product;
    auto support_future = std::async(
        std::launch::async, [&params, &support_exponent]() {
            return params.generator.pow(support_exponent);
        });
    RsaGroupElement values = params.generator.pow(value_exponent);
    RsaGroupElement support = support_future.get();
    Commitment commitment{
        std::move(support), std::move(values)};
    OpenInformation open_information{
        std::move(support_randomness),
        std::move(value_randomness),
        std::move(prime_list),
        database,
        std::move(key_to_prime_index),
        std::move(encoding.product),
        std::move(encoding.value)
    };
    return CommitmentResult{
        std::move(commitment),
        std::move(open_information)
    };
}

BatchProof prove_batch(
    const PublicParams& params,
    const DatabaseRecordLengths& lengths,
    const Commitment& commitment,
    const OpenInformation& open_information,
    const BatchQuery& batch,
    Transcript& transcript,
    TranscriptContext context) {
    // Member queries use Commit's saved primes and do not need even the
    // Hprime-bound calculation. Non-member queries still derive fresh keys.
    const std::size_t prime_bits = batch.answer == QueryAnswer::non_member
        ? hprime_bits(params, lengths)
        : 0U;
    std::vector<BigInt> owned_query_primes;
    owned_query_primes.reserve(batch.queries.size());
    std::vector<const BigInt*> query_primes;
    query_primes.reserve(batch.queries.size());
    std::unordered_set<std::string> seen_keys;
    seen_keys.reserve(batch.queries.size());
    for (const Query& query : batch.queries) {
        if (query.key.size() != lengths.key_bit_length ||
            !zkfedb::is_bit_string(query.key)) {
            throw std::invalid_argument(
                "zk_edb::prove_batch: malformed query key.");
        }
        if (!seen_keys.insert(query.key).second) {
            throw std::invalid_argument(
                "zk_edb::prove_batch: duplicate query key.");
        }

        const bool expects_member =
            batch.answer == QueryAnswer::member;
        if (query.value.has_value() != expects_member) {
            throw std::invalid_argument(
                "zk_edb::prove_batch: mixed or malformed query answers.");
        }
        const auto indexed_entry =
            open_information.key_to_prime_index.find(query.key);
        const bool key_is_present =
            indexed_entry != open_information.key_to_prime_index.end();
        std::size_t prime_index = 0U;
        const DatabaseEntry* entry = nullptr;
        if (key_is_present) {
            prime_index = indexed_entry->second;
            entry = &open_information.database[prime_index];
        }
        if (expects_member) {
            if (query.value->size() != lengths.value_bit_length ||
                !zkfedb::is_bit_string(*query.value) ||
                entry == nullptr || entry->value != *query.value) {
                throw std::invalid_argument(
                    "zk_edb::prove_batch: member query does not match the database.");
            }
        } else if (entry != nullptr) {
            throw std::invalid_argument(
                "zk_edb::prove_batch: non-member query exists in the database.");
        }

        // Member keys reuse the exact prime saved by Commit. Only a key that
        // is absent from the committed database needs an Hprime lookup.
        if (expects_member) {
            query_primes.push_back(
                &open_information.prime_list[prime_index]);
        } else {
            owned_query_primes.push_back(zkfedb::hash_to_prime(
                query.key, prime_bits, "zk-edb/zd23/v1"));
            query_primes.push_back(&owned_query_primes.back());
        }
    }

    const BigInt& product = open_information.prime_product;
    BigInt query_product;
    BigInt query_value;
    if (batch.answer == QueryAnswer::member) {
        query_product = bigint_tree::balanced_product(query_primes);
        // The query primes form a subset of Commit's prime product. The
        // complete CRT encoding already has every requested residue, so its
        // canonical reduction modulo the subset product is exactly the
        // subset CRT encoding; rebuilding a second CRT tree is unnecessary.
        query_value = open_information.encoded_values % query_product;
    } else {
        query_product = bigint_tree::balanced_product(query_primes);
    }
    const RsaGroupElement query_base =
        params.generator.pow(query_product);
    if (batch.answer == QueryAnswer::member) {
        const BigInt& encoded = open_information.encoded_values;
        const BigInt value_exponent =
            encoded + open_information.value_randomness * product;
        // The member values and keys were matched against Commit's private
        // database above. Divisibility and CRT consistency therefore follow
        // from the cached Commit outputs and need not be recomputed here.
        const RsaGroupElement adjusted_values = commitment.values.mul(
            params.generator.pow(query_value).inv());
        return MembershipProof{
            dl::prove(
                params, query_base, commitment.support,
                open_information.support_randomness *
                    (product / query_product),
                transcript, context),
            dl::prove(
                params, query_base, adjusted_values,
                (value_exponent - query_value) / query_product,
                transcript,
                {context.gate_index, context.subprotocol_index + 1U})
        };
    }

    if (query_product == BigInt(1U)) {
        return dl_two::prove(
            params, params.generator, commitment.support,
            params.generator, BigInt(1U), BigInt{}, transcript, context);
    }
    const BigInt committed_exponent =
        open_information.support_randomness * product;
    const std::optional<BigInt> second_exponent =
        mod_inverse_if_coprime(committed_exponent, query_product);
    if (!second_exponent) {
        // This also detects a hash-prime collision with the committed set;
        // a separate linear scan of every committed prime is unnecessary.
        throw std::runtime_error(
            "zk_edb::prove_batch: non-membership Bezout coefficients do not exist.");
    }
    const BigInt first_exponent =
        (BigInt(1U) - *second_exponent * committed_exponent) /
        query_product;
    return dl_two::prove(
        params, query_base, commitment.support, params.generator,
        first_exponent, *second_exponent, transcript, context);
}

bool verify_batch(
    const PublicParams& params,
    const DatabaseRecordLengths& lengths,
    const Commitment& commitment,
    const BatchQuery& batch,
    const BatchProof& proof,
    Transcript& transcript,
    TranscriptContext context) {
    try {
        const std::size_t prime_bits = hprime_bits(params, lengths);
        std::vector<BigInt> query_prime_values;
        query_prime_values.reserve(batch.queries.size());
        std::vector<const BigInt*> query_primes;
        query_primes.reserve(batch.queries.size());
        Database member_queries;
        member_queries.reserve(batch.queries.size());
        std::unordered_set<std::string> seen_keys;
        seen_keys.reserve(batch.queries.size());
        for (const Query& query : batch.queries) {
            if (query.key.size() != lengths.key_bit_length ||
                !zkfedb::is_bit_string(query.key) ||
                !seen_keys.insert(query.key).second) {
                return false;
            }
            const bool expects_member =
                batch.answer == QueryAnswer::member;
            if (query.value.has_value() != expects_member) {
                return false;
            }
            if (expects_member) {
                if (query.value->size() != lengths.value_bit_length ||
                    !zkfedb::is_bit_string(*query.value)) {
                    return false;
                }
                member_queries.push_back({query.key, *query.value});
            }
            query_prime_values.push_back(zkfedb::hash_to_prime(
                query.key, prime_bits, "zk-edb/zd23/v1"));
            query_primes.push_back(&query_prime_values.back());
        }
        BigInt query_product;
        BigInt query_value;
        if (batch.answer == QueryAnswer::member) {
            CrtEncoding query_encoding = encode_values(
                member_queries, std::move(query_primes));
            query_product = std::move(query_encoding.product);
            query_value = std::move(query_encoding.value);
        } else {
            query_product = bigint_tree::balanced_product(query_primes);
        }
        const RsaGroupElement query_base =
            params.generator.pow(query_product);
        if (batch.answer == QueryAnswer::member) {
            const auto* member_proof =
                std::get_if<MembershipProof>(&proof);
            if (member_proof == nullptr) {
                return false;
            }
            const RsaGroupElement adjusted_values = commitment.values.mul(
                params.generator.pow(query_value).inv());
            return dl::verify(
                       params, query_base, commitment.support,
                       member_proof->support, transcript, context) &&
                   dl::verify(
                       params, query_base, adjusted_values,
                       member_proof->value, transcript,
                       {context.gate_index,
                        context.subprotocol_index + 1U});
        }
        const auto* non_member_proof =
            std::get_if<dl_two::Proof>(&proof);
        return non_member_proof != nullptr &&
               dl_two::verify(
                   params, query_base, commitment.support,
                   params.generator, *non_member_proof,
                   transcript, context);
    } catch (const std::exception&) {
        return false;
    }
}

Proof prove(const PublicParams& params,
            const DatabaseRecordLengths& lengths,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const std::string& key,
            const QueryResult& value,
            Transcript& transcript,
            TranscriptContext context) {
    return prove_batch(
        params, lengths, commitment, open_information,
        BatchQuery{
            value.has_value() ? QueryAnswer::member
                              : QueryAnswer::non_member,
            std::vector<Query>{{key, value}}},
        transcript, context);
}

bool verify(const PublicParams& params,
            const DatabaseRecordLengths& lengths,
            const Commitment& commitment,
            const std::string& key,
            const QueryResult& value,
            const Proof& proof,
            Transcript& transcript,
            TranscriptContext context) {
    return verify_batch(
        params, lengths, commitment,
        BatchQuery{
            value.has_value() ? QueryAnswer::member
                              : QueryAnswer::non_member,
            std::vector<Query>{{key, value}}},
        proof, transcript, context);
}

}
