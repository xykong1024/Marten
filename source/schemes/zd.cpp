#include "zkfedb/schemes/zd.hpp"

#include <memory>
#include <stdexcept>
#include <utility>

#include "scheme_utils.hpp"

namespace zkfedb::schemes::zd {

namespace {

namespace zks = basic_protocols::zks;
namespace zk_edb = basic_protocols::zk_edb;
namespace set_operations = basic_protocols::set_operations;

} // namespace

SetupResult setup(const RsaGroupSetupConfig& config,
                  const DatabaseRecordLengths& lengths) {
    const ::zkfedb::SetupResult database =
        zk_edb::setup(config, lengths);
    const ::zkfedb::SetupResult set_operations = zks::setup(config);
    return SetupResult{
        PublicParams{database.public_params,
                     set_operations.public_params},
        SetupTrapdoor{database.trapdoor, set_operations.trapdoor}};
}

CommitmentResult commit(const PublicParams& params,
                        const DatabaseRecordLengths& lengths,
                        const Database& database) {
    zk_edb::CommitmentResult database_commitment =
        zk_edb::commit(params.database, lengths, database);
    detail::PreparedDatabase prepared_database =
        detail::prepare_database(
            database, lengths,
            database_commitment.open_information.key_to_prime_index);

    Commitment commitment;
    OpenInformation open_information;
    commitment.key_bit_length = lengths.key_bit_length;
    commitment.value_bit_length = lengths.value_bit_length;
    commitment.input_sets.reserve(2U * prepared_database.bits.one.size());
    open_information.input_sets.reserve(
        2U * prepared_database.bits.one.size());
    const auto hprime_lookup = std::make_shared<HPrimeLookupTable>();

    zks::detail::prewarm_hprime_lookup(
        params.set_operations, prepared_database.keys,
        zks::PrimeProfile::zd23,
        hprime_lookup);
    hprime_lookup->freeze();

    std::vector<zks::CommitmentResult> bit_commitments =
        detail::parallel_collect(2U * prepared_database.bits.one.size(),
            [&](std::size_t flat_index) {
                const std::size_t bit_index = flat_index / 2U;
                zks::Set set = flat_index % 2U == 0U
                    ? std::move(prepared_database.bits.zero[bit_index])
                    : std::move(prepared_database.bits.one[bit_index]);
                return zks::commit(
                    params.set_operations, std::move(set),
                    zks::PrimeProfile::zd23, hprime_lookup);
            });
    for (zks::CommitmentResult& committed : bit_commitments) {
        commitment.input_sets.push_back(std::move(committed.commitment));
        open_information.input_sets.push_back(
            std::move(committed.open_information));
    }
    const auto set_encoding_cache =
        zks::detail::make_set_encoding_cache();
    for (zks::OpenInformation& opening : open_information.input_sets) {
        zks::detail::attach_set_encoding_cache(
            set_encoding_cache, zks::PrimeProfile::zd23, opening);
    }
    commitment.database = std::move(database_commitment.commitment);
    open_information.database =
        std::move(database_commitment.open_information);
    return CommitmentResult{
        std::move(commitment), std::move(open_information)};
}

Proof prove(const PublicParams& params,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const CircuitTransformation& transformed,
            const Database& output_database) {
    const DatabaseRecordLengths lengths{
        commitment.key_bit_length, commitment.value_bit_length};
    const std::size_t record_bits = lengths.record_bit_length();
    if (transformed.set_circuit.input_count != 2U * record_bits ||
        commitment.input_sets.size() != 2U * record_bits ||
        open_information.input_sets.size() != 2U * record_bits) {
        throw std::invalid_argument(
            "ZD.Prove: commitment and circuit dimensions differ.");
    }
    if (open_information.database.prime_list.size() !=
        open_information.database.database.size()) {
        throw std::invalid_argument(
            "ZD.Prove: malformed ZK-EDB open information.");
    }
    const DatabaseKeyIndex output_index =
        validate_database(output_database, lengths);
    const detail::PreparedDatabase prepared_output =
        detail::prepare_database(output_database, lengths, output_index);
    std::vector<set_operations::CommitmentOpeningView> input_sets;
    input_sets.reserve(commitment.input_sets.size());
    for (std::size_t index = 0; index < commitment.input_sets.size(); ++index) {
        input_sets.emplace_back(
            commitment.input_sets[index], open_information.input_sets[index]);
    }
    Transcript transcript("zkfedb/zd/full/v1");

    Proof proof;
    proof.set_operation = set_operations::so::prove(
        params.set_operations, input_sets, transformed.set_circuit,
        transcript);
    const std::uint64_t output_gate_index = static_cast<std::uint64_t>(
        transformed.set_circuit.gates.size());
    zk_edb::BatchQuery database_queries;
    database_queries.answer = zk_edb::QueryAnswer::member;
    database_queries.queries.reserve(output_database.size());
    for (const DatabaseEntry& entry : output_database) {
        database_queries.queries.push_back(
            zk_edb::Query{entry.key, zk_edb::QueryResult{entry.value}});
    }
    proof.database_lookup = zk_edb::prove_batch(
        params.database, lengths, commitment.database,
        open_information.database, database_queries, transcript,
        {output_gate_index, 0U});

    proof.input_bits.reserve(record_bits);
    std::vector<zks::detail::PreparedComplementaryBatchQueries> all_queries =
        zks::detail::prepare_complementary_batch_queries(
            params.set_operations, prepared_output.bits.zero,
            prepared_output.bits.one,
            proof.set_operation.output_open_information.prime_product,
            proof.set_operation.output_open_information
                .generator_to_prime_product,
            zks::PrimeProfile::zd23,
            input_sets.front().open_information.hprime_lookup);
    for (std::size_t index = 0; index < record_bits; ++index) {
        const std::uint64_t gate_index = static_cast<std::uint64_t>(
            transformed.set_circuit.gates.size() + 1U + index);
        // The same zero/one query set is used against both bit commitments.
        // Prepare Q and g^Q once per set instead of repeating the large prime
        // product and RSA exponentiation four times per record bit.
        const zks::detail::PreparedComplementaryBatchQueries& queries =
            all_queries[index];
        proof.input_bits.push_back(InputBitBatchProof{
            zks::detail::prove_batch_core(
                params.set_operations, input_sets[2U * index].commitment,
                input_sets[2U * index].open_information,
                zks::Membership::member,
                queries.zero.prime_product, queries.zero.base,
                transcript, {gate_index, 0U}),
            zks::detail::prove_batch_core(
                params.set_operations, input_sets[2U * index].commitment,
                input_sets[2U * index].open_information,
                zks::Membership::non_member,
                queries.one.prime_product, queries.one.base,
                transcript, {gate_index, 1U}),
            zks::detail::prove_batch_core(
                params.set_operations, input_sets[2U * index + 1U].commitment,
                input_sets[2U * index + 1U].open_information,
                zks::Membership::member,
                queries.one.prime_product, queries.one.base,
                transcript, {gate_index, 2U}),
            zks::detail::prove_batch_core(
                params.set_operations, input_sets[2U * index + 1U].commitment,
                input_sets[2U * index + 1U].open_information,
                zks::Membership::non_member,
                queries.zero.prime_product, queries.zero.base,
                transcript, {gate_index, 3U})});
    }
    return proof;
}

bool verify(const PublicParams& params,
            const Commitment& commitment,
            const CircuitTransformation& transformed,
            const Database& output_database,
            const Proof& proof) {
    try {
        const DatabaseRecordLengths lengths{
            commitment.key_bit_length, commitment.value_bit_length};
        const std::size_t record_bits = lengths.record_bit_length();
        const DatabaseKeyIndex output_index =
            validate_database(output_database, lengths);
        if (proof.input_bits.size() != record_bits ||
            commitment.input_sets.size() != 2U * record_bits) {
            return false;
        }
        if (transformed.set_circuit.input_count != 2U * record_bits) {
            return false;
        }
        const detail::PreparedDatabase prepared_output =
            detail::prepare_database(
                output_database, lengths, output_index);
        Transcript transcript("zkfedb/zd/full/v1");
        const auto output_query = set_operations::so::verify(
                params.set_operations, commitment.input_sets,
                transformed.set_circuit, prepared_output.keys,
                *prepared_output.key_index,
                proof.set_operation, transcript);
        if (!output_query) {
            return false;
        }

        const std::uint64_t output_gate_index = static_cast<std::uint64_t>(
            transformed.set_circuit.gates.size());
        zk_edb::BatchQuery database_queries;
        database_queries.answer = zk_edb::QueryAnswer::member;
        database_queries.queries.reserve(output_database.size());
        for (const DatabaseEntry& entry : output_database) {
            database_queries.queries.push_back(
                zk_edb::Query{entry.key,
                              zk_edb::QueryResult{entry.value}});
        }
        if (!zk_edb::verify_batch(
                params.database, lengths, commitment.database,
                database_queries, proof.database_lookup, transcript,
                {output_gate_index, 0U})) {
            return false;
        }

        const auto verification_hprime_lookup =
            output_query->hprime_lookup;
        std::vector<zks::detail::PreparedComplementaryBatchQueries>
            all_queries = zks::detail::prepare_complementary_batch_queries(
                params.set_operations, prepared_output.bits.zero,
                prepared_output.bits.one,
                output_query->prime_product, output_query->base,
                zks::PrimeProfile::zd23,
                verification_hprime_lookup);
        for (std::size_t index = 0; index < record_bits; ++index) {
            const InputBitBatchProof& bit_proof = proof.input_bits[index];
            const std::uint64_t gate_index = static_cast<std::uint64_t>(
                transformed.set_circuit.gates.size() + 1U + index);
            // These values are independently derived here from the public
            // output keys. Nothing transformed by the prover is accepted.
            const zks::detail::PreparedComplementaryBatchQueries& queries =
                all_queries[index];
            if (!zks::detail::verify_batch_core(
                    params.set_operations,
                    commitment.input_sets[2U * index],
                    zks::Membership::member,
                    bit_proof.zero_members,
                    queries.zero.base, transcript,
                    {gate_index, 0U}) ||
                !zks::detail::verify_batch_core(
                    params.set_operations,
                    commitment.input_sets[2U * index],
                    zks::Membership::non_member,
                    bit_proof.zero_non_members,
                    queries.one.base, transcript,
                    {gate_index, 1U}) ||
                !zks::detail::verify_batch_core(
                    params.set_operations,
                    commitment.input_sets[2U * index + 1U],
                    zks::Membership::member,
                    bit_proof.one_members,
                    queries.one.base, transcript,
                    {gate_index, 2U}) ||
                !zks::detail::verify_batch_core(
                    params.set_operations,
                    commitment.input_sets[2U * index + 1U],
                    zks::Membership::non_member,
                    bit_proof.one_non_members,
                    queries.zero.base, transcript,
                    {gate_index, 3U})) {
                return false;
            }
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace zkfedb::schemes::zd
