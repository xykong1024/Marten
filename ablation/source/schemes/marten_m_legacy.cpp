#include "zkfedb/schemes/marten_m_legacy.hpp"

#include <memory>
#include <stdexcept>
#include <utility>

#include "scheme_utils.hpp"

namespace zkfedb::schemes::marten_m_legacy {

namespace {

namespace zks = basic_protocols::zks;
namespace set_operations = basic_protocols::set_operations;
namespace legacy_so = basic_protocols::set_operations::so;

std::vector<set_operations::CommitmentOpeningView> committed_inputs(
    const Commitment& commitment,
    const OpenInformation& open_information) {
    std::vector<set_operations::CommitmentOpeningView> inputs;
    inputs.reserve(commitment.input_one_sets.size());
    for (std::size_t index = 0;
         index < commitment.input_one_sets.size(); ++index) {
        inputs.emplace_back(commitment.input_one_sets[index],
                            open_information.input_one_sets[index]);
    }
    return inputs;
}

} // namespace

SetupResult setup(const RsaGroupSetupConfig& config) {
    return zks::setup(config);
}

CommitmentResult commit(const PublicParams& params,
                        const DatabaseRecordLengths& lengths,
                        const Database& database) {
    const DatabaseKeyIndex database_index =
        validate_database(database, lengths);
    detail::PreparedDatabase prepared_database =
        detail::prepare_database(database, lengths, database_index);

    Commitment commitment;
    OpenInformation open_information;
    commitment.key_bit_length = lengths.key_bit_length;
    commitment.value_bit_length = lengths.value_bit_length;
    commitment.input_one_sets.reserve(prepared_database.bits.one.size());
    open_information.input_one_sets.reserve(
        prepared_database.bits.one.size());
    const auto hprime_lookup = std::make_shared<HPrimeLookupTable>();

    // Populate and freeze the shared table before the independent bit-set
    // commitments start. Commit remains parallel; Prove remains sequential.
    zks::detail::prewarm_hprime_lookup(
        params, prepared_database.keys,
        zks::PrimeProfile::zd23, hprime_lookup);
    hprime_lookup->freeze();

    std::vector<zks::CommitmentResult> all_commitments =
        detail::parallel_collect(
            prepared_database.bits.one.size(),
            [&](std::size_t index) {
            return zks::commit(
                params,
                std::move(prepared_database.bits.one[index]),
                zks::PrimeProfile::zd23, hprime_lookup);
        });
    for (std::size_t index = 0U;
         index < all_commitments.size(); ++index) {
        zks::CommitmentResult& committed = all_commitments[index];
        commitment.input_one_sets.push_back(
            std::move(committed.commitment));
        open_information.input_one_sets.push_back(
            std::move(committed.open_information));
    }
    const auto set_encoding_cache =
        zks::detail::make_set_encoding_cache();
    for (zks::OpenInformation& opening :
         open_information.input_one_sets) {
        zks::detail::attach_set_encoding_cache(
            set_encoding_cache, zks::PrimeProfile::zd23, opening);
    }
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
    if (transformed.set_circuit.input_count != record_bits ||
        commitment.input_one_sets.size() != record_bits ||
        open_information.input_one_sets.size() != record_bits) {
        throw std::invalid_argument(
            "Marten-M.Prove: commitment and circuit dimensions differ.");
    }
    const DatabaseKeyIndex output_index =
        validate_database(output_database, lengths);
    const detail::PreparedDatabase prepared_output =
        detail::prepare_database(output_database, lengths, output_index);
    const std::vector<set_operations::CommitmentOpeningView> inputs =
        committed_inputs(commitment, open_information);
    Transcript transcript("zkfedb/ablation-b/marten-m/zd23-so/v1");

    Proof proof;
    proof.set_operation = legacy_so::prove(
        params, inputs, transformed.set_circuit, transcript);
    // Reuse the deterministic output encoding, as in the optimized driver.
    // The original SO proof transmits only the final opening randomness.
    const zks::OpenInformation& output_opening =
        proof.set_operation.output_open_information;
    const zks::detail::PreparedBatchQuery output_query{
        output_opening.prime_product,
        output_opening.generator_to_prime_product,
        output_opening.hprime_lookup};

    proof.input_bits.reserve(record_bits);
    std::vector<zks::detail::PreparedComplementaryBatchQueries> all_queries =
        zks::detail::prepare_complementary_batch_queries(
            params, prepared_output.bits.zero, prepared_output.bits.one,
            output_query.prime_product,
            output_query.base,
            zks::PrimeProfile::zd23,
            inputs.front().open_information.hprime_lookup);

    // Each bit position uses one batched membership
    // proof for B_i^1 and one batched non-membership proof for B_i^0.
    for (std::size_t index = 0; index < record_bits; ++index) {
        zks::detail::PreparedComplementaryBatchQueries& queries =
            all_queries[index];
        const std::uint64_t gate_index = static_cast<std::uint64_t>(
            transformed.set_circuit.gates.size() + 1U + index);
        proof.input_bits.push_back(InputBatchProof{
            zks::detail::prove_batch_core(
                params, inputs[index].commitment,
                inputs[index].open_information,
                zks::Membership::member,
                queries.one.prime_product, queries.one.base,
                transcript, {gate_index, 0U}),
            zks::detail::prove_batch_core(
                params, inputs[index].commitment,
                inputs[index].open_information,
                zks::Membership::non_member,
                queries.zero.prime_product, queries.zero.base,
                transcript, {gate_index, 1U})});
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
        if (commitment.input_one_sets.size() != record_bits ||
            proof.input_bits.size() != record_bits) {
            return false;
        }
        if (transformed.set_circuit.input_count != record_bits) {
            return false;
        }
        const detail::PreparedDatabase prepared_output =
            detail::prepare_database(
                output_database, lengths, output_index);
        Transcript transcript("zkfedb/ablation-b/marten-m/zd23-so/v1");

        const auto output_query = legacy_so::verify(
            params, commitment.input_one_sets,
            transformed.set_circuit,
            prepared_output.keys, *prepared_output.key_index,
            proof.set_operation, transcript);
        if (!output_query) {
            return false;
        }

        std::vector<zks::detail::PreparedComplementaryBatchQueries>
            all_queries = zks::detail::prepare_complementary_batch_queries(
                params, prepared_output.bits.zero,
                prepared_output.bits.one,
                output_query->prime_product, output_query->base,
                zks::PrimeProfile::zd23,
                output_query->hprime_lookup);
        for (std::size_t index = 0; index < record_bits; ++index) {
            const zks::detail::PreparedComplementaryBatchQueries& queries =
                all_queries[index];
            const std::uint64_t gate_index = static_cast<std::uint64_t>(
                transformed.set_circuit.gates.size() + 1U + index);
            if (!zks::detail::verify_batch_core(
                params, commitment.input_one_sets[index],
                zks::Membership::member,
                proof.input_bits[index].members,
                queries.one.base, transcript, {gate_index, 0U}) ||
                !zks::detail::verify_batch_core(
                params, commitment.input_one_sets[index],
                zks::Membership::non_member,
                proof.input_bits[index].non_members,
                queries.zero.base, transcript, {gate_index, 1U})) {
                return false;
            }
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace zkfedb::schemes::marten_m_legacy
