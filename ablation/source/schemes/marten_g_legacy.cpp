#include "zkfedb/schemes/marten_g_legacy.hpp"

#include <memory>
#include <stdexcept>
#include <utility>

#include "scheme_utils.hpp"

namespace zkfedb::schemes::marten_g_legacy {

namespace zks = basic_protocols::zks;
namespace set_operations = basic_protocols::set_operations;
namespace legacy_so = basic_protocols::set_operations::so;

namespace {
// Trans-G retains S_D minus S_a^1 semantics. B proves this with the original
// ordinary difference proof; only C uses the dedicated partition proof.
legacy_so::Circuit legacy_circuit(const legacy_so::Circuit& transformed) {
    legacy_so::Circuit result = transformed;
    for (auto& gate : result.gates) {
        if (gate.type == legacy_so::GateType::partition)
            gate.type = legacy_so::GateType::difference;
    }
    return result;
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
    const std::size_t record_bits = lengths.record_bit_length();
    detail::PreparedDatabase prepared_database =
        detail::prepare_database(database, lengths, database_index);

    Commitment commitment;
    OpenInformation open_information;
    commitment.key_bit_length = lengths.key_bit_length;
    commitment.value_bit_length = lengths.value_bit_length;
    commitment.input_one_sets.reserve(record_bits);
    open_information.input_one_sets.reserve(record_bits);
    const auto hprime_lookup = std::make_shared<HPrimeLookupTable>();
    zks::detail::prewarm_hprime_lookup(
        params, prepared_database.keys,
        zks::PrimeProfile::zd23, hprime_lookup);
    hprime_lookup->freeze();

    std::vector<zks::CommitmentResult> all_commitments =
        detail::parallel_collect(
            prepared_database.bits.one.size() + 1U,
            [&](std::size_t index) {
            if (index == 0U) {
                return zks::commit(
                    params, std::move(prepared_database.keys),
                    zks::PrimeProfile::zd23, hprime_lookup);
            }
            return zks::commit(
                params,
                std::move(prepared_database.bits.one[index - 1U]),
                zks::PrimeProfile::zd23, hprime_lookup);
        });
    commitment.database_key_set =
        std::move(all_commitments.front().commitment);
    open_information.database_key_set =
        std::move(all_commitments.front().open_information);
    for (std::size_t index = 1U;
         index < all_commitments.size(); ++index) {
        zks::CommitmentResult& committed = all_commitments[index];
        commitment.input_one_sets.push_back(
            std::move(committed.commitment));
        open_information.input_one_sets.push_back(
            std::move(committed.open_information));
    }
    const auto set_encoding_cache =
        zks::detail::make_set_encoding_cache();
    zks::detail::attach_set_encoding_cache(
        set_encoding_cache, zks::PrimeProfile::zd23,
        open_information.database_key_set);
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
    if (transformed.set_circuit.input_count != record_bits + 1U ||
        commitment.input_one_sets.size() != record_bits ||
        open_information.input_one_sets.size() != record_bits) {
        throw std::invalid_argument(
            "Marten-G.Prove: commitment and circuit dimensions differ.");
    }
    const DatabaseKeyIndex output_index =
        validate_database(output_database, lengths);
    const detail::PreparedDatabase prepared_output =
        detail::prepare_database(output_database, lengths, output_index);

    std::vector<set_operations::CommitmentOpeningView> inputs;
    inputs.reserve(record_bits + 1U);
    for (std::size_t index = 0; index < record_bits; ++index) {
        inputs.emplace_back(commitment.input_one_sets[index],
                            open_information.input_one_sets[index]);
    }
    // Trans-G orders its inputs as S_1^1,...,S_L^1,S_D.
    inputs.emplace_back(commitment.database_key_set,
                        open_information.database_key_set);
    Transcript transcript("zkfedb/ablation-b/marten-g/zd23-so/v1");

    Proof proof;
    proof.set_operation = legacy_so::prove(
        params, inputs, legacy_circuit(transformed.set_circuit), transcript);
    // Reuse the deterministic output encoding, as in the optimized driver.
    // The original SO proof transmits only the final opening randomness.
    const zks::OpenInformation& output_opening =
        proof.set_operation.output_open_information;
    const zks::detail::PreparedBatchQuery output_query{
        output_opening.prime_product,
        output_opening.generator_to_prime_product,
        output_opening.hprime_lookup};

    // every returned key must belong to S_D.
    proof.output_keys_in_database = zks::detail::prove_batch_core(
        params, commitment.database_key_set,
        open_information.database_key_set,
        zks::Membership::member,
        output_query.prime_product,
        output_query.base,
        transcript,
        {static_cast<std::uint64_t>(
             transformed.set_circuit.gates.size() + 1U),
         0U});

    // bind all returned values to their bit patterns.
    proof.input_bits.reserve(record_bits);
    std::vector<zks::detail::PreparedComplementaryBatchQueries> all_queries =
        zks::detail::prepare_complementary_batch_queries(
            params, prepared_output.bits.zero, prepared_output.bits.one,
            output_query.prime_product,
            output_query.base,
            zks::PrimeProfile::zd23,
            inputs.front().open_information.hprime_lookup);
    for (std::size_t index = 0; index < record_bits; ++index) {
        const zks::detail::PreparedComplementaryBatchQueries& queries =
            all_queries[index];
        const std::uint64_t gate_index = static_cast<std::uint64_t>(
            transformed.set_circuit.gates.size() + 2U + index);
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

        if (transformed.set_circuit.input_count != record_bits + 1U) {
            return false;
        }
        const detail::PreparedDatabase prepared_output =
            detail::prepare_database(
                output_database, lengths, output_index);

        std::vector<zks::Commitment> public_inputs =
            commitment.input_one_sets;
        public_inputs.push_back(commitment.database_key_set);
        Transcript transcript("zkfedb/ablation-b/marten-g/zd23-so/v1");
        const auto output_query = legacy_so::verify(
                params, public_inputs, legacy_circuit(transformed.set_circuit),
                prepared_output.keys, *prepared_output.key_index,
                proof.set_operation, transcript);
        if (!output_query ||
            !zks::detail::verify_batch_core(
                params, commitment.database_key_set,
                zks::Membership::member,
                proof.output_keys_in_database,
                output_query->base, transcript,
                {static_cast<std::uint64_t>(
                     transformed.set_circuit.gates.size() + 1U),
                 0U})) {
            return false;
        }
        const auto verification_hprime_lookup =
            output_query->hprime_lookup;

        std::vector<zks::detail::PreparedComplementaryBatchQueries>
            all_queries = zks::detail::prepare_complementary_batch_queries(
                params, prepared_output.bits.zero,
                prepared_output.bits.one,
                output_query->prime_product, output_query->base,
                zks::PrimeProfile::zd23,
                verification_hprime_lookup);
        for (std::size_t index = 0; index < record_bits; ++index) {
            const zks::detail::PreparedComplementaryBatchQueries& queries =
                all_queries[index];
            const std::uint64_t gate_index = static_cast<std::uint64_t>(
                transformed.set_circuit.gates.size() + 2U + index);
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

} // namespace zkfedb::schemes::marten_g_legacy
