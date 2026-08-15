#include "zkfedb/communication_size.hpp"

#include <type_traits>
#include <variant>

namespace zkfedb {
namespace {

std::size_t payload_size(const BigInt& value) {
    const std::size_t bits = value.get_bit_length();
    return (bits + 7U) / 8U;
}

std::size_t payload_size(const RsaGroupElement& value) {
    return value.to_bytes().size();
}

std::size_t payload_size(const basic_protocols::poke::Proof& proof);
std::size_t payload_size(const basic_protocols::dl::Proof& proof);
std::size_t payload_size(const basic_protocols::dl_two::Proof& proof);
std::size_t payload_size(const basic_protocols::bounded_dl::Proof& proof);
std::size_t payload_size(const basic_protocols::coprime::Proof& proof);
std::size_t payload_size(const basic_protocols::pseudo_ddh::Proof& proof);
std::size_t payload_size(
    const basic_protocols::pseudo_ddh::StrongWitnessIndistinguishableProof&
        proof);
std::size_t payload_size(const basic_protocols::zks::Commitment& commitment);
std::size_t payload_size(
    const basic_protocols::zk_edb::Commitment& commitment);
std::size_t payload_size(
    const basic_protocols::zk_edb::MembershipProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::IntersectionProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::UnionProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::DifferenceProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::so::Proof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::efficient::IntersectionProof&
        proof);
std::size_t payload_size(
    const basic_protocols::set_operations::efficient::UnionProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::efficient::DifferenceProof&
        proof);
std::size_t payload_size(
    const basic_protocols::set_operations::efficient::PartitionProof& proof);
std::size_t payload_size(
    const basic_protocols::set_operations::efficient::so::Proof& proof);
std::size_t payload_size(const schemes::zd::InputBitBatchProof& proof);
std::size_t payload_size(const schemes::marten_m::InputBatchProof& proof);
std::size_t payload_size(const schemes::marten_g::InputBatchProof& proof);
template <typename... Values>
std::size_t payload_size(const std::variant<Values...>& value);

template <typename Value>
std::size_t payload_size(const std::vector<Value>& values) {
    std::size_t total = 0;
    for (const Value& value : values) {
        total += payload_size(value);
    }
    return total;
}

template <typename... Values>
std::size_t payload_size(const std::variant<Values...>& value) {
    return std::visit(
        [](const auto& selected) { return payload_size(selected); }, value);
}

std::size_t payload_size(const basic_protocols::poke::Proof& proof) {
    return payload_size(proof.exponent_commitment) +
           payload_size(proof.quotient_power) +
           payload_size(proof.generator_quotient_power) +
           payload_size(proof.remainder);
}

std::size_t payload_size(const basic_protocols::dl::Proof& proof) {
    return payload_size(proof.commitment) +
           payload_size(proof.response_power) +
           payload_size(proof.response_proof);
}

std::size_t payload_size(const basic_protocols::dl_two::Proof& proof) {
    return payload_size(proof.commitment) +
           payload_size(proof.first_response_power) +
           payload_size(proof.second_response_power) +
           payload_size(proof.first_response_proof) +
           payload_size(proof.second_response_proof);
}

std::size_t payload_size(const basic_protocols::bounded_dl::Proof& proof) {
    return payload_size(proof.commitment) + payload_size(proof.response);
}

std::size_t payload_size(const basic_protocols::coprime::Proof& proof) {
    return payload_size(proof.randomized_gcd) +
           payload_size(proof.gcd_bound_proof) +
           payload_size(proof.bezout_relation);
}

std::size_t payload_size(const basic_protocols::pseudo_ddh::Proof& proof) {
    return payload_size(proof.first_mask) +
           payload_size(proof.second_mask) +
           payload_size(proof.product_mask) +
           payload_size(proof.first_quotient_power) +
           payload_size(proof.cross_quotient_power) +
           payload_size(proof.second_quotient_power) +
           payload_size(proof.first_remainder) +
           payload_size(proof.second_remainder) +
           payload_size(proof.first_blinding) +
           payload_size(proof.second_blinding) +
           payload_size(proof.product_blinding) +
           payload_size(proof.first_randomizer_proof) +
           payload_size(proof.first_coefficient_proof) +
           payload_size(proof.second_randomizer_proof) +
           payload_size(proof.second_coefficient_proof) +
           payload_size(proof.product_randomizer_proof) +
           payload_size(proof.product_coefficient_proof);
}

std::size_t payload_size(
    const basic_protocols::pseudo_ddh::StrongWitnessIndistinguishableProof&
        proof) {
    return payload_size(proof.first_commitment) +
           payload_size(proof.second_commitment) +
           payload_size(proof.cross_commitment) +
           payload_size(proof.product_base) +
           payload_size(proof.first_quotient_power) +
           payload_size(proof.cross_quotient_power) +
           payload_size(proof.second_quotient_power) +
           payload_size(proof.first_remainder) +
           payload_size(proof.second_remainder) +
           payload_size(proof.product_blinding) +
           payload_size(proof.product_input_proof) +
           payload_size(proof.product_base_proof);
}

std::size_t payload_size(const basic_protocols::zks::Commitment& commitment) {
    return payload_size(commitment.value);
}

std::size_t payload_size(
    const basic_protocols::zk_edb::Commitment& commitment) {
    return payload_size(commitment.support) + payload_size(commitment.values);
}

std::size_t payload_size(
    const basic_protocols::zk_edb::MembershipProof& proof) {
    return payload_size(proof.support) + payload_size(proof.value);
}

std::size_t payload_size(
    const basic_protocols::set_operations::IntersectionProof& proof) {
    return payload_size(proof.first_remainder) +
           payload_size(proof.second_remainder) +
           payload_size(proof.first_partition) +
           payload_size(proof.second_partition) +
           payload_size(proof.disjoint_remainders);
}

std::size_t payload_size(
    const basic_protocols::set_operations::UnionProof& proof) {
    return payload_size(proof.intersection) +
           payload_size(proof.outside_first) +
           payload_size(proof.outside_second) +
           payload_size(proof.second_partition) +
           payload_size(proof.union_from_first) +
           payload_size(proof.union_from_second);
}

std::size_t payload_size(
    const basic_protocols::set_operations::DifferenceProof& proof) {
    return payload_size(proof.intersection) +
           payload_size(proof.second_remainder) +
           payload_size(proof.first_partition) +
           payload_size(proof.second_partition) +
           payload_size(proof.disjoint_result);
}

std::size_t payload_size(
    const basic_protocols::set_operations::so::Proof& proof) {
    // Only the final commitment randomness is sent.  The output set is public,
    // and its prime product and Hprime table are recomputable prover state.
    return payload_size(proof.gate_commitments) +
           payload_size(proof.gate_proofs) +
           payload_size(proof.output_open_information.randomness);
}

std::size_t payload_size(
    const basic_protocols::set_operations::efficient::IntersectionProof&
        proof) {
    return payload_size(proof.first_remainder) +
           payload_size(proof.second_remainder) +
           payload_size(proof.first_partition) +
           payload_size(proof.second_partition) +
           payload_size(proof.disjoint_remainders);
}

std::size_t payload_size(
    const basic_protocols::set_operations::efficient::UnionProof& proof) {
    return payload_size(proof.intersection) +
           payload_size(proof.outside_first) +
           payload_size(proof.outside_second) +
           payload_size(proof.second_partition) +
           payload_size(proof.union_from_first) +
           payload_size(proof.union_from_second);
}

std::size_t payload_size(
    const basic_protocols::set_operations::efficient::DifferenceProof&
        proof) {
    return payload_size(proof.intersection) +
           payload_size(proof.second_remainder) +
           payload_size(proof.first_partition) +
           payload_size(proof.second_partition) +
           payload_size(proof.disjoint_result);
}

std::size_t payload_size(
    const basic_protocols::set_operations::efficient::PartitionProof& proof) {
    return payload_size(proof.union_relation) +
           payload_size(proof.disjoint_parts);
}

std::size_t payload_size(
    const basic_protocols::set_operations::efficient::so::Proof& proof) {
    return payload_size(proof.gate_commitments) +
           payload_size(proof.gate_proofs) +
           payload_size(proof.output_opening);
}

std::size_t payload_size(const schemes::zd::InputBitBatchProof& proof) {
    return payload_size(proof.zero_members) +
           payload_size(proof.zero_non_members) +
           payload_size(proof.one_members) +
           payload_size(proof.one_non_members);
}

std::size_t payload_size(const schemes::marten_m::InputBatchProof& proof) {
    return payload_size(proof.members) + payload_size(proof.non_members);
}

std::size_t payload_size(const schemes::marten_g::InputBatchProof& proof) {
    return payload_size(proof.members) + payload_size(proof.non_members);
}

} // namespace

std::size_t commitment_size_bytes(const schemes::zd::Commitment& commitment) {
    return payload_size(commitment.database) +
           payload_size(commitment.input_sets);
}

std::size_t proof_size_bytes(const schemes::zd::Proof& proof) {
    return payload_size(proof.set_operation) +
           payload_size(proof.database_lookup) +
           payload_size(proof.input_bits);
}

std::size_t commitment_size_bytes(
    const schemes::marten_m::Commitment& commitment) {
    return payload_size(commitment.input_one_sets);
}

std::size_t proof_size_bytes(const schemes::marten_m::Proof& proof) {
    return payload_size(proof.set_operation) +
           payload_size(proof.input_bits);
}

std::size_t commitment_size_bytes(
    const schemes::marten_g::Commitment& commitment) {
    return payload_size(commitment.input_one_sets) +
           payload_size(commitment.database_key_set);
}

std::size_t proof_size_bytes(const schemes::marten_g::Proof& proof) {
    return payload_size(proof.set_operation) +
           payload_size(proof.output_keys_in_database) +
           payload_size(proof.input_bits);
}

} // namespace zkfedb
