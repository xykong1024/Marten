#include "zkfedb/ablation_size.hpp"

// The payload counters have internal linkage. Compile them once, in this
// translation unit, so B uses exactly the same byte accounting as A and C.
#include "../../source/communication_size.cpp"

namespace zkfedb {
namespace {

template <typename Proof>
std::size_t shared_proof_size(const Proof& proof) {
    std::size_t size = payload_size(proof.set_operation);
    for (const auto& bit : proof.input_bits) {
        size += payload_size(bit.members) + payload_size(bit.non_members);
    }
    return size;
}

} // namespace

std::size_t commitment_size_bytes(
    const schemes::marten_m_legacy::Commitment& commitment) {
    return payload_size(commitment.input_one_sets);
}

std::size_t proof_size_bytes(const schemes::marten_m_legacy::Proof& proof) {
    return shared_proof_size(proof);
}

std::size_t commitment_size_bytes(
    const schemes::marten_g_legacy::Commitment& commitment) {
    return payload_size(commitment.input_one_sets) +
           payload_size(commitment.database_key_set);
}

std::size_t proof_size_bytes(const schemes::marten_g_legacy::Proof& proof) {
    return shared_proof_size(proof) + payload_size(proof.output_keys_in_database);
}

} // namespace zkfedb
