#pragma once

#include <cstddef>
#include <optional>
#include <cstdint>
#include <variant>
#include <vector>

#include "zkfedb/basic_protocols/zks.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb::basic_protocols::set_operations {

// References a public set commitment and its prover-only opening without
// copying the committed set.
struct CommitmentOpeningView {
    const zks::Commitment& commitment;
    const zks::OpenInformation& open_information;

    CommitmentOpeningView(const zks::CommitmentResult& result)
        : commitment(result.commitment),
          open_information(result.open_information) {}
    CommitmentOpeningView(const zks::Commitment& public_commitment,
                          const zks::OpenInformation& opening)
        : commitment(public_commitment), open_information(opening) {}
};

// ZD23, Fig. 8: Intersection-NIZK.
struct IntersectionProof {
    zks::Commitment first_remainder;
    zks::Commitment second_remainder;
    pseudo_ddh::Proof first_partition;
    pseudo_ddh::Proof second_partition;
    coprime::Proof disjoint_remainders;
};

// ZD23, Fig. 9: Union-NIZK.
struct UnionProof {
    zks::Commitment intersection;
    zks::Commitment outside_first;
    zks::Commitment outside_second;
    pseudo_ddh::Proof second_partition;
    pseudo_ddh::Proof union_from_first;
    pseudo_ddh::Proof union_from_second;
};

// ZD23, Fig. 10: Difference-NIZK.
struct DifferenceProof {
    zks::Commitment intersection;
    zks::Commitment second_remainder;
    pseudo_ddh::Proof first_partition;
    pseudo_ddh::Proof second_partition;
    coprime::Proof disjoint_result;
};

IntersectionProof prove_intersection(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& intersection,
    Transcript& transcript,
    std::uint64_t gate_index);
bool verify_intersection(const PublicParams& params,
                         const zks::Commitment& first,
                         const zks::Commitment& second,
                         const zks::Commitment& intersection,
                         const IntersectionProof& proof,
                         Transcript& transcript,
                         std::uint64_t gate_index);

UnionProof prove_union(const PublicParams& params,
                       const CommitmentOpeningView& first,
                       const CommitmentOpeningView& second,
                       const CommitmentOpeningView& set_union,
                       Transcript& transcript,
                       std::uint64_t gate_index);
bool verify_union(const PublicParams& params,
                  const zks::Commitment& first,
                  const zks::Commitment& second,
                  const zks::Commitment& set_union,
                  const UnionProof& proof,
                  Transcript& transcript,
                  std::uint64_t gate_index);

DifferenceProof prove_difference(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& difference,
    Transcript& transcript,
    std::uint64_t gate_index);
bool verify_difference(const PublicParams& params,
                       const zks::Commitment& first,
                       const zks::Commitment& second,
                       const zks::Commitment& difference,
                       const DifferenceProof& proof,
                       Transcript& transcript,
                       std::uint64_t gate_index);

// ZD23, Fig. 11: SO.Prove and SO.Verify.
namespace so {

enum class GateType {
    intersection,
    set_union,
    difference,
    // Difference with second_input known to be a subset of first_input.
    // Marten uses the two-subprotocol partition proof for this case.
    partition,
};

struct Gate {
    GateType type;
    std::size_t first_input;
    std::size_t second_input;
};

struct Circuit {
    std::size_t input_count = 0;
    std::vector<Gate> gates;
    // Flat wire index of Q's output. Input wires occupy [0,input_count),
    // and gate j produces wire input_count + j.
    // SIZE_MAX means the last gate wire, matching Fig. 11's usual form.
    std::size_t output_wire = static_cast<std::size_t>(-1);
};

using GateProof =
    std::variant<IntersectionProof, UnionProof, DifferenceProof>;

struct Proof {
    std::vector<zks::Commitment> gate_commitments;
    std::vector<GateProof> gate_proofs;
    zks::OpenInformation output_open_information;
};

Proof prove(const PublicParams& params,
            const std::vector<CommitmentOpeningView>& inputs,
            const Circuit& circuit,
            Transcript& transcript);
std::optional<zks::detail::PreparedBatchQuery> verify(
    const PublicParams& params,
    const std::vector<zks::Commitment>& inputs,
    const Circuit& circuit,
    const zks::Set& output_set,
    const DatabaseKeyIndex& output_index,
    const Proof& proof,
    Transcript& transcript);

} // namespace so

// Marten, Section 4: the same set relations instantiated with the sWI
// pseudo-DDH protocol, plus the dedicated subset-difference partition proof.
namespace efficient {

struct IntersectionProof {
    zks::Commitment first_remainder;
    zks::Commitment second_remainder;
    pseudo_ddh::StrongWitnessIndistinguishableProof first_partition;
    pseudo_ddh::StrongWitnessIndistinguishableProof second_partition;
    coprime::Proof disjoint_remainders;
};

struct UnionProof {
    zks::Commitment intersection;
    zks::Commitment outside_first;
    zks::Commitment outside_second;
    pseudo_ddh::StrongWitnessIndistinguishableProof second_partition;
    pseudo_ddh::StrongWitnessIndistinguishableProof union_from_first;
    pseudo_ddh::StrongWitnessIndistinguishableProof union_from_second;
};

struct DifferenceProof {
    zks::Commitment intersection;
    zks::Commitment second_remainder;
    pseudo_ddh::StrongWitnessIndistinguishableProof first_partition;
    pseudo_ddh::StrongWitnessIndistinguishableProof second_partition;
    coprime::Proof disjoint_result;
};

struct PartitionProof {
    pseudo_ddh::StrongWitnessIndistinguishableProof union_relation;
    coprime::Proof disjoint_parts;
};

IntersectionProof prove_intersection(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& intersection,
    Transcript& transcript,
    std::uint64_t gate_index);
bool verify_intersection(const PublicParams& params,
                         const zks::Commitment& first,
                         const zks::Commitment& second,
                         const zks::Commitment& intersection,
                         const IntersectionProof& proof,
                         Transcript& transcript,
                         std::uint64_t gate_index);

UnionProof prove_union(const PublicParams& params,
                       const CommitmentOpeningView& first,
                       const CommitmentOpeningView& second,
                       const CommitmentOpeningView& set_union,
                       Transcript& transcript,
                       std::uint64_t gate_index);
bool verify_union(const PublicParams& params,
                  const zks::Commitment& first,
                  const zks::Commitment& second,
                  const zks::Commitment& set_union,
                  const UnionProof& proof,
                  Transcript& transcript,
                  std::uint64_t gate_index);

DifferenceProof prove_difference(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& difference,
    Transcript& transcript,
    std::uint64_t gate_index);
bool verify_difference(const PublicParams& params,
                       const zks::Commitment& first,
                       const zks::Commitment& second,
                       const zks::Commitment& difference,
                       const DifferenceProof& proof,
                       Transcript& transcript,
                       std::uint64_t gate_index);

PartitionProof prove_partition(
    const PublicParams& params,
    const CommitmentOpeningView& whole,
    const CommitmentOpeningView& subset,
    const CommitmentOpeningView& remainder,
    Transcript& transcript,
    std::uint64_t gate_index);
bool verify_partition(const PublicParams& params,
                      const zks::Commitment& whole,
                      const zks::Commitment& subset,
                      const zks::Commitment& remainder,
                      const PartitionProof& proof,
                      Transcript& transcript,
                      std::uint64_t gate_index);

namespace so {

using GateProof = std::variant<
    IntersectionProof, UnionProof, DifferenceProof, PartitionProof>;

struct Proof {
    std::vector<zks::Commitment> gate_commitments;
    std::vector<GateProof> gate_proofs;
    // Proves C'_q = U_out^r for |r| <= 2^lambda B without revealing r.
    bounded_dl::Proof output_opening;
};

// The prepared output encoding is prover-local state reused by the surrounding
// ZK-FEDB proof. It is not part of the public ZKS-SO proof or its size.
struct ProveResult {
    Proof proof;
    zks::detail::PreparedBatchQuery output_query;
};

ProveResult prove(
    const PublicParams& params,
    const std::vector<CommitmentOpeningView>& inputs,
    const ::zkfedb::basic_protocols::set_operations::so::Circuit& circuit,
    const zks::Set& output_set,
    const DatabaseKeyIndex& output_index,
    Transcript& transcript);
std::optional<zks::detail::PreparedBatchQuery> verify(
    const PublicParams& params,
    const std::vector<zks::Commitment>& inputs,
    const ::zkfedb::basic_protocols::set_operations::so::Circuit& circuit,
    const zks::Set& output_set,
    const Proof& proof,
    Transcript& transcript);

} // namespace so

} // namespace efficient

} // namespace zkfedb::basic_protocols::set_operations
