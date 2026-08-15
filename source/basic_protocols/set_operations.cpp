#include "zkfedb/basic_protocols/set_operations.hpp"

#include <algorithm>
#include <climits>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>

#include "zkfedb/database.hpp"

namespace zkfedb::basic_protocols::set_operations {

namespace {

using ElementIndex = std::unordered_set<zks::BitString>;

// Checks whether two sets contain the same elements regardless of order.
bool same_set(const DatabaseKeyIndex& index, const zks::Set& set) {
    if (index.size() != set.size()) return false;
    for (const zks::BitString& element : set) {
        if (index.find(element) == index.end()) return false;
    }
    return true;
}

const ElementIndex& element_index(const zks::OpenInformation& opening) {
    return *opening.element_index;
}

// The openings already own hash indices, so gates only traverse the smaller
// input. Commit builds the output index while consuming the resulting set.
zks::Set set_intersection(const zks::OpenInformation& first,
                          const zks::OpenInformation& second) {
    const zks::OpenInformation* iterated = &first;
    const zks::OpenInformation* probed = &second;
    if (second.set.size() < first.set.size()) {
        iterated = &second;
        probed = &first;
    }
    zks::Set result;
    result.reserve(std::min(first.set.size(), second.set.size()));
    const ElementIndex& probed_index = element_index(*probed);
    for (const zks::BitString& element : iterated->set) {
        if (probed_index.find(element) != probed_index.end()) {
            result.push_back(element);
        }
    }
    return result;
}

zks::Set set_union(const zks::OpenInformation& first,
                   const zks::OpenInformation& second) {
    zks::Set result = first.set;
    result.reserve(first.set.size() + second.set.size());
    const ElementIndex& first_index = element_index(first);
    for (const zks::BitString& element : second.set) {
        if (first_index.find(element) == first_index.end()) {
            result.push_back(element);
        }
    }
    return result;
}

zks::Set set_difference(const zks::OpenInformation& first,
                        const zks::OpenInformation& second) {
    zks::Set result;
    result.reserve(first.set.size());
    const ElementIndex& second_index = element_index(second);
    for (const zks::BitString& element : first.set) {
        if (second_index.find(element) == second_index.end()) {
            result.push_back(element);
        }
    }
    return result;
}

// evaluate the set operation between the two input sets
zks::Set evaluate_set_operation_gate(
    so::GateType type,
    const zks::OpenInformation& first,
    const zks::OpenInformation& second
) {
    switch (type) {
        case so::GateType::intersection:
            return set_intersection(first, second);
        case so::GateType::set_union:
            return set_union(first, second);
        case so::GateType::difference:
        case so::GateType::partition:
            return set_difference(first, second);
    }
    throw std::invalid_argument(
        "set_operations: unsupported operation.");
}

// Returns the cached product of the primes representing a committed set.
const BigInt& prime_product(
    const zks::OpenInformation& open_information
) {
    return open_information.prime_product;
}

// Computes the exponent used to form a set commitment.
BigInt commitment_exponent(
    const zks::OpenInformation& open_information
) {
    return open_information.randomness * prime_product(open_information);
}

// Computes the public witness bound used by the set-relation proofs.
BigInt relation_bound(const PublicParams& params) {
    const std::size_t security_parameter =
        params.security_parameter;
    if (security_parameter > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "set_operations: security parameter is too large.");
    }
    // set intersection/union/difference use the public coefficient bound T = 2^lambda * B.
    return params.order_bound.lshift(
        static_cast<int>(security_parameter));
}

// Returns the explicitly selected output wire or the default last wire.
std::size_t output_wire(const so::Circuit& circuit) {
    if (circuit.output_wire != static_cast<std::size_t>(-1)) {
        return circuit.output_wire;
    }
    return circuit.gates.empty()
        ? 0U
        : circuit.input_count + circuit.gates.size() - 1U;
}

} // namespace

// Builds a ZD23 proof that the third committed set is the set difference.
DifferenceProof prove_difference(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& difference,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // step 1: I = S1 ∩ S2 and J = S2 \ I.
    const zks::CommitmentResult intersection = zks::commit(
        params, set_intersection(first.open_information,
                                 second.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult second_remainder = zks::commit(
        params, set_difference(second.open_information,
                               intersection.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    // steps 2-4: prove S1 = I ⊔ D, S2 = I ⊔ J,
    // and D ∩ S2 = empty.
    return DifferenceProof{
        intersection.commitment,
        second_remainder.commitment,
        pseudo_ddh::prove(
                  params, intersection.commitment.value,
                  difference.commitment.value, first.commitment.value,
                  relation_bound(params),
                  intersection.open_information.randomness,
                  difference.open_information.randomness,
                  first.open_information.randomness,
                  prime_product(intersection.open_information),
                  prime_product(difference.open_information),
                  intersection.open_information.generator_to_prime_product,
                  difference.open_information.generator_to_prime_product,
                  first.open_information.generator_to_prime_product,
                  transcript, {gate_index, 0U}),
        pseudo_ddh::prove(
                  params, intersection.commitment.value,
                  second_remainder.commitment.value,
                  second.commitment.value, relation_bound(params),
                  intersection.open_information.randomness,
                  second_remainder.open_information.randomness,
                  second.open_information.randomness,
                  prime_product(intersection.open_information),
                  prime_product(second_remainder.open_information),
                  intersection.open_information.generator_to_prime_product,
                  second_remainder.open_information.generator_to_prime_product,
                  second.open_information.generator_to_prime_product,
                  transcript, {gate_index, 1U}),
        coprime::prove(
                  params, difference.commitment.value,
                  second.commitment.value, relation_bound(params),
                  commitment_exponent(difference.open_information),
                  commitment_exponent(second.open_information),
                  transcript, {gate_index, 2U})
    };
}

// Verifies a ZD23 set-difference proof using the shared transcript.
bool verify_difference(const PublicParams& params,
                       const zks::Commitment& first,
                       const zks::Commitment& second,
                       const zks::Commitment& difference,
                       const DifferenceProof& proof,
                       Transcript& transcript,
                       std::uint64_t gate_index) {
    if (first.prime_profile != zks::PrimeProfile::zd23 ||
        second.prime_profile != zks::PrimeProfile::zd23 ||
        difference.prime_profile != zks::PrimeProfile::zd23) {
        return false;
    }
    const BigInt bound = relation_bound(params);
    return pseudo_ddh::verify(
                   params, proof.intersection.value, difference.value,
                   first.value, bound, proof.first_partition,
                   transcript, {gate_index, 0U}) &&
               pseudo_ddh::verify(
                   params, proof.intersection.value,
                   proof.second_remainder.value, second.value, bound,
                   proof.second_partition, transcript,
                   {gate_index, 1U}) &&
               coprime::verify(
                   params, difference.value, second.value, bound,
                   proof.disjoint_result, transcript,
                   {gate_index, 2U});
}

// Builds a ZD23 proof that the third committed set is the intersection.
IntersectionProof prove_intersection(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& intersection,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Fig. 8, step 1: J1 = S1 \ I and J2 = S2 \ I.
    const zks::CommitmentResult first_remainder = zks::commit(
        params, set_difference(first.open_information,
                               intersection.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult second_remainder = zks::commit(
        params, set_difference(second.open_information,
                               intersection.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    // Fig. 8, steps 2-4: prove S1 = I ⊔ J1, S2 = I ⊔ J2,
    // and J1 ∩ J2 = empty.
    return IntersectionProof{
        first_remainder.commitment,
        second_remainder.commitment,
        pseudo_ddh::prove(
            params, intersection.commitment.value,
            first_remainder.commitment.value, first.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            first_remainder.open_information.randomness,
            first.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(first_remainder.open_information),
            intersection.open_information.generator_to_prime_product,
            first_remainder.open_information.generator_to_prime_product,
            first.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        pseudo_ddh::prove(
            params, intersection.commitment.value,
            second_remainder.commitment.value, second.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            second_remainder.open_information.randomness,
            second.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(second_remainder.open_information),
            intersection.open_information.generator_to_prime_product,
            second_remainder.open_information.generator_to_prime_product,
            second.open_information.generator_to_prime_product,
            transcript, {gate_index, 1U}),
        coprime::prove(
            params, first_remainder.commitment.value,
            second_remainder.commitment.value, relation_bound(params),
            commitment_exponent(first_remainder.open_information),
            commitment_exponent(second_remainder.open_information),
            transcript, {gate_index, 2U})
    };
}

// Verifies a ZD23 intersection proof using the shared transcript.
bool verify_intersection(const PublicParams& params,
                         const zks::Commitment& first,
                         const zks::Commitment& second,
                         const zks::Commitment& intersection,
                         const IntersectionProof& proof,
                         Transcript& transcript,
                         std::uint64_t gate_index) {
    if (first.prime_profile != zks::PrimeProfile::zd23 ||
        second.prime_profile != zks::PrimeProfile::zd23 ||
        intersection.prime_profile != zks::PrimeProfile::zd23) {
        return false;
    }
    const BigInt bound = relation_bound(params);
    return pseudo_ddh::verify(
                   params, intersection.value,
                   proof.first_remainder.value, first.value, bound,
                   proof.first_partition, transcript,
                   {gate_index, 0U}) &&
               pseudo_ddh::verify(
                   params, intersection.value,
                   proof.second_remainder.value, second.value, bound,
                   proof.second_partition, transcript,
                   {gate_index, 1U}) &&
               coprime::verify(
                   params, proof.first_remainder.value,
                   proof.second_remainder.value, bound,
                   proof.disjoint_remainders, transcript,
                   {gate_index, 2U});
}

// Builds a ZD23 proof that the third committed set is the union.
UnionProof prove_union(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& set_union_result,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Fig. 9, step 1: I = S1 ∩ S2, J1 = U \ S1, J2 = U \ S2.
    const zks::CommitmentResult intersection = zks::commit(
        params, set_intersection(first.open_information,
                                 second.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult outside_first = zks::commit(
        params, set_difference(set_union_result.open_information,
                               first.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult outside_second = zks::commit(
        params, set_difference(set_union_result.open_information,
                               second.open_information),
        zks::PrimeProfile::zd23,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    // Fig. 9, steps 2-4: prove S2 = I ⊔ J1,
    // U = S1 ⊔ J1, and U = S2 ⊔ J2.
    return UnionProof{
        intersection.commitment,
        outside_first.commitment,
        outside_second.commitment,
        pseudo_ddh::prove(
            params, intersection.commitment.value,
            outside_first.commitment.value, second.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            outside_first.open_information.randomness,
            second.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(outside_first.open_information),
            intersection.open_information.generator_to_prime_product,
            outside_first.open_information.generator_to_prime_product,
            second.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        pseudo_ddh::prove(
            params, first.commitment.value, outside_first.commitment.value,
            set_union_result.commitment.value, relation_bound(params),
            first.open_information.randomness,
            outside_first.open_information.randomness,
            set_union_result.open_information.randomness,
            prime_product(first.open_information),
            prime_product(outside_first.open_information),
            first.open_information.generator_to_prime_product,
            outside_first.open_information.generator_to_prime_product,
            set_union_result.open_information.generator_to_prime_product,
            transcript, {gate_index, 1U}),
        pseudo_ddh::prove(
            params, second.commitment.value,
            outside_second.commitment.value,
            set_union_result.commitment.value, relation_bound(params),
            second.open_information.randomness,
            outside_second.open_information.randomness,
            set_union_result.open_information.randomness,
            prime_product(second.open_information),
            prime_product(outside_second.open_information),
            second.open_information.generator_to_prime_product,
            outside_second.open_information.generator_to_prime_product,
            set_union_result.open_information.generator_to_prime_product,
            transcript, {gate_index, 2U})
    };
}

// Verifies a ZD23 union proof using the shared transcript.
bool verify_union(const PublicParams& params,
                  const zks::Commitment& first,
                  const zks::Commitment& second,
                  const zks::Commitment& set_union_result,
                  const UnionProof& proof,
                  Transcript& transcript,
                  std::uint64_t gate_index) {
    if (first.prime_profile != zks::PrimeProfile::zd23 ||
        second.prime_profile != zks::PrimeProfile::zd23 ||
        set_union_result.prime_profile != zks::PrimeProfile::zd23) {
        return false;
    }
    const BigInt bound = relation_bound(params);
    return pseudo_ddh::verify(
                   params, proof.intersection.value,
                   proof.outside_first.value, second.value, bound,
                   proof.second_partition, transcript,
                   {gate_index, 0U}) &&
               pseudo_ddh::verify(
                   params, first.value, proof.outside_first.value,
                   set_union_result.value, bound,
                   proof.union_from_first, transcript,
                   {gate_index, 1U}) &&
               pseudo_ddh::verify(
                   params, second.value, proof.outside_second.value,
                   set_union_result.value, bound,
                   proof.union_from_second, transcript,
                   {gate_index, 2U});
}

namespace so {

// Evaluates a ZD23 set-operation circuit and proves every gate relation.
Proof prove(
    const PublicParams& params,
    const std::vector<CommitmentOpeningView>& inputs,
    const Circuit& circuit,
    Transcript& transcript
) {
    // Fig. 11, step 1: evaluate Q and commit every gate output wire.
    std::vector<CommitmentOpeningView> wires = inputs;
    wires.reserve(inputs.size() + circuit.gates.size());
    std::vector<zks::CommitmentResult> gate_outputs;
    std::vector<zks::Commitment> gate_commitments;
    std::vector<GateProof> gate_proofs;
    gate_outputs.reserve(circuit.gates.size());
    gate_commitments.reserve(circuit.gates.size());
    gate_proofs.reserve(circuit.gates.size());
    for (const Gate& gate : circuit.gates) {
        const CommitmentOpeningView& first = wires[gate.first_input];
        const CommitmentOpeningView& second = wires[gate.second_input];
        zks::CommitmentResult output = zks::commit(
            params, evaluate_set_operation_gate(
                gate.type, first.open_information,
                second.open_information),
            zks::PrimeProfile::zd23,
            first.open_information.hprime_lookup,
            first.open_information.set_encoding_cache);

        // Fig. 11, step 2: prove the operation represented by this gate.
        switch (gate.type) {
            case GateType::intersection:
                gate_proofs.emplace_back(prove_intersection(
                    params, first, second, output,
                    transcript, static_cast<std::uint64_t>(
                        gate_proofs.size())));
                break;
            case GateType::set_union:
                gate_proofs.emplace_back(prove_union(
                    params, first, second, output,
                    transcript, static_cast<std::uint64_t>(
                        gate_proofs.size())));
                break;
            case GateType::difference:
                gate_proofs.emplace_back(prove_difference(
                    params, first, second, output,
                    transcript, static_cast<std::uint64_t>(
                        gate_proofs.size())));
                break;
            case GateType::partition:
                throw std::invalid_argument(
                    "ZD23 SO.Prove does not use the Marten partition proof.");
        }
        gate_commitments.push_back(output.commitment);
        gate_outputs.push_back(std::move(output));
        wires.emplace_back(gate_outputs.back());
    }

    const CommitmentOpeningView& final_output = wires[output_wire(circuit)];
    // Fig. 11, step 3: include every gate commitment/proof and the final
    // output wire's opening information.
    return Proof{
        std::move(gate_commitments),
        std::move(gate_proofs),
        final_output.open_information
    };
}

// Verifies every gate and the final opening in a ZD23 circuit proof.
std::optional<zks::detail::PreparedBatchQuery> verify(
    const PublicParams& params,
    const std::vector<zks::Commitment>& inputs,
    const Circuit& circuit,
    const zks::Set& output_set,
    const DatabaseKeyIndex& output_index,
    const Proof& proof,
    Transcript& transcript
) {
    zks::detail::PreparedBatchQuery output_query;
    try {
        output_query = zks::detail::prepare_batch_query(
            params, output_set, zks::PrimeProfile::zd23);
        output_query.hprime_lookup->freeze();
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (proof.gate_commitments.size() != circuit.gates.size() ||
        proof.gate_proofs.size() != circuit.gates.size()) {
        return std::nullopt;
    }
    for (const zks::Commitment& input : inputs) {
        if (input.prime_profile != zks::PrimeProfile::zd23) {
            return std::nullopt;
        }
    }

    std::vector<zks::Commitment> wires = inputs;
    wires.reserve(inputs.size() + circuit.gates.size());
    // Fig. 11 SO.Verify: verify every gate in topological order.
    for (std::size_t index = 0; index < circuit.gates.size(); ++index) {
        const Gate& gate = circuit.gates[index];
        const zks::Commitment& first = wires[gate.first_input];
        const zks::Commitment& second = wires[gate.second_input];
        const zks::Commitment& output = proof.gate_commitments[index];
        const GateProof& gate_proof = proof.gate_proofs[index];

        bool accepted = false;
        switch (gate.type) {
            case GateType::intersection: {
                const auto* intersection_proof =
                    std::get_if<IntersectionProof>(&gate_proof);
                accepted = intersection_proof != nullptr &&
                    verify_intersection(
                        params, first, second, output,
                        *intersection_proof, transcript,
                        static_cast<std::uint64_t>(index));
                break;
            }
            case GateType::set_union: {
                const auto* union_proof =
                    std::get_if<UnionProof>(&gate_proof);
                accepted = union_proof != nullptr &&
                    verify_union(
                        params, first, second, output, *union_proof,
                        transcript, static_cast<std::uint64_t>(index));
                break;
            }
            case GateType::difference: {
                const auto* difference_proof =
                    std::get_if<DifferenceProof>(&gate_proof);
                accepted = difference_proof != nullptr &&
                    verify_difference(
                        params, first, second, output, *difference_proof,
                        transcript, static_cast<std::uint64_t>(index));
                break;
            }
            case GateType::partition:
                return std::nullopt;
        }
        if (!accepted) {
            return std::nullopt;
        }
        wires.push_back(output);
    }

    // The last gate is the output wire. Its opening must reveal output_set.
    const zks::Commitment& final_commitment = wires[output_wire(circuit)];
    if (!same_set(output_index, proof.output_open_information.set) ||
        !zks::verify_open_information(
            final_commitment,
            proof.output_open_information, output_query)) {
        return std::nullopt;
    }
    return output_query;
}

} // namespace so

namespace efficient {

namespace {

// Checks whether three commitments all use the Marten prime profile.
bool has_marten_profile(const zks::Commitment& first,
                        const zks::Commitment& second,
                        const zks::Commitment& output) {
    return first.prime_profile == zks::PrimeProfile::marten &&
           second.prime_profile == zks::PrimeProfile::marten &&
           output.prime_profile == zks::PrimeProfile::marten;
}

} // namespace

// Builds a Marten proof that the third committed set is the intersection.
IntersectionProof prove_intersection(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& intersection,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Marten Fig. 4: S1=I disjoint-union J1 and S2=I disjoint-union J2.
    const zks::CommitmentResult first_remainder = zks::commit(
        params,
        set_difference(first.open_information,
                       intersection.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult second_remainder = zks::commit(
        params,
        set_difference(second.open_information,
                       intersection.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    return IntersectionProof{
        first_remainder.commitment,
        second_remainder.commitment,
        pseudo_ddh::prove_swi(
            params, intersection.commitment.value,
            first_remainder.commitment.value, first.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            first_remainder.open_information.randomness,
            first.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(first_remainder.open_information),
            intersection.open_information.generator_to_prime_product,
            first_remainder.open_information.generator_to_prime_product,
            first.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        pseudo_ddh::prove_swi(
            params, intersection.commitment.value,
            second_remainder.commitment.value, second.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            second_remainder.open_information.randomness,
            second.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(second_remainder.open_information),
            intersection.open_information.generator_to_prime_product,
            second_remainder.open_information.generator_to_prime_product,
            second.open_information.generator_to_prime_product,
            transcript, {gate_index, 1U}),
        coprime::prove_with_aborts(
            params, first_remainder.commitment.value,
            second_remainder.commitment.value, relation_bound(params),
            commitment_exponent(first_remainder.open_information),
            commitment_exponent(second_remainder.open_information),
            transcript, {gate_index, 2U})};
}

// Verifies a Marten intersection proof using the shared transcript.
bool verify_intersection(const PublicParams& params,
                         const zks::Commitment& first,
                         const zks::Commitment& second,
                         const zks::Commitment& intersection,
                         const IntersectionProof& proof,
                         Transcript& transcript,
                         std::uint64_t gate_index) {
    return has_marten_profile(
               intersection, proof.first_remainder, first) &&
           has_marten_profile(
               intersection, proof.second_remainder, second) &&
           pseudo_ddh::verify_swi(
               params, intersection.value, proof.first_remainder.value,
               first.value, relation_bound(params), proof.first_partition,
               transcript, {gate_index, 0U}) &&
           pseudo_ddh::verify_swi(
               params, intersection.value, proof.second_remainder.value,
               second.value, relation_bound(params), proof.second_partition,
               transcript, {gate_index, 1U}) &&
           coprime::verify_with_aborts(
               params, proof.first_remainder.value,
               proof.second_remainder.value, relation_bound(params),
               proof.disjoint_remainders, transcript,
               {gate_index, 2U});
}

// Builds a Marten proof that the third committed set is the union.
UnionProof prove_union(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& set_union_result,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Marten Fig. 5 uses the same three disjoint-union relations as ZD23,
    // instantiated with the two-bounded-DL sWI pseudo-DDH proof.
    const zks::CommitmentResult intersection = zks::commit(
        params,
        set_intersection(first.open_information,
                         second.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult outside_first = zks::commit(
        params,
        set_difference(set_union_result.open_information,
                       first.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult outside_second = zks::commit(
        params,
        set_difference(set_union_result.open_information,
                       second.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    return UnionProof{
        intersection.commitment,
        outside_first.commitment,
        outside_second.commitment,
        pseudo_ddh::prove_swi(
            params, intersection.commitment.value,
            outside_first.commitment.value, second.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            outside_first.open_information.randomness,
            second.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(outside_first.open_information),
            intersection.open_information.generator_to_prime_product,
            outside_first.open_information.generator_to_prime_product,
            second.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        pseudo_ddh::prove_swi(
            params, first.commitment.value, outside_first.commitment.value,
            set_union_result.commitment.value, relation_bound(params),
            first.open_information.randomness,
            outside_first.open_information.randomness,
            set_union_result.open_information.randomness,
            prime_product(first.open_information),
            prime_product(outside_first.open_information),
            first.open_information.generator_to_prime_product,
            outside_first.open_information.generator_to_prime_product,
            set_union_result.open_information.generator_to_prime_product,
            transcript, {gate_index, 1U}),
        pseudo_ddh::prove_swi(
            params, second.commitment.value,
            outside_second.commitment.value,
            set_union_result.commitment.value, relation_bound(params),
            second.open_information.randomness,
            outside_second.open_information.randomness,
            set_union_result.open_information.randomness,
            prime_product(second.open_information),
            prime_product(outside_second.open_information),
            second.open_information.generator_to_prime_product,
            outside_second.open_information.generator_to_prime_product,
            set_union_result.open_information.generator_to_prime_product,
            transcript, {gate_index, 2U})};
}

// Verifies a Marten union proof using the shared transcript.
bool verify_union(const PublicParams& params,
                  const zks::Commitment& first,
                  const zks::Commitment& second,
                  const zks::Commitment& set_union_result,
                  const UnionProof& proof,
                  Transcript& transcript,
                  std::uint64_t gate_index) {
    return has_marten_profile(
               proof.intersection, proof.outside_first, second) &&
           has_marten_profile(
               first, proof.outside_first, set_union_result) &&
           has_marten_profile(
               second, proof.outside_second, set_union_result) &&
           pseudo_ddh::verify_swi(
               params, proof.intersection.value,
               proof.outside_first.value, second.value,
               relation_bound(params), proof.second_partition,
               transcript, {gate_index, 0U}) &&
           pseudo_ddh::verify_swi(
               params, first.value, proof.outside_first.value,
               set_union_result.value, relation_bound(params),
               proof.union_from_first, transcript, {gate_index, 1U}) &&
           pseudo_ddh::verify_swi(
               params, second.value, proof.outside_second.value,
               set_union_result.value, relation_bound(params),
               proof.union_from_second, transcript, {gate_index, 2U});
}

// Builds a Marten proof that the third committed set is the difference.
DifferenceProof prove_difference(
    const PublicParams& params,
    const CommitmentOpeningView& first,
    const CommitmentOpeningView& second,
    const CommitmentOpeningView& difference,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Marten Fig. 6: ordinary difference retains two pseudo-DDH proofs.
    const zks::CommitmentResult intersection = zks::commit(
        params,
        set_intersection(first.open_information,
                         second.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    const zks::CommitmentResult second_remainder = zks::commit(
        params,
        set_difference(second.open_information,
                       intersection.open_information),
        zks::PrimeProfile::marten,
        first.open_information.hprime_lookup,
        first.open_information.set_encoding_cache);
    return DifferenceProof{
        intersection.commitment,
        second_remainder.commitment,
        pseudo_ddh::prove_swi(
            params, intersection.commitment.value,
            difference.commitment.value, first.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            difference.open_information.randomness,
            first.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(difference.open_information),
            intersection.open_information.generator_to_prime_product,
            difference.open_information.generator_to_prime_product,
            first.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        pseudo_ddh::prove_swi(
            params, intersection.commitment.value,
            second_remainder.commitment.value, second.commitment.value,
            relation_bound(params),
            intersection.open_information.randomness,
            second_remainder.open_information.randomness,
            second.open_information.randomness,
            prime_product(intersection.open_information),
            prime_product(second_remainder.open_information),
            intersection.open_information.generator_to_prime_product,
            second_remainder.open_information.generator_to_prime_product,
            second.open_information.generator_to_prime_product,
            transcript, {gate_index, 1U}),
        coprime::prove_with_aborts(
            params, difference.commitment.value, second.commitment.value,
            relation_bound(params),
            commitment_exponent(difference.open_information),
            commitment_exponent(second.open_information),
            transcript, {gate_index, 2U})};
}

// Verifies a Marten difference proof using the shared transcript.
bool verify_difference(const PublicParams& params,
                       const zks::Commitment& first,
                       const zks::Commitment& second,
                       const zks::Commitment& difference,
                       const DifferenceProof& proof,
                       Transcript& transcript,
                       std::uint64_t gate_index) {
    return has_marten_profile(proof.intersection, difference, first) &&
           has_marten_profile(
               proof.intersection, proof.second_remainder, second) &&
           pseudo_ddh::verify_swi(
               params, proof.intersection.value, difference.value,
               first.value, relation_bound(params), proof.first_partition,
               transcript, {gate_index, 0U}) &&
           pseudo_ddh::verify_swi(
               params, proof.intersection.value,
               proof.second_remainder.value, second.value,
               relation_bound(params), proof.second_partition,
               transcript, {gate_index, 1U}) &&
           coprime::verify_with_aborts(
               params, difference.value, second.value,
               relation_bound(params), proof.disjoint_result,
               transcript, {gate_index, 2U});
}

// Builds a Marten proof that a set is partitioned into two disjoint parts.
PartitionProof prove_partition(
    const PublicParams& params,
    const CommitmentOpeningView& whole,
    const CommitmentOpeningView& subset,
    const CommitmentOpeningView& remainder,
    Transcript& transcript,
    std::uint64_t gate_index
) {
    // Marten Fig. 7: one sWI pseudo-DDH plus one coprime proof.
    return PartitionProof{
        pseudo_ddh::prove_swi(
            params, subset.commitment.value, remainder.commitment.value,
            whole.commitment.value, relation_bound(params),
            subset.open_information.randomness,
            remainder.open_information.randomness,
            whole.open_information.randomness,
            prime_product(subset.open_information),
            prime_product(remainder.open_information),
            subset.open_information.generator_to_prime_product,
            remainder.open_information.generator_to_prime_product,
            whole.open_information.generator_to_prime_product,
            transcript, {gate_index, 0U}),
        coprime::prove_with_aborts(
            params, subset.commitment.value, remainder.commitment.value,
            relation_bound(params),
            commitment_exponent(subset.open_information),
            commitment_exponent(remainder.open_information),
            transcript, {gate_index, 1U})};
}

// Verifies a Marten partition proof using the shared transcript.
bool verify_partition(const PublicParams& params,
                      const zks::Commitment& whole,
                      const zks::Commitment& subset,
                      const zks::Commitment& remainder,
                      const PartitionProof& proof,
                      Transcript& transcript,
                      std::uint64_t gate_index) {
    return has_marten_profile(subset, remainder, whole) &&
           pseudo_ddh::verify_swi(
               params, subset.value, remainder.value, whole.value,
               relation_bound(params), proof.union_relation,
               transcript, {gate_index, 0U}) &&
           coprime::verify_with_aborts(
               params, subset.value, remainder.value,
               relation_bound(params), proof.disjoint_parts,
               transcript, {gate_index, 1U});
}

namespace so {

// Evaluates a Marten set-operation circuit, proves every gate relation, and
// proves the claimed output commitment with bounded DL instead of opening it.
ProveResult prove(
    const PublicParams& params,
    const std::vector<CommitmentOpeningView>& inputs,
    const ::zkfedb::basic_protocols::set_operations::so::Circuit& circuit,
    const zks::Set& output_set,
    const DatabaseKeyIndex& output_index,
    Transcript& transcript
) {
    if (circuit.gates.empty() ||
        output_wire(circuit) !=
            circuit.input_count + circuit.gates.size() - 1U) {
        throw std::invalid_argument(
            "Marten SO.Prove: the output must be the last gate wire.");
    }
    std::vector<CommitmentOpeningView> wires = inputs;
    wires.reserve(inputs.size() + circuit.gates.size());
    std::vector<zks::Commitment> gate_commitments;
    std::vector<GateProof> gate_proofs;
    std::vector<zks::CommitmentResult> gate_results;
    gate_commitments.reserve(circuit.gates.size());
    gate_proofs.reserve(circuit.gates.size());
    gate_results.reserve(circuit.gates.size());

    for (std::size_t gate_index = 0U;
         gate_index < circuit.gates.size(); ++gate_index) {
        const ::zkfedb::basic_protocols::set_operations::so::Gate& gate =
            circuit.gates[gate_index];
        const CommitmentOpeningView& first = wires[gate.first_input];
        const CommitmentOpeningView& second = wires[gate.second_input];
        zks::CommitmentResult output = zks::commit(
            params,
            evaluate_set_operation_gate(gate.type,
                            first.open_information,
                            second.open_information),
            zks::PrimeProfile::marten,
            first.open_information.hprime_lookup,
            first.open_information.set_encoding_cache);

        const CommitmentOpeningView output_view(output);
        switch (gate.type) {
            case ::zkfedb::basic_protocols::set_operations::so::GateType::intersection:
                gate_proofs.emplace_back(efficient::prove_intersection(
                    params, first, second, output_view,
                    transcript, gate_index));
                break;
            case ::zkfedb::basic_protocols::set_operations::so::GateType::set_union:
                gate_proofs.emplace_back(efficient::prove_union(
                    params, first, second, output_view,
                    transcript, gate_index));
                break;
            case ::zkfedb::basic_protocols::set_operations::so::GateType::difference:
                gate_proofs.emplace_back(efficient::prove_difference(
                    params, first, second, output_view,
                    transcript, gate_index));
                break;
            case ::zkfedb::basic_protocols::set_operations::so::GateType::partition:
                gate_proofs.emplace_back(efficient::prove_partition(
                    params, first, second, output_view,
                    transcript, gate_index));
                break;
        }
        gate_commitments.push_back(output.commitment);
        gate_results.push_back(std::move(output));
        wires.emplace_back(gate_results.back());
    }

    zks::OpenInformation& final_opening =
        gate_results.back().open_information;
    // The caller reuses the index created when the public output database was
    // validated; only the circuit output is traversed here.
    if (output_index.size() != output_set.size() ||
        !same_set(output_index, final_opening.set)) {
        throw std::invalid_argument(
            "Marten SO.Prove: claimed output differs from Q's output.");
    }
    const zks::Commitment& final_commitment = gate_commitments.back();
    bounded_dl::Proof output_opening = bounded_dl::prove_with_aborts(
        params, final_opening.generator_to_prime_product,
        final_commitment.value, relation_bound(params),
        final_opening.randomness, transcript,
        {static_cast<std::uint64_t>(circuit.gates.size()), 0U});

    // Move the deterministic output encoding into prover-only state so the
    // enclosing Marten proof can reuse it without rebuilding the large prime
    // product. Only output_opening is included in the public ZKS-SO proof.
    zks::detail::PreparedBatchQuery output_query{
        std::move(final_opening.prime_product),
        std::move(final_opening.generator_to_prime_product),
        final_opening.hprime_lookup};
    Proof proof{std::move(gate_commitments), std::move(gate_proofs),
                std::move(output_opening)};
    return ProveResult{std::move(proof), std::move(output_query)};
}

// Verifies every gate and the bounded-DL output-opening proof.
std::optional<zks::detail::PreparedBatchQuery> verify(
    const PublicParams& params,
    const std::vector<zks::Commitment>& inputs,
    const ::zkfedb::basic_protocols::set_operations::so::Circuit& circuit,
    const zks::Set& output_set,
    const Proof& proof,
    Transcript& transcript
) {
    if (circuit.gates.empty() ||
        output_wire(circuit) !=
            circuit.input_count + circuit.gates.size() - 1U) {
        return std::nullopt;
    }
    zks::detail::PreparedBatchQuery output_query;
    try {
        output_query = zks::detail::prepare_batch_query(
            params, output_set, zks::PrimeProfile::marten);
        output_query.hprime_lookup->freeze();
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (proof.gate_commitments.size() != circuit.gates.size() ||
        proof.gate_proofs.size() != circuit.gates.size()) {
        return std::nullopt;
    }
    for (const zks::Commitment& input : inputs) {
        if (input.prime_profile != zks::PrimeProfile::marten) {
            return std::nullopt;
        }
    }

    std::vector<zks::Commitment> wires = inputs;
    wires.reserve(inputs.size() + circuit.gates.size());
    for (std::size_t index = 0; index < circuit.gates.size(); ++index) {
        const ::zkfedb::basic_protocols::set_operations::so::Gate& gate =
            circuit.gates[index];
        const zks::Commitment& first = wires[gate.first_input];
        const zks::Commitment& second = wires[gate.second_input];
        const zks::Commitment& output = proof.gate_commitments[index];
        const GateProof& gate_proof = proof.gate_proofs[index];
        bool accepted = false;

        switch (gate.type) {
            case ::zkfedb::basic_protocols::set_operations::so::GateType::intersection: {
                const auto* selected =
                    std::get_if<efficient::IntersectionProof>(&gate_proof);
                accepted = selected != nullptr &&
                    verify_intersection(
                        params, first, second, output, *selected,
                        transcript, index);
                break;
            }
            case ::zkfedb::basic_protocols::set_operations::so::GateType::set_union: {
                const auto* selected =
                    std::get_if<efficient::UnionProof>(&gate_proof);
                accepted = selected != nullptr &&
                    verify_union(
                        params, first, second, output, *selected,
                        transcript, index);
                break;
            }
            case ::zkfedb::basic_protocols::set_operations::so::GateType::difference: {
                const auto* selected =
                    std::get_if<efficient::DifferenceProof>(&gate_proof);
                accepted = selected != nullptr &&
                    verify_difference(
                        params, first, second, output, *selected,
                        transcript, index);
                break;
            }
            case ::zkfedb::basic_protocols::set_operations::so::GateType::partition: {
                const auto* selected =
                    std::get_if<efficient::PartitionProof>(&gate_proof);
                accepted = selected != nullptr &&
                    verify_partition(
                        params, first, second, output, *selected,
                        transcript, index);
                break;
            }
        }
        if (!accepted) {
            return std::nullopt;
        }
        wires.push_back(output);
    }

    const zks::Commitment& final_commitment = wires.back();
    if (!bounded_dl::verify_with_aborts(
            params, output_query.base, final_commitment.value,
            relation_bound(params), proof.output_opening, transcript,
            {static_cast<std::uint64_t>(circuit.gates.size()), 0U})) {
        return std::nullopt;
    }
    return output_query;
}

} // namespace so

} // namespace efficient

} // namespace zkfedb::basic_protocols::set_operations
