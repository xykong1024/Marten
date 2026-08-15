#include <gtest/gtest.h>

#include <stdexcept>

#include "zkfedb/basic_protocols/set_operations.hpp"

namespace {

zkfedb::PublicParams test_public_params() {
    return zkfedb::PublicParams{
        zkfedb::BigInt(3233U), // 61 * 53
        zkfedb::BigInt(2U),
        zkfedb::BigInt(3233U),
        4U
    };
}

zkfedb::DatabaseKeyIndex index_of(
    const zkfedb::basic_protocols::zks::Set& set) {
    zkfedb::DatabaseKeyIndex result;
    result.reserve(set.size());
    for (std::size_t index = 0U; index < set.size(); ++index) {
        result.emplace(set[index], index);
    }
    return result;
}

} // namespace

TEST(SetOperationsTest, ProvesIntersectionUnionAndDifference) {
    const zkfedb::PublicParams params = test_public_params();
    const auto first = zkfedb::basic_protocols::zks::commit(
        params, {"00", "01"});
    const auto second = zkfedb::basic_protocols::zks::commit(
        params, {"01", "10"});
    const auto intersection = zkfedb::basic_protocols::zks::commit(
        params, {"01"});
    const auto set_union = zkfedb::basic_protocols::zks::commit(
        params, {"00", "01", "10"});
    const auto difference = zkfedb::basic_protocols::zks::commit(
        params, {"00"});

    zkfedb::Transcript intersection_prover(
        "test/set-operations/intersection");
    const auto intersection_proof =
        zkfedb::basic_protocols::set_operations::prove_intersection(
            params, first, second, intersection,
            intersection_prover, 0U);
    zkfedb::Transcript intersection_verifier(
        "test/set-operations/intersection");
    EXPECT_TRUE(
        zkfedb::basic_protocols::set_operations::verify_intersection(
            params, first.commitment, second.commitment,
            intersection.commitment, intersection_proof,
            intersection_verifier, 0U));
    zkfedb::Transcript bad_intersection_verifier(
        "test/set-operations/intersection");
    EXPECT_FALSE(
        zkfedb::basic_protocols::set_operations::verify_intersection(
            params, first.commitment, second.commitment,
            difference.commitment, intersection_proof,
            bad_intersection_verifier, 0U));

    zkfedb::Transcript union_prover("test/set-operations/union");
    const auto union_proof =
        zkfedb::basic_protocols::set_operations::prove_union(
            params, first, second, set_union, union_prover, 0U);
    zkfedb::Transcript union_verifier("test/set-operations/union");
    EXPECT_TRUE(zkfedb::basic_protocols::set_operations::verify_union(
        params, first.commitment, second.commitment,
        set_union.commitment, union_proof, union_verifier, 0U));
    zkfedb::Transcript bad_union_verifier("test/set-operations/union");
    EXPECT_FALSE(zkfedb::basic_protocols::set_operations::verify_union(
        params, first.commitment, second.commitment,
        intersection.commitment, union_proof, bad_union_verifier, 0U));

    zkfedb::Transcript difference_prover(
        "test/set-operations/difference");
    const auto difference_proof =
        zkfedb::basic_protocols::set_operations::prove_difference(
            params, first, second, difference,
            difference_prover, 0U);
    zkfedb::Transcript difference_verifier(
        "test/set-operations/difference");
    EXPECT_TRUE(
        zkfedb::basic_protocols::set_operations::verify_difference(
            params, first.commitment, second.commitment,
            difference.commitment, difference_proof,
            difference_verifier, 0U));
    zkfedb::Transcript bad_difference_verifier(
        "test/set-operations/difference");
    EXPECT_FALSE(
        zkfedb::basic_protocols::set_operations::verify_difference(
            params, first.commitment, second.commitment,
            intersection.commitment, difference_proof,
            bad_difference_verifier, 0U));

}

TEST(SetOperationsTest, ProvesACombinedOperationCircuit) {
    using namespace zkfedb::basic_protocols;

    const zkfedb::PublicParams params = test_public_params();
    const auto first = zks::commit(params, {"00", "01"});
    const auto second = zks::commit(params, {"01", "10"});
    const set_operations::so::Circuit circuit{
        2U,
        {
            {set_operations::so::GateType::intersection, 0U, 1U},
            {set_operations::so::GateType::difference, 0U, 2U},
            {set_operations::so::GateType::set_union, 2U, 3U},
        }
    };

    zkfedb::Transcript prover("test/set-operations/circuit");
    const auto proof = set_operations::so::prove(
        params, {first, second}, circuit, prover);
    zkfedb::Transcript verifier("test/set-operations/circuit");
    const zks::Set output{"00", "01"};
    const zkfedb::DatabaseKeyIndex output_index = index_of(output);
    EXPECT_TRUE(set_operations::so::verify(
        params, {first.commitment, second.commitment},
        circuit, output, output_index, proof, verifier));
    zkfedb::Transcript bad_verifier("test/set-operations/circuit");
    const zks::Set wrong_output{"01"};
    const zkfedb::DatabaseKeyIndex wrong_output_index =
        index_of(wrong_output);
    EXPECT_FALSE(set_operations::so::verify(
        params, {first.commitment, second.commitment},
        circuit, wrong_output, wrong_output_index, proof, bad_verifier));

}

TEST(SetOperationsTest, ProvesMartenPartition) {
    namespace zks = zkfedb::basic_protocols::zks;
    namespace efficient =
        zkfedb::basic_protocols::set_operations::efficient;

    const zkfedb::PublicParams params = test_public_params();
    const auto whole = zks::commit(
        params, {"00", "01", "10"}, zks::PrimeProfile::marten);
    const auto subset = zks::commit(
        params, {"01"}, zks::PrimeProfile::marten);
    const auto remainder = zks::commit(
        params, {"00", "10"}, zks::PrimeProfile::marten);

    zkfedb::Transcript prover("test/set-operations/marten-partition");
    const efficient::PartitionProof proof = efficient::prove_partition(
        params, whole, subset, remainder, prover, 0U);
    zkfedb::Transcript verifier("test/set-operations/marten-partition");
    EXPECT_TRUE(efficient::verify_partition(
        params, whole.commitment, subset.commitment,
        remainder.commitment, proof, verifier, 0U));
    zkfedb::Transcript bad_verifier(
        "test/set-operations/marten-partition");
    EXPECT_FALSE(efficient::verify_partition(
        params, whole.commitment, remainder.commitment,
        subset.commitment, proof, bad_verifier, 0U));
}

TEST(SetOperationsTest, MartenSoUsesBoundedDlForOutput) {
    namespace set_operations =
        zkfedb::basic_protocols::set_operations;
    namespace efficient = set_operations::efficient;
    namespace zks = zkfedb::basic_protocols::zks;

    const zkfedb::PublicParams params = test_public_params();
    const auto first = zks::commit(
        params, {"00", "01"}, zks::PrimeProfile::marten);
    const auto second = zks::commit(
        params, {"01", "10"}, zks::PrimeProfile::marten);
    const set_operations::so::Circuit circuit{
        2U,
        {{set_operations::so::GateType::intersection, 0U, 1U}}
    };
    const zks::Set output{"01"};

    zkfedb::Transcript prover("test/set-operations/marten-so-output");
    const zkfedb::DatabaseKeyIndex output_index = index_of(output);
    const efficient::so::ProveResult proved = efficient::so::prove(
        params, {first, second}, circuit, output, output_index, prover);

    zkfedb::Transcript verifier("test/set-operations/marten-so-output");
    EXPECT_TRUE(efficient::so::verify(
        params, {first.commitment, second.commitment}, circuit,
        output, proved.proof, verifier));

    efficient::so::Proof tampered = proved.proof;
    tampered.output_opening.response += zkfedb::BigInt(1U);
    zkfedb::Transcript tampered_verifier(
        "test/set-operations/marten-so-output");
    EXPECT_FALSE(efficient::so::verify(
        params, {first.commitment, second.commitment}, circuit,
        output, tampered, tampered_verifier));

    zkfedb::Transcript wrong_output_verifier(
        "test/set-operations/marten-so-output");
    EXPECT_FALSE(efficient::so::verify(
        params, {first.commitment, second.commitment}, circuit,
        zks::Set{"00"}, proved.proof, wrong_output_verifier));
}
