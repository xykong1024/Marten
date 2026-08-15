#include <gtest/gtest.h>

#include <filesystem>

#include "zkfedb/communication_size.hpp"
#include "zkfedb/schemes/marten_g.hpp"
#include "zkfedb/schemes/marten_m.hpp"
#include "zkfedb/schemes/zd.hpp"

namespace {

zkfedb::PublicParams test_public_params() {
    // Small deterministic RSA group for functional tests. Production and
    // benchmark runs use setup() with 2048-bit N.
    return zkfedb::PublicParams{
        zkfedb::BigInt(3233U), // 61 * 53
        zkfedb::BigInt(2U),
        zkfedb::BigInt(3233U),
        4U
    };
}

std::filesystem::path test_data(const std::string& relative) {
    return std::filesystem::path(ZKFEDB_TEST_DATA_DIR) / relative;
}

} // namespace

TEST(SchemesTest, MartenMCompletesSmallestMonotoneCase) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{3U, 3U};
    const zkfedb::Database database = zkfedb::read_database(
        test_data("D/binary_data3.txt").string(), lengths);
    const zkfedb::BooleanCircuit circuit = zkfedb::read_boolean_circuit(
        test_data("monotone/table/circuits/circuit3.txt").string());
    const zkfedb::Database expected_output = zkfedb::read_database(
        test_data("monotone/table/Df/Df3.txt").string(), lengths);
    const zkfedb::Database output = zkfedb::evaluate_database_query(
        circuit, database, lengths);
    const auto transformed = zkfedb::circuit_transform::marten_m(circuit);
    EXPECT_TRUE(zkfedb::databases_equal(
        output, expected_output, lengths));

    const auto committed = zkfedb::schemes::marten_m::commit(
        params, lengths, database);
    const auto proof = zkfedb::schemes::marten_m::prove(
        params, committed.commitment, committed.open_information,
        transformed, output);
    EXPECT_GT(zkfedb::commitment_size_bytes(committed.commitment), 0U);
    EXPECT_GT(zkfedb::proof_size_bytes(proof), 0U);
    EXPECT_TRUE(zkfedb::schemes::marten_m::verify(
        params, committed.commitment, transformed, output, proof));

}

TEST(SchemesTest, MartenGCompletesGeneralCircuitCase) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{5U, 5U};
    const zkfedb::Database database = zkfedb::read_database(
        test_data("D/binary_data5.txt").string(), lengths);
    const zkfedb::BooleanCircuit circuit = zkfedb::read_boolean_circuit(
        test_data("generic/circuits/circuit5-1_1.txt").string());
    const zkfedb::Database expected_output = zkfedb::read_database(
        test_data("generic/Df/Df5-1_1.txt").string(), lengths);
    const zkfedb::Database output = zkfedb::evaluate_database_query(
        circuit, database, lengths);
    const auto transformed = zkfedb::circuit_transform::marten_g(circuit);
    EXPECT_TRUE(zkfedb::databases_equal(
        output, expected_output, lengths));

    const auto committed = zkfedb::schemes::marten_g::commit(
        params, lengths, database);
    const auto proof = zkfedb::schemes::marten_g::prove(
        params, committed.commitment, committed.open_information,
        transformed, output);
    EXPECT_GT(zkfedb::commitment_size_bytes(committed.commitment), 0U);
    EXPECT_GT(zkfedb::proof_size_bytes(proof), 0U);
    EXPECT_TRUE(zkfedb::schemes::marten_g::verify(
        params, committed.commitment, transformed, output, proof));

    auto wrong_group_commitment = committed.commitment;
    const zkfedb::PublicParams other_group{
        zkfedb::BigInt(2773U), // 47 * 59
        zkfedb::BigInt(2U),
        zkfedb::BigInt(2773U),
        4U
    };
    wrong_group_commitment.database_key_set.value = other_group.generator;
    EXPECT_FALSE(zkfedb::schemes::marten_g::verify(
        params, wrong_group_commitment, transformed, output, proof));
}

TEST(SchemesTest, ZdCompletesSmallestMonotoneCase) {
    const zkfedb::PublicParams database_params = test_public_params();
    const zkfedb::PublicParams set_params = test_public_params();
    const zkfedb::schemes::zd::PublicParams params{
        database_params, set_params};
    const zkfedb::DatabaseRecordLengths lengths{3U, 3U};
    const zkfedb::Database database = zkfedb::read_database(
        test_data("D/binary_data3.txt").string(), lengths);
    const zkfedb::BooleanCircuit circuit = zkfedb::read_boolean_circuit(
        test_data("monotone/table/circuits/circuit3.txt").string());
    const zkfedb::Database expected_output = zkfedb::read_database(
        test_data("monotone/table/Df/Df3.txt").string(), lengths);
    const zkfedb::Database output = zkfedb::evaluate_database_query(
        circuit, database, lengths);
    const auto transformed = zkfedb::circuit_transform::zd23(circuit);
    EXPECT_TRUE(zkfedb::databases_equal(
        output, expected_output, lengths));

    const auto committed = zkfedb::schemes::zd::commit(
        params, lengths, database);
    const auto proof = zkfedb::schemes::zd::prove(
        params, committed.commitment, committed.open_information,
        transformed, output);
    EXPECT_EQ(proof.input_bits.size(), lengths.record_bit_length());
    EXPECT_GT(zkfedb::commitment_size_bytes(committed.commitment), 0U);
    EXPECT_GT(zkfedb::proof_size_bytes(proof), 0U);
    EXPECT_TRUE(zkfedb::schemes::zd::verify(
        params, committed.commitment, transformed, output, proof));

    const auto rejects_tampering = [&](auto mutate) {
        auto tampered_proof = proof;
        mutate(tampered_proof.input_bits[0]);
        EXPECT_FALSE(zkfedb::schemes::zd::verify(
            params, committed.commitment, transformed, output,
            tampered_proof));
    };
    rejects_tampering([](auto& bit) {
        bit.zero_members = bit.one_members;
    });
    rejects_tampering([](auto& bit) {
        bit.zero_non_members = bit.one_non_members;
    });
    rejects_tampering([](auto& bit) {
        bit.one_members = bit.zero_members;
    });
    rejects_tampering([](auto& bit) {
        bit.one_non_members = bit.zero_non_members;
    });

    auto malformed_open_information = committed.open_information;
    malformed_open_information.database.prime_list.pop_back();
    EXPECT_THROW(
        zkfedb::schemes::zd::prove(
            params, committed.commitment, malformed_open_information,
            transformed, output),
        std::invalid_argument);

    auto wrong_group_commitment = committed.commitment;
    const zkfedb::PublicParams other_group{
        zkfedb::BigInt(2773U), // 47 * 59
        zkfedb::BigInt(2U),
        zkfedb::BigInt(2773U),
        4U
    };
    wrong_group_commitment.database.values = other_group.generator;
    EXPECT_FALSE(zkfedb::schemes::zd::verify(
        params, wrong_group_commitment, transformed, output, proof));
}

TEST(SchemesTest, ZdBatchProofCountDoesNotGrowWithOutputRecords) {
    const zkfedb::PublicParams base_params = test_public_params();
    const zkfedb::schemes::zd::PublicParams params{
        base_params, base_params};
    const zkfedb::DatabaseRecordLengths lengths{2U, 2U};
    zkfedb::BooleanCircuit circuit;
    circuit.layers = {
        {
            {0U, zkfedb::BooleanGateType::input, -1, -1},
            {1U, zkfedb::BooleanGateType::input, -1, -1},
            {2U, zkfedb::BooleanGateType::input, -1, -1},
            {3U, zkfedb::BooleanGateType::input, -1, -1},
        },
        {{0U, zkfedb::BooleanGateType::and_gate, 0, 3}},
    };
    const zkfedb::Database one_record{{"10", "01"}};
    const zkfedb::Database two_records{
        {"10", "01"}, {"11", "11"}};
    const auto transformed = zkfedb::circuit_transform::zd23(circuit);

    const auto prove_for = [&](const zkfedb::Database& database) {
        const auto committed = zkfedb::schemes::zd::commit(
            params, lengths, database);
        const auto proof = zkfedb::schemes::zd::prove(
            params, committed.commitment, committed.open_information,
            transformed, database);
        EXPECT_TRUE(zkfedb::schemes::zd::verify(
            params, committed.commitment, transformed, database, proof));
        return proof;
    };

    const auto one_proof = prove_for(one_record);
    const auto two_proof = prove_for(two_records);
    EXPECT_EQ(one_proof.input_bits.size(), lengths.record_bit_length());
    EXPECT_EQ(two_proof.input_bits.size(), lengths.record_bit_length());
}

TEST(SchemesTest, AllSchemesSupportDifferentFieldBitLengths) {
    const zkfedb::PublicParams base_params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{2U, 3U};
    const zkfedb::Database database{
        {"10", "001"},
        {"01", "111"},
    };
    const zkfedb::Database output{{"10", "001"}};
    zkfedb::BooleanCircuit circuit;
    circuit.layers = {
        {
            {0U, zkfedb::BooleanGateType::input, -1, -1},
            {1U, zkfedb::BooleanGateType::input, -1, -1},
            {2U, zkfedb::BooleanGateType::input, -1, -1},
            {3U, zkfedb::BooleanGateType::input, -1, -1},
            {4U, zkfedb::BooleanGateType::input, -1, -1},
        },
        {{0U, zkfedb::BooleanGateType::and_gate, 0, 4}},
    };
    const auto transformed_m =
        zkfedb::circuit_transform::marten_m(circuit);
    const auto transformed_g =
        zkfedb::circuit_transform::marten_g(circuit);
    const auto transformed_zd =
        zkfedb::circuit_transform::zd23(circuit);

    const auto marten_m = zkfedb::schemes::marten_m::commit(
        base_params, lengths, database);
    const auto marten_m_proof = zkfedb::schemes::marten_m::prove(
        base_params, marten_m.commitment, marten_m.open_information,
        transformed_m, output);
    EXPECT_TRUE(zkfedb::schemes::marten_m::verify(
        base_params, marten_m.commitment, transformed_m, output,
        marten_m_proof));

    const auto marten_g = zkfedb::schemes::marten_g::commit(
        base_params, lengths, database);
    const auto marten_g_proof = zkfedb::schemes::marten_g::prove(
        base_params, marten_g.commitment, marten_g.open_information,
        transformed_g, output);
    EXPECT_TRUE(zkfedb::schemes::marten_g::verify(
        base_params, marten_g.commitment, transformed_g, output,
        marten_g_proof));

    const zkfedb::schemes::zd::PublicParams zd_params{
        test_public_params(), test_public_params()};
    const auto zd = zkfedb::schemes::zd::commit(
        zd_params, lengths, database);
    const auto zd_proof = zkfedb::schemes::zd::prove(
        zd_params, zd.commitment, zd.open_information,
        transformed_zd, output);
    EXPECT_TRUE(zkfedb::schemes::zd::verify(
        zd_params, zd.commitment, transformed_zd, output, zd_proof));
}
