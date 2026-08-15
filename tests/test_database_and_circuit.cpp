#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "zkfedb/circuit.hpp"
#include "zkfedb/database.hpp"

namespace {

std::filesystem::path test_data(const std::string& relative) {
    return std::filesystem::path(ZKFEDB_TEST_DATA_DIR) / relative;
}

} // namespace

TEST(DatabaseAndCircuitTest, BenchmarkDatabasesContainEveryNonzeroKey) {
    for (std::size_t bits = 3U; bits <= 8U; ++bits) {
        const zkfedb::DatabaseRecordLengths lengths{bits, bits};
        const zkfedb::Database database = zkfedb::read_database(
            test_data("D/binary_data" + std::to_string(bits) + ".txt").string(),
            lengths);
        ASSERT_EQ(database.size(), (std::size_t{1U} << bits) - 1U);
        EXPECT_EQ(database.front().key,
                  std::string(bits - 1U, '0') + "1");
        EXPECT_EQ(database.front().value, database.front().key);
        EXPECT_EQ(database.back().key, std::string(bits, '1'));
        for (const zkfedb::DatabaseEntry& entry : database) {
            EXPECT_NE(entry.key, std::string(bits, '0'));
            EXPECT_EQ(entry.value, entry.key);
        }
    }
}

TEST(DatabaseAndCircuitTest, EvaluatesCompleteMartenMonotoneCase) {
    const zkfedb::DatabaseRecordLengths lengths{3U, 3U};
    const zkfedb::Database database = zkfedb::read_database(
        test_data("D/binary_data3.txt").string(), lengths);
    const zkfedb::BooleanCircuit circuit = zkfedb::read_boolean_circuit(
        test_data("monotone/table/circuits/circuit3.txt").string());
    const zkfedb::Database expected = zkfedb::read_database(
        test_data("monotone/table/Df/Df3.txt").string(), lengths);

    EXPECT_EQ(circuit.layers.front().size(), 6U);
    EXPECT_TRUE(zkfedb::is_monotone(circuit));
    EXPECT_TRUE(zkfedb::databases_equal(
        zkfedb::evaluate_database_query(circuit, database, lengths),
        expected,
        lengths));
}

TEST(DatabaseAndCircuitTest, EvaluatesCompleteMartenGeneralCase) {
    const zkfedb::DatabaseRecordLengths lengths{5U, 5U};
    const zkfedb::Database database = zkfedb::read_database(
        test_data("D/binary_data5.txt").string(), lengths);
    const zkfedb::BooleanCircuit circuit = zkfedb::read_boolean_circuit(
        test_data("generic/circuits/circuit5-1_1.txt").string());
    const zkfedb::Database expected = zkfedb::read_database(
        test_data("generic/Df/Df5-1_1.txt").string(), lengths);

    EXPECT_EQ(circuit.layers.front().size(), 10U);
    EXPECT_FALSE(zkfedb::is_monotone(circuit));
    EXPECT_TRUE(zkfedb::databases_equal(
        zkfedb::evaluate_database_query(circuit, database, lengths),
        expected,
        lengths));
}

TEST(DatabaseAndCircuitTest, IgnoresPlaceholderRightChildOfNotGate) {
    zkfedb::BooleanCircuit circuit;
    circuit.layers = {
        {{0U, zkfedb::BooleanGateType::input, -1, -1}},
        {{0U, zkfedb::BooleanGateType::not_gate, 0, 999}},
    };

    // A NOT gate is unary. The fourth field is present only because the
    // benchmark record format has a fixed number of columns.
    EXPECT_NO_THROW(zkfedb::validate_boolean_circuit(circuit));
    EXPECT_TRUE(zkfedb::evaluate_boolean_circuit(circuit, "0"));
    EXPECT_FALSE(zkfedb::evaluate_boolean_circuit(circuit, "1"));
}

TEST(DatabaseAndCircuitTest, RejectsUnknownInternalGateType) {
    zkfedb::BooleanCircuit circuit;
    circuit.layers = {
        {{0U, zkfedb::BooleanGateType::input, -1, -1}},
        {{0U, static_cast<zkfedb::BooleanGateType>(99), 0, 0}},
    };

    EXPECT_THROW(
        zkfedb::validate_boolean_circuit(circuit), std::invalid_argument);
}

TEST(DatabaseAndCircuitTest, ReportsInvalidCircuitInputsSeparately) {
    zkfedb::BooleanCircuit circuit;
    circuit.layers = {
        {{0U, zkfedb::BooleanGateType::input, -1, -1}},
    };

    try {
        static_cast<void>(zkfedb::evaluate_boolean_circuit(circuit, ""));
        FAIL() << "Expected an input-length error.";
    } catch (const std::invalid_argument& error) {
        EXPECT_STREQ(
            error.what(),
            "evaluate_boolean_circuit: input length does not match circuit.");
    }

    try {
        static_cast<void>(zkfedb::evaluate_boolean_circuit(circuit, "x"));
        FAIL() << "Expected a non-binary-input error.";
    } catch (const std::invalid_argument& error) {
        EXPECT_STREQ(
            error.what(),
            "evaluate_boolean_circuit: input must contain only 0 and 1.");
    }
}

TEST(DatabaseAndCircuitTest, SupportsDifferentKeyAndValueBitLengths) {
    const zkfedb::Database database{
        {"10", "001"},
        {"01", "111"},
    };
    const zkfedb::DatabaseRecordLengths lengths{2U, 3U};
    EXPECT_EQ(lengths.key_bit_length, 2U);
    EXPECT_EQ(lengths.value_bit_length, 3U);
    EXPECT_EQ(lengths.record_bit_length(), 5U);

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

    const zkfedb::Database output =
        zkfedb::evaluate_database_query(circuit, database, lengths);
    ASSERT_EQ(output.size(), 1U);
    EXPECT_EQ(output.front().key, "10");
    EXPECT_EQ(output.front().value, "001");
}

TEST(DatabaseAndCircuitTest, ValidatesDeclaredDatabaseRecordLengths) {
    const zkfedb::Database database{
        {"10", "001"},
        {"01", "111"},
    };

    EXPECT_NO_THROW(zkfedb::validate_database(
        database, zkfedb::DatabaseRecordLengths{2U, 3U}));
    EXPECT_THROW(
        zkfedb::validate_database(
            database, zkfedb::DatabaseRecordLengths{3U, 2U}),
        std::invalid_argument);
}

TEST(DatabaseAndCircuitTest, RejectsRecordsThatDoNotMatchInputLengths) {
    const zkfedb::Database left{{"10", "001"}};
    const zkfedb::Database right{{"010", "01"}};
    const zkfedb::DatabaseRecordLengths lengths{2U, 3U};

    EXPECT_THROW(
        zkfedb::set_union(left, right, lengths), std::invalid_argument);
    EXPECT_THROW(
        zkfedb::set_intersection(left, right, lengths),
        std::invalid_argument);
    EXPECT_THROW(
        zkfedb::set_difference(left, right, lengths),
        std::invalid_argument);
}

TEST(DatabaseAndCircuitTest, RejectsMalformedDatabaseLines) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        "zkfedb_malformed_database.txt";
    const zkfedb::DatabaseRecordLengths lengths{2U, 2U};

    {
        std::ofstream output(path);
        output << "00 11 01\n10 11 00\n";
    }
    EXPECT_THROW(
        zkfedb::read_database(path.string(), lengths), std::runtime_error);

    {
        std::ofstream output(path);
        output << "00 11\n01\n";
    }
    EXPECT_THROW(
        zkfedb::read_database(path.string(), lengths), std::runtime_error);

    std::filesystem::remove(path);
}
