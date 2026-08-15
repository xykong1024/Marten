#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <stdexcept>

#include "zkfedb/basic_protocols/zk_edb.hpp"

namespace {

zkfedb::PublicParams test_public_params() {
    return zkfedb::PublicParams{
        zkfedb::BigInt(3233U), // 61 * 53
        zkfedb::BigInt(2U),
        zkfedb::BigInt(3233U),
        4U
    };
}

zkfedb::Database test_database() {
    return {
        {"0001", "0011"},
        {"1010", "0101"}
    };
}

namespace zkedb = zkfedb::basic_protocols::zk_edb;

zkfedb::BigInt binary_to_big_int(const std::string& bits) {
    zkfedb::BigInt value;
    for (char bit : bits) {
        value *= zkfedb::BigInt(2U);
        if (bit == '1') {
            value += zkfedb::BigInt(1U);
        }
    }
    return value;
}

zkedb::BatchQuery member_batch(const zkfedb::Database& database) {
    zkedb::BatchQuery batch;
    batch.answer = zkedb::QueryAnswer::member;
    for (const zkfedb::DatabaseEntry& entry : database) {
        batch.queries.push_back(
            zkedb::Query{entry.key, zkedb::QueryResult{entry.value}});
    }
    return batch;
}

zkedb::BatchQuery non_member_batch(
    std::initializer_list<std::string> keys) {
    zkedb::BatchQuery batch;
    batch.answer = zkedb::QueryAnswer::non_member;
    for (const std::string& key : keys) {
        batch.queries.push_back(zkedb::Query{key, std::nullopt});
    }
    return batch;
}

} // namespace

TEST(ZkEdbTest, AcceptsUserSuppliedRecordLengths) {
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    EXPECT_NO_THROW(zkfedb::validate_database(test_database(), lengths));
    EXPECT_EQ(lengths.key_bit_length, 4U);
    EXPECT_EQ(lengths.value_bit_length, 4U);
    EXPECT_EQ(lengths.record_bit_length(), 8U);
}

TEST(ZkEdbTest, CommitsAndProvesMembership) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::Database database = test_database();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkfedb::basic_protocols::zk_edb::commit(
        params, lengths, database);
    const zkfedb::basic_protocols::zk_edb::QueryResult value{"0011"};

    zkfedb::Transcript prover("test/zk-edb/membership");
    const auto proof = zkfedb::basic_protocols::zk_edb::prove(
        params,
        lengths,
        committed.commitment,
        committed.open_information,
        "0001",
        value,
        prover,
        {0U, 0U});

    zkfedb::Transcript verifier("test/zk-edb/membership");
    EXPECT_TRUE(zkfedb::basic_protocols::zk_edb::verify(
        params,
        lengths,
        committed.commitment,
        "0001",
        value,
        proof,
        verifier,
        {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/zk-edb/membership");
    EXPECT_FALSE(zkfedb::basic_protocols::zk_edb::verify(
        params,
        lengths,
        committed.commitment,
        "0001",
        zkfedb::basic_protocols::zk_edb::QueryResult{"0100"},
        proof,
        bad_verifier,
        {0U, 0U}));
}

TEST(ZkEdbTest, BatchesMultipleMembershipQueriesIntoOneProof) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::Database database = test_database();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkfedb::basic_protocols::zk_edb::commit(
        params, lengths, database);

    const zkedb::BatchQuery queries = member_batch(database);
    zkfedb::Transcript prover("test/zk-edb/batch-membership");
    const auto proof =
        zkfedb::basic_protocols::zk_edb::prove_batch(
            params, lengths, committed.commitment,
            committed.open_information, queries, prover, {0U, 0U});

    zkfedb::Transcript verifier("test/zk-edb/batch-membership");
    EXPECT_TRUE(zkfedb::basic_protocols::zk_edb::verify_batch(
        params, lengths, committed.commitment, queries, proof,
        verifier, {0U, 0U}));

    zkedb::BatchQuery wrong_queries = queries;
    wrong_queries.queries[1].value = "0100";
    zkfedb::Transcript bad_verifier("test/zk-edb/batch-membership");
    EXPECT_FALSE(zkfedb::basic_protocols::zk_edb::verify_batch(
        params, lengths, committed.commitment, wrong_queries, proof,
        bad_verifier, {0U, 0U}));
}

TEST(ZkEdbTest, ProductAndRemainderTreesHandleOddDatabaseSizes) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{3U, 5U};
    const zkfedb::Database database{
        {"000", "00001"},
        {"001", "00111"},
        {"010", "10101"},
        {"011", "11111"},
        {"100", "01010"}
    };
    const auto committed = zkedb::commit(params, lengths, database);

    zkfedb::BigInt sequential_product(1U);
    for (std::size_t index = 0U; index < database.size(); ++index) {
        const zkfedb::BigInt& prime =
            committed.open_information.prime_list[index];
        sequential_product *= prime;
        EXPECT_EQ(committed.open_information.encoded_values % prime,
                  binary_to_big_int(database[index].value));
        EXPECT_EQ(committed.open_information.key_to_prime_index.at(
                      database[index].key),
                  index);
    }
    EXPECT_EQ(committed.open_information.prime_product,
              sequential_product);

    const zkedb::BatchQuery queries = member_batch(
        {database[0], database[2], database[4]});
    zkfedb::Transcript prover("test/zk-edb/odd-crt-tree");
    const auto proof = zkedb::prove_batch(
        params, lengths, committed.commitment,
        committed.open_information, queries, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/zk-edb/odd-crt-tree");
    EXPECT_TRUE(zkedb::verify_batch(
        params, lengths, committed.commitment, queries, proof,
        verifier, {0U, 0U}));
}

TEST(ZkEdbTest, MemberProofReusesPrimeSavedByCommit) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    zkfedb::configure_hprime_cache("");
    const auto committed = zkedb::commit(params, lengths, test_database());

    const auto path = std::filesystem::temp_directory_path() /
        ("zkfedb-member-prime-reuse-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
         ".tsv");
    {
        std::ofstream output(path);
        output << "ZKFEDB_HPRIME_CACHE_V1\n"
               << "zk-edb/zd23/v1\t" << zkedb::hprime_bits(params, lengths)
               << "\t30303031\t03\n";
    }

    // A trusted cache entry is deliberately changed after Commit. Prove must
    // ignore it for the member key and use Commit's key-to-prime index.
    zkfedb::configure_hprime_cache(path.string());
    zkfedb::Transcript prover("test/zk-edb/member-prime-reuse");
    const auto proof = zkedb::prove(
        params, lengths, committed.commitment,
        committed.open_information, "0001", zkedb::QueryResult{"0011"},
        prover, {0U, 0U});

    zkfedb::configure_hprime_cache("");
    std::filesystem::remove(path);
    zkfedb::Transcript verifier("test/zk-edb/member-prime-reuse");
    EXPECT_TRUE(zkedb::verify(
        params, lengths, committed.commitment,
        "0001", zkedb::QueryResult{"0011"}, proof,
        verifier, {0U, 0U}));
}

TEST(ZkEdbTest, BatchesMultipleNonMembershipQueriesIntoOneProof) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkedb::commit(params, lengths, test_database());
    const zkedb::BatchQuery queries =
        non_member_batch({"1111", "0110"});

    zkfedb::Transcript prover("test/zk-edb/batch-non-membership");
    const auto proof = zkedb::prove_batch(
        params, lengths, committed.commitment,
        committed.open_information, queries, prover, {0U, 0U});
    EXPECT_TRUE(std::holds_alternative<zkfedb::basic_protocols::dl_two::Proof>(
        proof));

    zkfedb::Transcript verifier("test/zk-edb/batch-non-membership");
    EXPECT_TRUE(zkedb::verify_batch(
        params, lengths, committed.commitment, queries, proof,
        verifier, {0U, 0U}));
}

TEST(ZkEdbTest, SingleQueriesAndSingletonBatchesUseTheSamePath) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkedb::commit(params, lengths, test_database());
    const zkedb::BatchQuery member = member_batch({{"0001", "0011"}});
    const zkedb::BatchQuery missing = non_member_batch({"1111"});

    zkfedb::Transcript member_prover("test/zk-edb/singleton-member");
    const auto member_proof = zkedb::prove(
        params, lengths, committed.commitment,
        committed.open_information, "0001", zkedb::QueryResult{"0011"},
        member_prover, {0U, 0U});
    zkfedb::Transcript member_verifier("test/zk-edb/singleton-member");
    EXPECT_TRUE(zkedb::verify_batch(
        params, lengths, committed.commitment, member, member_proof,
        member_verifier, {0U, 0U}));

    zkfedb::Transcript missing_prover("test/zk-edb/singleton-missing");
    const auto missing_proof = zkedb::prove(
        params, lengths, committed.commitment,
        committed.open_information, "1111", std::nullopt,
        missing_prover, {0U, 0U});
    zkfedb::Transcript missing_verifier("test/zk-edb/singleton-missing");
    EXPECT_TRUE(zkedb::verify_batch(
        params, lengths, committed.commitment, missing, missing_proof,
        missing_verifier, {0U, 0U}));
}

TEST(ZkEdbTest, RejectsMalformedBatchQueries) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkedb::commit(params, lengths, test_database());

    const auto rejects = [&](const zkedb::BatchQuery& queries) {
        zkfedb::Transcript prover("test/zk-edb/reject-batch");
        EXPECT_THROW(
            zkedb::prove_batch(
                params, lengths, committed.commitment,
                committed.open_information, queries, prover, {0U, 0U}),
            std::exception);
    };

    zkedb::BatchQuery duplicate = member_batch({{"0001", "0011"}});
    duplicate.queries.push_back(duplicate.queries.front());
    rejects(duplicate);

    zkedb::BatchQuery wrong_value = member_batch({{"0001", "0100"}});
    rejects(wrong_value);

    zkedb::BatchQuery mixed = member_batch({{"0001", "0011"}});
    mixed.queries.push_back(zkedb::Query{"1111", std::nullopt});
    rejects(mixed);

    zkedb::BatchQuery existing_non_member = non_member_batch({"0001"});
    rejects(existing_non_member);

    const zkedb::BatchQuery valid = member_batch({{"0001", "0011"}});
    zkfedb::Transcript valid_prover("test/zk-edb/reject-batch-verifier");
    const auto valid_proof = zkedb::prove_batch(
        params, lengths, committed.commitment,
        committed.open_information, valid, valid_prover, {0U, 0U});
    const auto verifier_rejects = [&](const zkedb::BatchQuery& queries) {
        zkfedb::Transcript verifier(
            "test/zk-edb/reject-batch-verifier");
        EXPECT_FALSE(zkedb::verify_batch(
            params, lengths, committed.commitment, queries, valid_proof,
            verifier, {0U, 0U}));
    };
    verifier_rejects(duplicate);
    verifier_rejects(wrong_value);
    verifier_rejects(mixed);
}

TEST(ZkEdbTest, UsesZdStandardZkEdbHashToPrimeBound) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::Database database = test_database();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkfedb::basic_protocols::zk_edb::commit(
        params, lengths, database);

    zkfedb::BigInt lower_bound = params.order_bound;
    lower_bound <<= static_cast<int>(
        params.security_parameter + lengths.value_bit_length);
    const std::size_t expected_bits = lower_bound.get_bit_length() + 1U;

    for (const zkfedb::BigInt& prime :
         committed.open_information.prime_list) {
        EXPECT_EQ(prime.get_bit_length(), expected_bits);
        EXPECT_TRUE(prime > lower_bound);
    }
}

TEST(ZkEdbTest, CommitsAndProvesNonMembership) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::Database database = test_database();
    const zkfedb::DatabaseRecordLengths lengths{4U, 4U};
    const auto committed = zkfedb::basic_protocols::zk_edb::commit(
        params, lengths, database);
    const zkfedb::basic_protocols::zk_edb::QueryResult missing_value;

    zkfedb::Transcript prover("test/zk-edb/non-membership");
    const auto proof = zkfedb::basic_protocols::zk_edb::prove(
        params,
        lengths,
        committed.commitment,
        committed.open_information,
        "1111",
        missing_value,
        prover,
        {0U, 0U});

    zkfedb::Transcript verifier("test/zk-edb/non-membership");
    EXPECT_TRUE(zkfedb::basic_protocols::zk_edb::verify(
        params,
        lengths,
        committed.commitment,
        "1111",
        missing_value,
        proof,
        verifier,
        {0U, 0U}));
}

TEST(ZkEdbTest, RejectsInconsistentRecordLengths) {
    const zkfedb::Database database{
        {"0001", "0011"},
        {"10", "0101"}
    };

    EXPECT_THROW(
        zkfedb::validate_database(
            database, zkfedb::DatabaseRecordLengths{4U, 4U}),
        std::invalid_argument);
}

TEST(ZkEdbTest, SupportsDifferentKeyAndValueBitLengths) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::Database database{
        {"01", "001"},
        {"10", "111"},
    };
    const zkfedb::DatabaseRecordLengths lengths{2U, 3U};
    const auto committed = zkfedb::basic_protocols::zk_edb::commit(
        params, lengths, database);
    const zkfedb::basic_protocols::zk_edb::QueryResult value{"001"};
    zkfedb::Transcript prover("test/zk-edb/different-lengths");
    const auto proof = zkfedb::basic_protocols::zk_edb::prove(
        params, lengths, committed.commitment,
        committed.open_information, "01", value,
        prover, {0U, 0U});

    zkfedb::Transcript verifier("test/zk-edb/different-lengths");
    EXPECT_TRUE(zkfedb::basic_protocols::zk_edb::verify(
        params, lengths, committed.commitment, "01", value, proof,
        verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/zk-edb/different-lengths");
    EXPECT_FALSE(zkfedb::basic_protocols::zk_edb::verify(
        params, zkfedb::DatabaseRecordLengths{2U, 2U},
        committed.commitment, "01", value, proof,
        bad_verifier, {0U, 0U}));
}
