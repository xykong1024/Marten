#include <gtest/gtest.h>

#include <stdexcept>

#include "zkfedb/basic_protocols/zks.hpp"

namespace {

zkfedb::PublicParams test_public_params() {
    return zkfedb::PublicParams{
        zkfedb::BigInt(3233U), // 61 * 53
        zkfedb::BigInt(2U),
        zkfedb::BigInt(3233U),
        4U
    };
}

} // namespace

TEST(ZksTest, CommitsAndProvesMembership) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::basic_protocols::zks::Set set{"00", "01"};
    const auto committed =
        zkfedb::basic_protocols::zks::commit(params, set);

    zkfedb::Transcript prover("test/zks/membership");
    const auto proof = zkfedb::basic_protocols::zks::prove(
        params,
        committed.commitment,
        committed.open_information,
        "00",
        zkfedb::basic_protocols::zks::Membership::member,
        prover, {0U, 0U});

    zkfedb::Transcript verifier("test/zks/membership");
    EXPECT_TRUE(zkfedb::basic_protocols::zks::verify(
        params,
        committed.commitment,
        "00",
        zkfedb::basic_protocols::zks::Membership::member,
        proof, verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/zks/membership");
    EXPECT_FALSE(zkfedb::basic_protocols::zks::verify(
        params,
        committed.commitment,
        "00",
        zkfedb::basic_protocols::zks::Membership::non_member,
        proof, bad_verifier, {0U, 0U}));
}

TEST(ZksTest, CommitsAndProvesNonMembership) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::basic_protocols::zks::Set set{"00", "01"};
    const auto committed =
        zkfedb::basic_protocols::zks::commit(params, set);

    zkfedb::Transcript prover("test/zks/non-membership");
    const auto proof = zkfedb::basic_protocols::zks::prove(
        params,
        committed.commitment,
        committed.open_information,
        "10",
        zkfedb::basic_protocols::zks::Membership::non_member,
        prover, {0U, 0U});

    zkfedb::Transcript verifier("test/zks/non-membership");
    EXPECT_TRUE(zkfedb::basic_protocols::zks::verify(
        params,
        committed.commitment,
        "10",
        zkfedb::basic_protocols::zks::Membership::non_member,
        proof, verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/zks/non-membership");
    EXPECT_FALSE(zkfedb::basic_protocols::zks::verify(
        params,
        committed.commitment,
        "10",
        zkfedb::basic_protocols::zks::Membership::member,
        proof, bad_verifier, {0U, 0U}));
}

TEST(ZksTest, RejectsAClaimThatDisagreesWithTheSet) {
    const zkfedb::PublicParams params = test_public_params();
    const auto committed = zkfedb::basic_protocols::zks::commit(
        params, zkfedb::basic_protocols::zks::Set{"00"});

    zkfedb::Transcript prover("test/zks/inconsistent-claim");
    EXPECT_THROW(
        zkfedb::basic_protocols::zks::prove(
            params,
            committed.commitment,
            committed.open_information,
            "00",
            zkfedb::basic_protocols::zks::Membership::non_member,
            prover, {0U, 0U}),
        std::invalid_argument);
}

TEST(ZksTest, RejectsNonBinaryElements) {
    const zkfedb::PublicParams params = test_public_params();

    EXPECT_THROW(
        zkfedb::basic_protocols::zks::commit(params, {"01", "2"}),
        std::invalid_argument);

    const auto committed = zkfedb::basic_protocols::zks::commit(
        params, zkfedb::basic_protocols::zks::Set{"01"});
    zkfedb::Transcript invalid_prover("test/zks/non-binary");
    EXPECT_THROW(
        zkfedb::basic_protocols::zks::prove(
            params,
            committed.commitment,
            committed.open_information,
            "x",
            zkfedb::basic_protocols::zks::Membership::non_member,
            invalid_prover, {0U, 0U}),
        std::invalid_argument);

    zkfedb::Transcript prover("test/zks/non-binary");
    const auto proof = zkfedb::basic_protocols::zks::prove(
        params,
        committed.commitment,
        committed.open_information,
        "10",
        zkfedb::basic_protocols::zks::Membership::non_member,
        prover, {0U, 0U});
    zkfedb::Transcript verifier("test/zks/non-binary");
    EXPECT_FALSE(zkfedb::basic_protocols::zks::verify(
        params,
        committed.commitment,
        "x",
        zkfedb::basic_protocols::zks::Membership::non_member,
        proof, verifier, {0U, 0U}));
}

TEST(ZksTest, BatchesMembershipAndNonMembershipQueries) {
    using namespace zkfedb::basic_protocols::zks;

    const zkfedb::PublicParams params = test_public_params();
    const auto committed = commit(
        params, Set{"000", "001", "010"}, PrimeProfile::marten);
    zkfedb::Transcript member_prover("test/zks/batch-members");
    const BatchProof members = prove_batch(
        params, committed.commitment, committed.open_information,
        Set{"000", "010"}, Membership::member,
        member_prover, {0U, 0U});
    zkfedb::Transcript non_member_prover("test/zks/batch-non-members");
    const BatchProof non_members = prove_batch(
        params, committed.commitment, committed.open_information,
        Set{"100", "111"}, Membership::non_member,
        non_member_prover, {0U, 0U});

    zkfedb::Transcript member_verifier("test/zks/batch-members");
    EXPECT_TRUE(verify_batch(
        params, committed.commitment, Set{"000", "010"},
        Membership::member, members, member_verifier, {0U, 0U}));
    zkfedb::Transcript non_member_verifier(
        "test/zks/batch-non-members");
    EXPECT_TRUE(verify_batch(
        params, committed.commitment, Set{"100", "111"},
        Membership::non_member, non_members,
        non_member_verifier, {0U, 0U}));
    zkfedb::Transcript bad_member_verifier("test/zks/batch-members");
    EXPECT_FALSE(verify_batch(
        params, committed.commitment, Set{"000", "111"},
        Membership::member, members,
        bad_member_verifier, {0U, 0U}));
}

TEST(ZksTest, SharesOneHprimeLookupAcrossCommitments) {
    using namespace zkfedb::basic_protocols::zks;

    const zkfedb::PublicParams params = test_public_params();
    const auto lookup = std::make_shared<zkfedb::HPrimeLookupTable>();

    const auto first = commit(
        params, Set{"00", "01"}, PrimeProfile::marten, lookup);
    EXPECT_EQ(lookup->size(), 2U);

    // "01" is already cached, so the second Commit adds only "10".
    const auto second = commit(
        params, Set{"01", "10"}, PrimeProfile::marten, lookup);
    EXPECT_EQ(lookup->size(), 3U);
    EXPECT_EQ(first.open_information.hprime_lookup.get(), lookup.get());
    EXPECT_EQ(second.open_information.hprime_lookup.get(), lookup.get());

    zkfedb::BigInt lower_bound =
        params.order_bound * params.order_bound;
    lower_bound *= params.order_bound;
    lower_bound <<= static_cast<int>(
        5U * params.security_parameter + 1U);
    const std::size_t expected_bits = lower_bound.get_bit_length() + 1U;
    EXPECT_NE(lookup->find("00", expected_bits), nullptr);
    EXPECT_NE(lookup->find("01", expected_bits), nullptr);
    EXPECT_NE(lookup->find("10", expected_bits), nullptr);

    // "10" is absent from the first set, but its cached Hprime value can be
    // reused after the second Commit added it to the prover-wide table.
    zkfedb::Transcript prover("test/zks/shared-hprime");
    const Proof proof = prove(
        params, first.commitment, first.open_information, "10",
        Membership::non_member, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/zks/shared-hprime");
    EXPECT_TRUE(verify(
        params, first.commitment, "10", Membership::non_member, proof,
        verifier, {0U, 0U}));
}
