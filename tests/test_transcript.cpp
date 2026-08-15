#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>

#include "zkfedb/setup.hpp"
#include "zkfedb/transcript.hpp"

namespace zkfedb {
namespace {

TEST(TranscriptTest, ChainsChallengesAcrossRounds) {
    Transcript first("zkfedb/test/hash-chain/v1");
    first.append_string("statement");
    first.begin_round(1U);
    first.append_string("first message");
    const ByteVector first_challenge = first.challenge_bytes(32U);
    first.begin_round(2U);
    first.append_string("second message");
    const ByteVector second_challenge = first.challenge_bytes(32U);

    Transcript repeated("zkfedb/test/hash-chain/v1");
    repeated.append_string("statement");
    repeated.begin_round(1U);
    repeated.append_string("first message");
    EXPECT_EQ(repeated.challenge_bytes(32U), first_challenge);
    repeated.begin_round(2U);
    repeated.append_string("second message");
    EXPECT_EQ(repeated.challenge_bytes(32U), second_challenge);

    Transcript changed("zkfedb/test/hash-chain/v1");
    changed.append_string("statement");
    changed.begin_round(1U);
    changed.append_string("different first message");
    changed.challenge_bytes(32U);
    changed.begin_round(2U);
    changed.append_string("second message");
    EXPECT_NE(changed.challenge_bytes(32U), second_challenge);
}

TEST(TranscriptTest, RequiresAnExplicitRound) {
    Transcript transcript("zkfedb/test/hash-chain/v1");
    transcript.append_string("statement");
    EXPECT_THROW(transcript.challenge_bytes(32U), std::logic_error);
}

TEST(TranscriptTest, ChainsAcrossSubprotocols) {
    const auto run = [](const std::string& first_message,
                        const std::string& final_response) {
        Transcript transcript("zkfedb/test/shared/v1");
        transcript.begin_subprotocol("first", {4U, 0U});
        transcript.append_string("first statement");
        transcript.begin_round(1U);
        transcript.append_string(first_message);
        transcript.challenge_bytes(32U);
        transcript.begin_round(2U);
        transcript.append_string(final_response);
        transcript.finish_subprotocol();

        transcript.begin_subprotocol("second", {4U, 1U});
        transcript.append_string("second statement");
        transcript.begin_round(1U);
        transcript.append_string("same second message");
        return transcript.challenge_bytes(32U);
    };

    EXPECT_EQ(run("same first message", "same final response"),
              run("same first message", "same final response"));
    EXPECT_NE(run("same first message", "same final response"),
              run("changed first message", "same final response"));
    EXPECT_NE(run("same first message", "same final response"),
              run("same first message", "changed final response"));
}

TEST(TranscriptTest, BindsProtocolAndContext) {
    const auto challenge = [](const std::string& label,
                              TranscriptContext context) {
        Transcript transcript("zkfedb/test/context/v1");
        transcript.begin_subprotocol(label, context);
        transcript.append_string("statement");
        transcript.begin_round(1U);
        transcript.append_string("message");
        return transcript.challenge_bytes(32U);
    };

    const ByteVector reference = challenge("dl", {2U, 3U});
    EXPECT_NE(reference, challenge("dl-two", {2U, 3U}));
    EXPECT_NE(reference, challenge("dl", {3U, 3U}));
    EXPECT_NE(reference, challenge("dl", {2U, 4U}));
}

TEST(TranscriptTest, PrimeChallengesNeverEnterPersistentElementCache) {
    const auto cache_path = std::filesystem::temp_directory_path() /
        ("zkfedb-transcript-prime-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
         ".tsv");
    std::filesystem::remove(cache_path);
    configure_hprime_cache(cache_path.string());

    const auto challenge = [] {
        Transcript transcript("zkfedb/test/no-persistent-fs-prime/v1");
        transcript.append_string("statement");
        transcript.begin_round(1U);
        transcript.append_string("prover message");
        return transcript.challenge_prime(32U);
    };

    const BigInt first = challenge();
    EXPECT_TRUE(first.is_prime());
    EXPECT_LE(first.get_bit_length(), 32U);
    EXPECT_EQ(first, challenge());
    EXPECT_FALSE(std::filesystem::exists(cache_path));

    // Element Hash-to-Prime remains persistent and domain separated.
    hash_to_prime("set element", 32U, "zks/zd23/v1");
    ASSERT_TRUE(std::filesystem::exists(cache_path));
    std::ifstream cache(cache_path);
    const std::string contents(
        (std::istreambuf_iterator<char>(cache)),
        std::istreambuf_iterator<char>());
    cache.close();
    EXPECT_NE(contents.find("zks/zd23/v1"), std::string::npos);
    EXPECT_EQ(contents.find("generic/v1"), std::string::npos);

    configure_hprime_cache("");
    std::filesystem::remove(cache_path);
}

TEST(TranscriptTest, PrimeChallengeDoesNotForceTheTopBit) {
    const BigInt prime = derive_prime_without_cache(
        "top-bit-is-not-forced", 8U);

    EXPECT_TRUE(prime.is_prime());
    EXPECT_LT(prime.get_bit_length(), 8U);
}

} // namespace
} // namespace zkfedb
