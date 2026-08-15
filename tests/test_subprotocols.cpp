#include <gtest/gtest.h>

#include <stdexcept>

#include "zkfedb/basic_protocols/subprotocols.hpp"

namespace {

zkfedb::PublicParams test_public_params() {
    return zkfedb::PublicParams{
        zkfedb::BigInt(3233U), // 61 * 53
        zkfedb::BigInt(2U),
        zkfedb::BigInt(3233U),
        4U
    };
}

zkfedb::RsaGroupElement generator(
    const zkfedb::PublicParams& params
) {
    return params.generator;
}

} // namespace

TEST(SubprotocolsTest, ProvesKnowledgeOfDiscreteLogarithms) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement g = generator(params);
    const zkfedb::RsaGroupElement first_base =
        g.pow(zkfedb::BigInt(3U));
    const zkfedb::RsaGroupElement second_base =
        g.pow(zkfedb::BigInt(5U));
    const zkfedb::BigInt first_exponent(4U);
    const zkfedb::BigInt second_exponent = -zkfedb::BigInt(2U);
    const zkfedb::RsaGroupElement first_result =
        first_base.pow(first_exponent);
    const zkfedb::RsaGroupElement combined_result =
        first_result.mul(second_base.pow(zkfedb::BigInt(2U)).inv());

    zkfedb::Transcript poke_prover("test/subprotocols/poke");
    const auto poke_proof = zkfedb::basic_protocols::poke::prove(
        params, first_base, first_result, first_exponent,
        poke_prover, {0U, 0U});
    zkfedb::Transcript poke_verifier("test/subprotocols/poke");
    EXPECT_TRUE(zkfedb::basic_protocols::poke::verify(
        params, first_base, first_result, poke_proof,
        poke_verifier, {0U, 0U}));

    zkfedb::Transcript dl_prover("test/subprotocols/dl");
    const auto dl_proof = zkfedb::basic_protocols::dl::prove(
        params, first_base, first_result, first_exponent,
        dl_prover, {0U, 0U});
    zkfedb::Transcript dl_verifier("test/subprotocols/dl");
    EXPECT_TRUE(zkfedb::basic_protocols::dl::verify(
        params, first_base, first_result, dl_proof,
        dl_verifier, {0U, 0U}));

    zkfedb::Transcript dl_two_prover("test/subprotocols/dl-two");
    const auto dl_two_proof = zkfedb::basic_protocols::dl_two::prove(
        params, first_base, second_base, combined_result,
        first_exponent, second_exponent,
        dl_two_prover, {0U, 0U});
    zkfedb::Transcript dl_two_verifier("test/subprotocols/dl-two");
    EXPECT_TRUE(zkfedb::basic_protocols::dl_two::verify(
        params, first_base, second_base,
        combined_result, dl_two_proof,
        dl_two_verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, RejectsProofElementsFromAnotherGroup) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement base = params.generator;
    const zkfedb::BigInt exponent(7U);
    const zkfedb::RsaGroupElement result = base.pow(exponent);
    zkfedb::Transcript prover("test/subprotocols/group-context");
    auto proof = zkfedb::basic_protocols::poke::prove(
        params, base, result, exponent, prover, {0U, 0U});
    const zkfedb::RsaGroup other_group(zkfedb::BigInt(3337U));
    proof.quotient_power = other_group.element(zkfedb::BigInt(2U));
    zkfedb::Transcript verifier("test/subprotocols/group-context");
    EXPECT_FALSE(zkfedb::basic_protocols::poke::verify(
        params, base, result, proof, verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, ProvesBoundedDiscreteLogarithm) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement base = generator(params);
    const zkfedb::BigInt exponent(7U);
    const zkfedb::BigInt bound(8U);
    const zkfedb::RsaGroupElement result = base.pow(exponent);

    zkfedb::Transcript prover("test/subprotocols/bounded-dl");
    const auto proof = zkfedb::basic_protocols::bounded_dl::prove(
        params, base, result, bound, exponent, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/bounded-dl");
    EXPECT_TRUE(zkfedb::basic_protocols::bounded_dl::verify(
        params, base, result, bound, proof, verifier, {0U, 0U}));

    // Do not use a different positive bound as the negative test. In this
    // deliberately tiny RSA group, two Fiat-Shamir challenges can coincide
    // modulo the group order. An out-of-range response is rejected
    // deterministically.
    auto out_of_range = proof;
    out_of_range.response =
        zkfedb::BigInt(1U).lshift(8) * bound + zkfedb::BigInt(1U);
    zkfedb::Transcript out_of_range_verifier(
        "test/subprotocols/bounded-dl");
    EXPECT_FALSE(zkfedb::basic_protocols::bounded_dl::verify(
        params, base, result, bound, out_of_range,
        out_of_range_verifier, {0U, 0U}));
    zkfedb::Transcript invalid_prover("test/subprotocols/bounded-dl");
    EXPECT_THROW(
        zkfedb::basic_protocols::bounded_dl::prove(
            params, base, result, zkfedb::BigInt(6U), exponent,
            invalid_prover, {0U, 0U}),
        std::invalid_argument);
}

TEST(SubprotocolsTest, ProvesMartenBoundedDlWithAborts) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement base = generator(params);
    const zkfedb::BigInt exponent(7U);
    const zkfedb::BigInt bound(8U);
    const zkfedb::RsaGroupElement result = base.pow(exponent);

    zkfedb::Transcript prover("test/subprotocols/bounded-dl-aborts");
    const auto proof =
        zkfedb::basic_protocols::bounded_dl::prove_with_aborts(
            params, base, result, bound, exponent,
            prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/bounded-dl-aborts");
    EXPECT_TRUE(
        zkfedb::basic_protocols::bounded_dl::verify_with_aborts(
            params, base, result, bound, proof,
            verifier, {0U, 0U}));

    // Marten accepts s only in [-2^lambda T, 2^lambda T].
    const zkfedb::BigInt response_bound =
        zkfedb::BigInt(1U).lshift(4) * bound;
    EXPECT_TRUE(proof.response >= -response_bound);
    EXPECT_TRUE(proof.response <= response_bound);

    auto above_interval = proof;
    above_interval.response = response_bound + zkfedb::BigInt(1U);
    zkfedb::Transcript above_interval_verifier(
        "test/subprotocols/bounded-dl-aborts");
    EXPECT_FALSE(
        zkfedb::basic_protocols::bounded_dl::verify_with_aborts(
            params, base, result, bound, above_interval,
            above_interval_verifier, {0U, 0U}));

    auto below_interval = proof;
    below_interval.response = -response_bound - zkfedb::BigInt(1U);
    zkfedb::Transcript below_interval_verifier(
        "test/subprotocols/bounded-dl-aborts");
    EXPECT_FALSE(
        zkfedb::basic_protocols::bounded_dl::verify_with_aborts(
            params, base, result, bound, below_interval,
            below_interval_verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, ProvesExponentiation) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement base = generator(params);
    const zkfedb::BigInt exponent(37U);
    const zkfedb::RsaGroupElement result = base.pow(exponent);

    zkfedb::Transcript prover("test/subprotocols/poe");
    const auto proof = zkfedb::basic_protocols::poe::prove(
        params, base, result, exponent, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/poe");
    EXPECT_TRUE(zkfedb::basic_protocols::poe::verify(
        params, base, result, exponent, proof,
        verifier, {0U, 0U}));
    zkfedb::Transcript bad_result_verifier("test/subprotocols/poe");
    EXPECT_FALSE(zkfedb::basic_protocols::poe::verify(
        params, base, base.pow(zkfedb::BigInt(38U)),
        exponent, proof, bad_result_verifier, {0U, 0U}));
    zkfedb::Transcript bad_exponent_verifier("test/subprotocols/poe");
    EXPECT_FALSE(zkfedb::basic_protocols::poe::verify(
        params, base, result, zkfedb::BigInt(38U), proof,
        bad_exponent_verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, SupportsSignedExponents) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement base = generator(params);
    const zkfedb::BigInt exponent = -zkfedb::BigInt(7U);
    const zkfedb::RsaGroupElement result =
        base.pow(zkfedb::BigInt(7U)).inv();

    zkfedb::Transcript bounded_prover("test/subprotocols/signed-bounded");
    const auto bounded_proof =
        zkfedb::basic_protocols::bounded_dl::prove(
            params, base, result, zkfedb::BigInt(8U), exponent,
            bounded_prover, {0U, 0U});
    zkfedb::Transcript bounded_verifier(
        "test/subprotocols/signed-bounded");
    EXPECT_TRUE(zkfedb::basic_protocols::bounded_dl::verify(
        params, base, result, zkfedb::BigInt(8U), bounded_proof,
        bounded_verifier, {0U, 0U}));

    zkfedb::Transcript aborting_bounded_prover(
        "test/subprotocols/signed-bounded-aborts");
    const auto aborting_bounded_proof =
        zkfedb::basic_protocols::bounded_dl::prove_with_aborts(
            params, base, result, zkfedb::BigInt(8U), exponent,
            aborting_bounded_prover, {0U, 0U});
    zkfedb::Transcript aborting_bounded_verifier(
        "test/subprotocols/signed-bounded-aborts");
    EXPECT_TRUE(zkfedb::basic_protocols::bounded_dl::verify_with_aborts(
        params, base, result, zkfedb::BigInt(8U),
        aborting_bounded_proof, aborting_bounded_verifier, {0U, 0U}));

    zkfedb::Transcript poe_prover("test/subprotocols/signed-poe");
    const auto exponentiation_proof =
        zkfedb::basic_protocols::poe::prove(
            params, base, result, exponent, poe_prover, {0U, 0U});
    zkfedb::Transcript poe_verifier("test/subprotocols/signed-poe");
    EXPECT_TRUE(zkfedb::basic_protocols::poe::verify(
        params, base, result, exponent, exponentiation_proof,
        poe_verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, ProvesSmallGreatestCommonDivisor) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement g = generator(params);
    const zkfedb::BigInt first_exponent(35U);
    const zkfedb::BigInt second_exponent(64U);
    const zkfedb::BigInt bound(1U);
    const zkfedb::RsaGroupElement first = g.pow(first_exponent);
    const zkfedb::RsaGroupElement second = g.pow(second_exponent);

    zkfedb::Transcript prover("test/subprotocols/coprime");
    const auto proof = zkfedb::basic_protocols::coprime::prove(
        params, first, second, bound,
        first_exponent, second_exponent, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/coprime");
    EXPECT_TRUE(zkfedb::basic_protocols::coprime::verify(
        params, first, second, bound, proof,
        verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/subprotocols/coprime");
    EXPECT_FALSE(zkfedb::basic_protocols::coprime::verify(
        params, first, g.pow(zkfedb::BigInt(63U)), bound, proof,
        bad_verifier, {0U, 0U}));

    zkfedb::Transcript marten_prover("test/subprotocols/coprime-aborts");
    const auto marten_proof =
        zkfedb::basic_protocols::coprime::prove_with_aborts(
            params, first, second, bound,
            first_exponent, second_exponent,
            marten_prover, {0U, 0U});
    zkfedb::Transcript marten_verifier(
        "test/subprotocols/coprime-aborts");
    EXPECT_TRUE(
        zkfedb::basic_protocols::coprime::verify_with_aborts(
            params, first, second, bound, marten_proof,
            marten_verifier, {0U, 0U}));
}

TEST(SubprotocolsTest, ProvesZd23PseudoDdhRelation) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement g = generator(params);
    const zkfedb::BigInt first_coefficient(2U);
    const zkfedb::BigInt second_coefficient(3U);
    const zkfedb::BigInt product_coefficient(5U);
    const zkfedb::BigInt first_hidden_exponent(211U);
    const zkfedb::BigInt second_hidden_exponent(223U);
    const zkfedb::BigInt bound(5U);
    const zkfedb::RsaGroupElement first = g.pow(
        first_coefficient * first_hidden_exponent);
    const zkfedb::RsaGroupElement second = g.pow(
        second_coefficient * second_hidden_exponent);
    const zkfedb::RsaGroupElement result = g.pow(
        product_coefficient * first_hidden_exponent *
        second_hidden_exponent);

    zkfedb::Transcript prover("test/subprotocols/pseudo-ddh");
    const auto proof = zkfedb::basic_protocols::pseudo_ddh::prove(
        params, first, second, result, bound,
        first_coefficient, second_coefficient, product_coefficient,
        first_hidden_exponent, second_hidden_exponent,
        prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/pseudo-ddh");
    EXPECT_TRUE(zkfedb::basic_protocols::pseudo_ddh::verify(
        params, first, second, result, bound, proof,
        verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier("test/subprotocols/pseudo-ddh");
    EXPECT_FALSE(zkfedb::basic_protocols::pseudo_ddh::verify(
        params, first, second,
        result.mul(g), bound, proof, bad_verifier, {0U, 0U}));

}

TEST(SubprotocolsTest, ProvesMartenSwiPseudoDdhRelation) {
    const zkfedb::PublicParams params = test_public_params();
    const zkfedb::RsaGroupElement g = generator(params);
    const zkfedb::BigInt first_coefficient(2U);
    const zkfedb::BigInt second_coefficient(3U);
    const zkfedb::BigInt product_coefficient(5U);
    const zkfedb::BigInt first_hidden_exponent(211U);
    const zkfedb::BigInt second_hidden_exponent(223U);
    const zkfedb::BigInt bound(5U);
    const zkfedb::RsaGroupElement first = g.pow(
        first_coefficient * first_hidden_exponent);
    const zkfedb::RsaGroupElement second = g.pow(
        second_coefficient * second_hidden_exponent);
    const zkfedb::RsaGroupElement result = g.pow(
        product_coefficient * first_hidden_exponent *
        second_hidden_exponent);

    zkfedb::Transcript prover("test/subprotocols/swi-pseudo-ddh");
    const auto proof =
        zkfedb::basic_protocols::pseudo_ddh::prove_swi(
            params, first, second, result, bound,
            first_coefficient, second_coefficient,
            product_coefficient, first_hidden_exponent,
            second_hidden_exponent, prover, {0U, 0U});
    zkfedb::Transcript verifier("test/subprotocols/swi-pseudo-ddh");
    EXPECT_TRUE(zkfedb::basic_protocols::pseudo_ddh::verify_swi(
        params, first, second, result, bound, proof,
        verifier, {0U, 0U}));
    zkfedb::Transcript bad_verifier(
        "test/subprotocols/swi-pseudo-ddh");
    EXPECT_FALSE(zkfedb::basic_protocols::pseudo_ddh::verify_swi(
        params, first, second, result.mul(g), bound, proof,
        bad_verifier, {0U, 0U}));
}
